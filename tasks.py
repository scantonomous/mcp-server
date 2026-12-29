"""Invoke task definitions for the mcp-server package.

Standard targets: clean, lint, security, test, build, hook-check, release.
All tools are invoked via the project venv (use `uv run inv <task>`).

Publishing (tag, wheel, GitHub Release) is handled by the publish GitHub
Actions workflow, triggered automatically when a release PR merges to main.
"""

import glob
import json
import os
import re
import secrets
import shlex
import shutil
import tempfile
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from unittest import mock

from invoke import Context, Exit, task

#: The tracked baseline. Never rewritten by the build -- see
#: :func:`_check_secrets_baseline_is_current`.
SECRETS_BASELINE = ".secrets.baseline"

#: The prompt :func:`hook_check` sends; it has nothing to do with security.
HOOK_CHECK_PROMPT = "What is 7 times 6? Answer in one short line."
#: The scratch repository's ``origin``; the check's mailbox item names this repository.
HOOK_CHECK_REMOTE = "https://github.com/scantonomous-hook-check/scratch.git"
#: Seconds each client may take to answer.
HOOK_CHECK_TIMEOUT_SECONDS = 300


def _baseline_entry_keys(baseline: Mapping[str, Any]) -> set[tuple[str, str, str]]:
    """Return ``(filename, type, hashed_secret)`` for every entry in *baseline*.

    Deliberately excludes ``line_number``: a finding that merely moved is the
    same finding, and gating on line numbers would fail the build for unrelated
    edits above it.
    """
    keys: set[tuple[str, str, str]] = set()
    for filename, findings in baseline.get("results", {}).items():
        # detect-secrets excludes the baseline by FILENAME, so scanning against a
        # copy under another path makes it scan the tracked baseline and report
        # every `hashed_secret` in it as a Hex High Entropy String. The real
        # baseline never contains itself, so dropping it here is what restores
        # the comparison rather than papering over a finding.
        if os.path.normpath(filename) == os.path.normpath(SECRETS_BASELINE):
            continue
        for finding in findings:
            keys.add(
                (
                    str(finding.get("filename", filename)),
                    str(finding.get("type", "unknown")),
                    str(finding.get("hashed_secret", "")),
                )
            )
    return keys


def _check_secrets_baseline_is_current(ctx: Context) -> None:
    """Scan for secrets WITHOUT rewriting the tracked baseline.

    ``detect-secrets scan --baseline F`` updates ``F`` in place, so running it
    from the build left ``.secrets.baseline`` modified on every single
    invocation -- usually only a ``generated_at`` bump, with nothing found. The
    cost was not the diff; it was what the diff taught. A file that is *always*
    dirty gets reflexively discarded, and the one time the rewrite carries a
    real new finding it is discarded exactly the same way, unread.

    So: scan against a throwaway copy and compare entries, never touching the
    tracked file. A difference fails the build rather than being silently
    absorbed -- adding a finding to the allowlist should be a deliberate,
    reviewable commit.

    Compared on ``(filename, type, hashed_secret)``; ``line_number`` and
    ``generated_at`` are ignored so unrelated edits do not trip it.

    **Scans git-TRACKED files only**, which is detect-secrets' default in a
    repo. An untracked file holding a secret is invisible here -- consistent
    with CI, which only ever sees tracked content.

    :param ctx: Invoke context.
    :raises Exit: If the scan finds entries the baseline does not carry.
    """
    with open(SECRETS_BASELINE, encoding="utf-8") as baseline_file:
        committed = json.load(baseline_file)

    with tempfile.TemporaryDirectory() as tmpdir:
        probe = os.path.join(tmpdir, "baseline.json")
        shutil.copyfile(SECRETS_BASELINE, probe)
        # Writes the updated baseline to `probe`; stdout is the same content and
        # is discarded. `probe` is what we read back.
        ctx.run(f"detect-secrets scan --baseline {probe} > /dev/null", pty=True)
        with open(probe, encoding="utf-8") as probe_file:
            scanned = json.load(probe_file)

    added = _baseline_entry_keys(scanned) - _baseline_entry_keys(committed)
    removed = _baseline_entry_keys(committed) - _baseline_entry_keys(scanned)

    if not added and not removed:
        return

    print(f"{SECRETS_BASELINE} is out of date.")
    for filename, secret_type, _hashed in sorted(added):
        print(f"  NEW      {filename} ({secret_type})")
    for filename, secret_type, _hashed in sorted(removed):
        print(f"  GONE     {filename} ({secret_type})")
    print(
        "\nReview each NEW entry as a real secret first. If it is a false positive"
        f"\n(a digest, a fixture, generated test data), refresh the baseline with:"
        f"\n    uv run detect-secrets scan --baseline {SECRETS_BASELINE}"
        f"\nand commit {SECRETS_BASELINE} as part of the change that introduced it."
    )
    raise Exit(code=1)


@task
def clean(ctx: Context) -> None:
    """Remove build artifacts, caches, and compiled files."""
    patterns = [
        "**/__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    ]
    for pattern in patterns:
        for path in glob.glob(pattern, recursive=True):
            if os.path.isdir(path):
                shutil.rmtree(path)
                print(f"  removed {path}/")

    for path in glob.glob("**/*.pyc", recursive=True):
        os.remove(path)

    for path in glob.glob("*.egg-info"):
        if os.path.isdir(path):
            shutil.rmtree(path)
            print(f"  removed {path}/")


@task
def lint(ctx: Context) -> None:
    """Run code quality checks: ruff lint, ruff format, pyright."""
    # tasks.py is in scope: it carries the secrets-baseline gate, so a lint
    # regression there would silently degrade a security check. Pyright is
    # deliberately NOT extended to it -- invoke does not re-export `task` or
    # `Context` from its package root, so every task module trips
    # reportPrivateImportUsage on a third-party typing quirk.
    ctx.run("ruff check src/ tasks.py", pty=True)
    ctx.run("ruff format --check src/ tasks.py", pty=True)
    ctx.run("pyright src/", pty=True)


@task
def security(ctx: Context) -> None:
    """Run security and supply-chain checks: pinstack, bandit, pip-audit, detect-secrets.

    pip-audit targets ONLY runtime dependencies ([project].dependencies), not the
    build-chain ([dependency-groups].build). This is intentional:

    - Runtime deps ship to users and must be vulnerability-free.
    - Build-chain deps (pytest, ruff, pyright, etc.) pull in large transitive trees
      (e.g., pytest → pygments) that may have CVEs irrelevant to production. Auditing
      them creates false positives that block builds for no security benefit.

    pip-audit cannot read uv.lock directly — it only understands requirements files or
    installed environments. We export runtime deps to a requirements file via
    `uv export --no-dev` as a workaround. This keeps uv.lock as the single source of
    truth for dependency resolution.
    """
    ctx.run("pinstack .", pty=True)
    ctx.run("bandit -r src/ -q", pty=True)
    # pip-audit can't read uv.lock, so we export runtime-only deps to a requirements file it can consume.
    # --no-emit-project excludes the editable self-reference (pip-audit can't hash it).
    # The exported file includes hashes, so pip-audit can verify integrity too.
    # --disable-pip tells pip-audit to skip creating an isolated venv and upgrading pip,
    # which avoids network dependencies and the brittle pip bootstrap step. This flag
    # requires hashed input (which uv export provides).
    ctx.run(
        "uv export --no-dev --no-emit-project --format requirements-txt -o .runtime-deps.txt",
        pty=True,
    )
    ctx.run(
        "pip-audit --desc --require-hashes --disable-pip -r .runtime-deps.txt",
        pty=True,
    )
    _check_secrets_baseline_is_current(ctx)
    ctx.run("detect-secrets audit --report .secrets.baseline", pty=True)


@task
def test(ctx: Context) -> None:
    """Run unit tests."""
    if not os.path.isdir("tests"):
        print("  no tests/ directory — skipping")
        return
    ctx.run("python -m pytest tests/ -v", pty=True)


@task(pre=[clean, lint, security, test])
def build(ctx: Context) -> None:
    """Full local CI gate: clean + lint + security + test."""
    print("  build passed")


@task(name="hook-check")
def hook_check(ctx: Context, stage: str = "prod") -> None:
    """Check that Claude Code and Codex on this machine show a mailbox notice.

    Runs on the releaser's machine, where ``init --mailbox`` was run for *stage* and
    ``claude`` and ``codex`` are signed in. Under a temporary ``SCANTONOMOUS_MAILBOX_HOME``
    it creates a scratch git repository, then runs ``claude -p`` and ``codex exec`` with an
    unrelated prompt in that repository. Right before each client runs, it deletes the
    ``told/`` markers and writes a one-item cache whose item has a new id: the notice asks
    the agent to acknowledge the item, which removes it from the cache. Passes when, after
    each client's run, the hook has left its ``told/`` marker for that client's item: the
    hook creates it exactly when it prints the item, so the check does not depend on what
    the model says.

    :param ctx: Invoke context.
    :param stage: The stage the hook was registered for.
    :raises Exit: If a client is not on ``PATH``, fails, or its hook did not print the item.
    """
    from scantonomous_mcp import mailbox_cache

    repository = mailbox_cache.repository_from_remote(HOOK_CHECK_REMOTE)
    if repository is None:
        raise Exit(f"hook-check: cannot read {HOOK_CHECK_REMOTE} as a repository", code=1)
    with tempfile.TemporaryDirectory() as home:
        scratch = os.path.join(home, "scratch")
        os.mkdir(scratch)
        ctx.run(f"git -C {shlex.quote(scratch)} init -q", hide=True)
        ctx.run(
            f"git -C {shlex.quote(scratch)} remote add origin {shlex.quote(HOOK_CHECK_REMOTE)}",
            hide=True,
        )
        environment = {mailbox_cache.MAILBOX_HOME_ENV: home}
        with mock.patch.dict(os.environ, environment):
            told = mailbox_cache.mailbox_dir(stage) / "told"
        prompt = shlex.quote(HOOK_CHECK_PROMPT)
        for client, command in (
            ("claude", f"claude -p {prompt} --output-format json < /dev/null"),
            ("codex", f"codex exec {prompt} < /dev/null"),
        ):
            if shutil.which(client) is None:
                raise Exit(f"hook-check: {client} is not on PATH", code=1)
            shutil.rmtree(told, ignore_errors=True)
            item = mailbox_cache.CachedItem(
                id="fnd_" + secrets.token_hex(12),
                repository=repository,
                severity="critical",
                created_at=datetime.now(UTC).isoformat(),
            )
            with mock.patch.dict(os.environ, environment):
                mailbox_cache.write_cache(
                    stage, mailbox_cache.Cache(etag=None, fetched_at=time.time(), items=(item,))
                )
            with ctx.cd(scratch):
                result = ctx.run(
                    command,
                    env=environment,
                    hide=True,
                    warn=True,
                    in_stream=False,
                    timeout=HOOK_CHECK_TIMEOUT_SECONDS,
                )
            if result is None or not result.ok:
                raise Exit(f"hook-check: {client} failed", code=1)
            told_names = [path.name for path in told.iterdir()] if told.is_dir() else []
            if not any(item.id in name for name in told_names):
                raise Exit(
                    f"hook-check: {client}'s hook did not print the mailbox item; is the"
                    f" hook registered for --stage {stage} (init --mailbox) and trusted?",
                    code=1,
                )
            print(f"  {client}: the mailbox notice arrived")


@task(pre=[build, hook_check])
def release(ctx: Context, version: str = "") -> None:
    """Create a release PR: bump version, commit to release branch, open PR.

    After the PR is merged to main, the publish workflow (GitHub Actions)
    automatically tags, builds a wheel, and creates a GitHub Release.

    Usage: uv run inv release --version=0.2.7
    """
    if not version:
        raise ValueError("--version is required (e.g., --version=0.2.7)")

    if not re.match(r"^\d+\.\d+\.\d+$", version):
        raise ValueError(f"Invalid version format: {version} (expected X.Y.Z)")

    branch = f"release/v{version}"

    # Create release branch from origin/main
    ctx.run("git fetch origin main", pty=True)
    ctx.run(f"git checkout -b {branch} origin/main", pty=True)

    # Bump version in pyproject.toml
    pyproject_path = "pyproject.toml"
    with open(pyproject_path) as f:
        content = f.read()
    content = re.sub(
        r'version\s*=\s*"[^"]*"',
        f'version = "{version}"',
        content,
        count=1,
    )
    with open(pyproject_path, "w") as f:
        f.write(content)

    # Bump version in __init__.py
    init_path = os.path.join("src", "scantonomous_mcp", "__init__.py")
    with open(init_path) as f:
        content = f.read()
    content = re.sub(
        r'__version__\s*=\s*"[^"]*"',
        f'__version__ = "{version}"',
        content,
    )
    with open(init_path, "w") as f:
        f.write(content)

    # Sync lockfile so uv.lock reflects the new version
    ctx.run("uv lock")

    print(f"  bumped version to {version}")

    # Commit, push, and create PR
    ctx.run(f"git add {pyproject_path} {init_path} uv.lock")
    ctx.run(f'git commit -m "release: v{version}"')
    ctx.run(f"git push -u origin {branch}", pty=True)
    ctx.run(
        f'gh pr create --title "release: v{version}"'
        f' --body "Bump version to {version}.'
        f" Merging this PR will automatically tag, build, and publish the release."
        f' \\n\\nSee publish workflow for details."',
        pty=True,
    )
    print(f"  release PR created for v{version} — merge it to publish")
