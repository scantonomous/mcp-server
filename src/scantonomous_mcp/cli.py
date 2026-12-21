"""CLI entry point for the Scantonomous MCP server."""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess  # nosec B404 — used for pgrep and git with hardcoded args only
import sys
import threading
import time
from typing import TextIO

import click

from . import hook_install, mailbox_cache

#: The prompt hook gives up, silently, after this many seconds in all.
HOOK_TIME_LIMIT_SECONDS = 3.0
#: The prompt hook waits at most this long for ``git remote get-url origin``.
GIT_TIME_LIMIT_SECONDS = 2
#: The platforms the security mailbox works on (``sys.platform`` values).
MAILBOX_PLATFORMS = frozenset({"darwin", "linux"})


def _program_on_path(name: str) -> str | None:
    """Find a program in the directories of ``PATH``, in order.

    The current directory and relative ``PATH`` entries are never searched: on Windows a
    program named without a path is looked for in the current directory first, and the
    prompt hook's current directory is a repository that anyone may have put a program in.

    :param name: The program's name, without ``.exe``; ``.exe`` is added on Windows.
    :returns: The absolute path of the first executable file found, or ``None``.
    :rtype: str | None
    """
    filename = name + ".exe" if os.name == "nt" else name
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        candidate = os.path.join(entry, filename)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _kill_stale_servers() -> int:
    """Kill any running ``scantonomous-mcp serve`` processes except ourselves.

    :returns: Number of processes killed.
    """
    pgrep = _program_on_path("pgrep")
    if pgrep is None:
        return 0
    my_pid = os.getpid()
    killed = 0
    try:
        result = subprocess.run(  # nosec B603 — pgrep by absolute path, fixed arguments
            [pgrep, "-f", "scantonomous-mcp.*serve"],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in result.stdout.strip().splitlines():
            pid = int(line.strip())
            if pid == my_pid:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
                killed += 1
            except (ProcessLookupError, PermissionError):
                pass
    except OSError:
        pass  # pgrep cannot be run
    return killed


@click.group()
@click.option("--stage", default="prod", help="Deployment stage (dev, beta, prod).")
@click.option(
    "--client-id",
    envvar="SCANTONOMOUS_MCP_CLIENT_ID",
    help="Cognito MCP Client ID (auto-detected per stage if omitted).",
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging.")
@click.pass_context
def main(ctx: click.Context, stage: str, client_id: str | None, verbose: bool) -> None:
    """Scantonomous MCP server for AI agent integration."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )
    ctx.ensure_object(dict)
    ctx.obj["stage"] = stage
    ctx.obj["client_id"] = client_id


def _stop_servers() -> None:
    """Stop running servers and say how many were stopped."""
    killed = _kill_stale_servers()
    if killed:
        click.echo(f"Stopped {killed} running MCP server process(es).", err=True)


def _forget_mailboxes() -> None:
    """Stop running servers, then delete the mailbox cache of every stage.

    The keyring holds one credential for all stages, so a login or a logout on any stage
    changes the account behind every stage's cache. Servers are stopped first because a
    running one keeps the old account's tokens in memory and would write its cache back.
    Where running servers cannot be found (no ``pgrep``, as on Windows), one left running
    keeps writing the earlier account's items until it is restarted.
    """
    _stop_servers()
    for stage in sorted(mailbox_cache.STAGES):
        try:
            mailbox_cache.clear(stage)
        except OSError as e:
            click.echo(f"Could not clear the {stage} mailbox cache: {e}", err=True)


@main.command()
@click.pass_context
def login(ctx: click.Context) -> None:
    """Authenticate via browser-based OAuth flow."""
    from .auth import AuthManager

    _stop_servers()
    client_id = _require_client_id(ctx)
    stage = ctx.obj["stage"]

    manager = AuthManager(client_id=client_id, stage=stage)
    manager.login()
    _forget_mailboxes()
    click.echo("Authenticated successfully.", err=True)


@main.command()
@click.pass_context
def logout(ctx: click.Context) -> None:
    """Clear stored authentication tokens."""
    from .auth import AuthManager

    client_id = _require_client_id(ctx)
    stage = ctx.obj["stage"]

    manager = AuthManager(client_id=client_id, stage=stage)
    manager.logout()
    _forget_mailboxes()
    click.echo("Logged out.", err=True)


@main.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Check authentication status."""
    from .auth import AuthError, AuthManager

    client_id = _require_client_id(ctx)
    stage = ctx.obj["stage"]

    manager = AuthManager(client_id=client_id, stage=stage)
    try:
        manager.get_access_token()
        click.echo("Authenticated.", err=True)
    except (AuthError, KeyError, ValueError) as e:
        click.echo(f"Not authenticated: {e}", err=True)
        sys.exit(1)


@main.command()
@click.pass_context
def serve(ctx: click.Context) -> None:
    """Run the MCP server (stdio transport)."""
    import asyncio

    from mcp.server.stdio import stdio_server

    from .server import create_server

    client_id = _require_client_id(ctx)
    stage = ctx.obj["stage"]

    server = create_server(client_id=client_id, stage=stage)

    async def run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    asyncio.run(run())


@main.command()
@click.option(
    "--local",
    "is_local",
    is_flag=True,
    help="Write to project-level .claude.json instead of global.",
)
@click.option(
    "--mailbox",
    is_flag=True,
    help="Also turn on the security mailbox: add its prompt hook to Claude Code and Codex.",
)
@click.pass_context
def init(ctx: click.Context, is_local: bool, mailbox: bool) -> None:
    """Write MCP server config for Claude Code.

    Adds this server to the Claude Code MCP configuration so the agent
    can discover and use Scantonomous tools automatically. Writes to
    the global config (~/.claude.json) by default. With ``--mailbox`` it then adds
    the mailbox prompt hook to ``~/.claude/settings.json`` and, when ``~/.codex``
    exists, to ``~/.codex/hooks.json`` (macOS and Linux only).
    """
    if mailbox:
        _check_mailbox_can_run(ctx.obj["stage"])
    killed = _kill_stale_servers()
    if killed:
        click.echo(f"Stopped {killed} running MCP server process(es).", err=True)
    _require_client_id(ctx)
    stage = ctx.obj["stage"]

    if is_local:
        config_path = os.path.join(os.getcwd(), ".claude.json")
    else:
        config_path = os.path.expanduser("~/.claude.json")

    # Load existing config or start fresh
    config: dict = {}
    if os.path.exists(config_path):
        with open(config_path) as f:
            config = json.load(f)

    mcp_servers = config.setdefault("mcpServers", {})
    args = ["--stage", stage]
    # Only include --client-id if it was explicitly provided (not the built-in default)
    explicit_client_id = ctx.obj.get("client_id")
    if explicit_client_id:
        args.extend(["--client-id", explicit_client_id])
    args.append("serve")
    mcp_servers["scantonomous"] = {
        "command": "scantonomous-mcp",
        "args": args,
    }

    with open(config_path, "w") as f:
        json.dump(config, f, indent=2)
        f.write("\n")

    click.echo(f"MCP server config written to {config_path}", err=True)
    click.echo(
        "Restart Claude Code to pick up the new MCP server configuration.",
        err=True,
    )
    if mailbox:
        _install_mailbox_hooks(stage)


def _check_mailbox_can_run(stage: str) -> None:
    """Exit with 1, before anything is written, if the mailbox cannot work here.

    Checks the platform and the stage, that the program's absolute path can be found
    for the Codex hook when Codex is installed, and that the hook files can be edited.

    :param stage: The command's ``--stage``.
    """
    if sys.platform not in MAILBOX_PLATFORMS:
        click.echo("Error: the security mailbox works on macOS and Linux only.", err=True)
        sys.exit(1)
    try:
        hook_install.hook_command(stage, absolute=False)
    except ValueError as e:
        click.echo(f"Error: {e}.", err=True)
        sys.exit(1)
    if hook_install.codex_installed():
        try:
            hook_install.hook_command(stage, absolute=True)
        except FileNotFoundError as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(1)
    try:
        hook_install.check_files()
    except hook_install.SettingsFileError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


def _install_mailbox_hooks(stage: str) -> None:
    """Add the mailbox hook to Claude Code and, if it is installed, Codex; say what to do next.

    :param stage: The command's ``--stage``.
    """
    try:
        claude_path = hook_install.install_claude_hook(stage)
        click.echo(f"Mailbox hook written to {claude_path}", err=True)
        codex_path = hook_install.install_codex_hook(stage)
    except (hook_install.SettingsFileError, FileNotFoundError) as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    if codex_path is not None:
        click.echo(f"Mailbox hook written to {codex_path}", err=True)
        click.echo("In Codex, trust the folder when it asks,", err=True)
        click.echo('then choose "Trust all and continue" for the hook once.', err=True)
        click.echo(
            'Then register the Scantonomous server in Codex too; see "Codex" in the README.',
            err=True,
        )
    click.echo("Notices start at the second prompt of a session.", err=True)


@main.command("mailbox-off")
@click.pass_context
def mailbox_off(ctx: click.Context) -> None:
    """Turn the security mailbox off.

    Removes the mailbox hook from ``~/.claude/settings.json`` and ``~/.codex/hooks.json``
    and deletes the stage's mailbox cache. An unknown stage exits 1 before anything is
    changed. A file that cannot be edited safely is left as it was, named, and the command
    exits 1 after doing the rest.
    """
    stage = ctx.obj["stage"]
    try:
        hook_install.hook_command(stage, absolute=False)
    except ValueError as e:
        click.echo(f"Error: {e}.", err=True)
        sys.exit(1)
    failed = False
    try:
        removed = hook_install.remove_hooks()
    except hook_install.HooksNotRemovedError as e:
        removed = e.removed
        for error in e.errors:
            click.echo(f"Error: {error}", err=True)
        failed = True
    for path in removed:
        click.echo(f"Removed the mailbox hook from {path}", err=True)
    if removed:
        click.echo("Restart open Claude Code and Codex sessions to stop their notices.", err=True)
    if not removed and not failed:
        click.echo("No mailbox hook was registered.", err=True)
    try:
        mailbox_cache.clear(stage)
    except (OSError, ValueError) as e:
        click.echo(f"Error: could not delete the {stage} mailbox cache: {e}", err=True)
        failed = True
    else:
        click.echo(f"Deleted the {stage} mailbox cache.", err=True)
    if failed:
        sys.exit(1)


def _require_client_id(ctx: click.Context) -> str:
    """Get client_id from explicit flag, env var, or built-in stage default."""
    from .auth import get_default_client_id

    client_id = ctx.obj.get("client_id")
    if not client_id:
        client_id = get_default_client_id(ctx.obj["stage"])
    if not client_id:
        click.echo(
            f"Error: No client ID configured for stage '{ctx.obj['stage']}'. "
            "Pass --client-id or set SCANTONOMOUS_MCP_CLIENT_ID.",
            err=True,
        )
        sys.exit(1)
    return client_id


@main.command("mailbox-hook")
@click.pass_context
def mailbox_hook(ctx: click.Context) -> None:
    """Tell the agent about new security mailbox items (a prompt hook).

    Reads the client's hook input (one JSON object) from standard input and prints a
    short notice about the cached mailbox items of the session's repository that this
    session has not been told, or nothing. It reads no credential and uses no network. On
    the troubles it expects (bad or closed input, no git, no remote, no cache, a full disk,
    a closed output, a time limit that cannot be started) it prints nothing and exits 0,
    and it gives up after ``HOOK_TIME_LIMIT_SECONDS``.
    """
    gate = threading.Lock()
    deadline = threading.Timer(HOOK_TIME_LIMIT_SECONDS, _end_hook_silently, args=(gate,))
    deadline.daemon = True
    try:
        deadline.start()
    except RuntimeError:
        return  # no thread for the time limit: do not go on without it
    try:
        text = _mailbox_hook_text(ctx.obj["stage"])
    finally:
        deadline.cancel()
    if text and gate.acquire(blocking=False):
        try:
            click.echo(text)
        except OSError:
            # Standard output is gone (a closed pipe). End with 0 at once, skipping the
            # interpreter's final flush, which would report the same failure on stderr.
            os._exit(0)


def _end_hook_silently(gate: threading.Lock) -> None:
    """End the hook process with exit code 0, unless it has started printing.

    Whichever of the hook and this deadline takes *gate* first wins: the hook prints,
    or the process ends without printing anything. Used instead of ``signal.SIGALRM``,
    which Windows lacks.

    :param gate: The lock the hook takes before printing.
    """
    if gate.acquire(blocking=False):
        os._exit(0)


def _mailbox_hook_text(stage: str) -> str:
    """Return the notice for the session described on standard input, or ``""``.

    :param stage: The ``--stage`` the hook runs for.
    :returns: The text to print; empty on bad input, no git, no remote, no cache, a
        stage outside :data:`mailbox_cache.STAGES` or a file that cannot be written.
    :rtype: str
    """
    payload = _read_hook_input()
    if payload is None:
        return ""
    session = payload.get("session_id")
    if not isinstance(session, str):
        session = "unknown"
    cwd = payload.get("cwd")
    try:
        if not isinstance(cwd, str) or not cwd:
            cwd = os.getcwd()
        remote = _origin_remote(cwd)
        now = time.time()
        mailbox_cache.mark_hook_run(stage, now=now)
        repository = mailbox_cache.repository_from_remote(remote) if remote else None
        if repository is None:
            return ""
        cache = mailbox_cache.read_cache(stage)
        if cache is None:
            return ""
        return mailbox_cache.hook_text(
            mailbox_cache.untold_items(cache, stage, repository, session, now=now)
        )
    except (OSError, ValueError):
        return ""


def _read_hook_input() -> dict[str, object] | None:
    """Read the hook input from standard input.

    :returns: The JSON object, or ``None`` if the input is not one, including input that
        cannot be parsed at all, such as a number with too many digits, and when there is
        no standard input stream (the process started with file descriptor 0 closed).
    :rtype: dict[str, object] | None
    """
    stream: TextIO | None = click.get_text_stream("stdin")
    if stream is None:
        return None
    try:
        payload = json.loads(stream.read())
    except (OSError, ValueError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def _origin_remote(cwd: str) -> str | None:
    """Ask git for the ``origin`` remote URL of the repository at *cwd*.

    :param cwd: The session's working directory.
    :returns: The URL, or ``None`` if git is missing, fails, or takes too long.
    :rtype: str | None
    """
    git = _program_on_path("git")
    if git is None:
        return None
    try:
        result = subprocess.run(  # nosec B603 — git by absolute path, cwd passed as an argument
            [git, "-C", cwd, "remote", "get-url", "origin"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            timeout=GIT_TIME_LIMIT_SECONDS,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None
