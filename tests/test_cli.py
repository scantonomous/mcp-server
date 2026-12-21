"""Tests for the CLI entry point."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import click
import pytest
from click.testing import CliRunner

from scantonomous_mcp import auth, cli, hook_install, mailbox_cache


@pytest.fixture(autouse=True)
def mailbox_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test's mailbox directory inside its own temporary directory."""
    home = tmp_path / "mailbox-home"
    monkeypatch.setenv("SCANTONOMOUS_MAILBOX_HOME", str(home))
    return home


def test_require_client_id_prefers_explicit_value(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = SimpleNamespace(obj={"client_id": "explicit-client", "stage": "beta"})
    get_default_client_id = MagicMock(return_value="default-client")
    monkeypatch.setattr(auth, "get_default_client_id", get_default_client_id)

    assert cli._require_client_id(ctx) == "explicit-client"
    get_default_client_id.assert_not_called()


def test_require_client_id_falls_back_to_stage_default(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = SimpleNamespace(obj={"client_id": None, "stage": "beta"})
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")

    assert cli._require_client_id(ctx) == "beta-client"


def test_require_client_id_exits_when_missing(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ctx = SimpleNamespace(obj={"client_id": None, "stage": "missing"})
    monkeypatch.setattr(auth, "get_default_client_id", lambda _stage: None)

    with pytest.raises(SystemExit) as exc_info:
        cli._require_client_id(ctx)

    assert exc_info.value.code == 1
    assert "No client ID configured for stage 'missing'" in capsys.readouterr().err


def _on_path(name: str) -> str:
    """Stand in for ``cli._program_on_path``: every program is found at a fixed absolute path."""
    return os.path.join(os.path.abspath(os.sep), "opt", "bin", name)


def _must_not_run(*_args: object, **_kwargs: object) -> None:
    pytest.fail("subprocess.run was called")


@pytest.mark.skipif(os.name == "nt", reason="the stand-in tool is a POSIX shell script")
def test_program_on_path_skips_relative_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def make_tool(directory: Path, mode: int) -> Path:
        directory.mkdir()
        tool = directory / "tool"
        tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        tool.chmod(mode)
        return tool

    make_tool(tmp_path / "work", 0o755)
    monkeypatch.chdir(tmp_path / "work")
    without_tool = tmp_path / "without-tool"
    without_tool.mkdir()
    relative_entries = ["", ".", str(without_tool)]

    monkeypatch.setenv("PATH", os.pathsep.join(relative_entries))
    assert cli._program_on_path("tool") is None

    found = make_tool(tmp_path / "found", 0o755)
    monkeypatch.setenv("PATH", os.pathsep.join([*relative_entries, str(found.parent)]))
    assert cli._program_on_path("tool") == str(found)

    not_executable = make_tool(tmp_path / "not-executable", 0o600)
    monkeypatch.setenv("PATH", os.pathsep.join([str(not_executable.parent), str(found.parent)]))
    assert cli._program_on_path("tool") == str(found)


def test_kill_stale_servers_runs_pgrep_by_absolute_path(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def record(args: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(args)
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", record)

    assert cli._kill_stale_servers() == 0
    assert len(calls) == 1
    assert calls[0][0] == _on_path("pgrep")
    assert calls[0][1:] == ["-f", "scantonomous-mcp.*serve"]


def test_kill_stale_servers_returns_zero_when_pgrep_is_not_on_the_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_program_on_path", lambda _name: None)
    monkeypatch.setattr(cli.subprocess, "run", _must_not_run)

    assert cli._kill_stale_servers() == 0


def test_kill_stale_servers_counts_killed_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.os, "getpid", lambda: 100)
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout="100\n101\n102\n103\n"),
    )
    killed: list[int] = []

    def kill(pid: int, _signal: int) -> None:
        killed.append(pid)
        if pid == 102:
            raise ProcessLookupError("gone")
        if pid == 103:
            raise PermissionError("denied")

    monkeypatch.setattr(cli.os, "kill", kill)

    assert cli._kill_stale_servers() == 1
    assert killed == [101, 102, 103]


def test_kill_stale_servers_returns_zero_when_pgrep_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_pgrep(*_args, **_kwargs) -> None:
        raise FileNotFoundError("pgrep missing")

    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", missing_pgrep)

    assert cli._kill_stale_servers() == 0


def _pgrep_cannot_be_run(*_args: object, **_kwargs: object) -> None:
    raise PermissionError("pgrep")


def test_kill_stale_servers_returns_zero_when_pgrep_cannot_be_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _pgrep_cannot_be_run)

    assert cli._kill_stale_servers() == 0


def test_login_uses_default_prod_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    calls: dict[str, object] = {}

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            calls["init"] = {"client_id": client_id, "stage": stage}

        def login(self) -> None:
            calls["login"] = True

    monkeypatch.setattr(auth, "AuthManager", DummyManager)
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: 0)
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")

    result = runner.invoke(cli.main, ["login"])

    assert result.exit_code == 0
    assert calls == {
        "init": {"client_id": "prod-client", "stage": "prod"},
        "login": True,
    }
    assert "Authenticated successfully." in result.output


def test_logout_constructs_auth_manager(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    calls: dict[str, object] = {}

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            calls["init"] = {"client_id": client_id, "stage": stage}

        def logout(self) -> None:
            calls["logout"] = True

    monkeypatch.setattr(auth, "AuthManager", DummyManager)
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: 0)

    result = runner.invoke(cli.main, ["--stage", "beta", "--client-id", "explicit", "logout"])

    assert result.exit_code == 0
    assert calls == {
        "init": {"client_id": "explicit", "stage": "beta"},
        "logout": True,
    }
    assert "Logged out." in result.output


def test_status_reports_authenticated(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            self.client_id = client_id
            self.stage = stage

        def get_access_token(self) -> str:
            return "token"

    monkeypatch.setattr(auth, "AuthManager", DummyManager)

    result = runner.invoke(cli.main, ["--client-id", "explicit", "status"])

    assert result.exit_code == 0
    assert "Authenticated." in result.output


def test_status_reports_auth_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            self.client_id = client_id
            self.stage = stage

        def get_access_token(self) -> str:
            raise auth.AuthError("missing login")

    monkeypatch.setattr(auth, "AuthManager", DummyManager)

    result = runner.invoke(cli.main, ["--client-id", "explicit", "status"])

    assert result.exit_code == 1
    assert "Not authenticated: missing login" in result.output


def test_serve_creates_server_and_runs_stdio_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    captured: dict[str, object] = {}

    class FakeServer:
        async def run(self, read_stream: str, write_stream: str, init_options: str) -> None:
            captured["run"] = {
                "read_stream": read_stream,
                "write_stream": write_stream,
                "init_options": init_options,
            }

        def create_initialization_options(self) -> str:
            return "init-options"

    class FakeStdioServer:
        async def __aenter__(self) -> tuple[str, str]:
            return ("read-stream", "write-stream")

        async def __aexit__(self, exc_type, exc, tb) -> bool:
            return False

    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")
    monkeypatch.setattr(
        "scantonomous_mcp.server.create_server",
        lambda client_id, stage: (
            captured.update({"create_server": {"client_id": client_id, "stage": stage}})
            or FakeServer()
        ),
    )
    monkeypatch.setattr("mcp.server.stdio.stdio_server", lambda: FakeStdioServer())

    result = runner.invoke(cli.main, ["serve"])

    assert result.exit_code == 0
    assert captured == {
        "create_server": {"client_id": "prod-client", "stage": "prod"},
        "run": {
            "read_stream": "read-stream",
            "write_stream": "write-stream",
            "init_options": "init-options",
        },
    }


def test_init_writes_global_config_without_explicit_client_id(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    config_path = tmp_path / ".claude.json"
    config_path.write_text(
        json.dumps({"mcpServers": {"existing": {"command": "existing", "args": ["serve"]}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: 0)
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")
    monkeypatch.setattr(cli.os.path, "expanduser", lambda _path: str(config_path))

    result = runner.invoke(cli.main, ["init"])

    assert result.exit_code == 0
    written = json.loads(config_path.read_text(encoding="utf-8"))
    assert written == {
        "mcpServers": {
            "existing": {"command": "existing", "args": ["serve"]},
            "scantonomous": {
                "command": "scantonomous-mcp",
                "args": ["--stage", "prod", "serve"],
            },
        }
    }
    assert f"MCP server config written to {config_path}" in result.output
    assert "Restart Claude Code to pick up the new MCP server configuration." in result.output


def test_init_writes_local_config_with_explicit_client_id(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    config_path = tmp_path / ".claude.json"
    config_path.write_text(json.dumps({"foo": "bar"}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: 0)

    result = runner.invoke(
        cli.main,
        ["--stage", "beta", "--client-id", "explicit", "init", "--local"],
    )

    assert result.exit_code == 0
    written = json.loads(config_path.read_text(encoding="utf-8"))
    assert written == {
        "foo": "bar",
        "mcpServers": {
            "scantonomous": {
                "command": "scantonomous-mcp",
                "args": ["--stage", "beta", "--client-id", "explicit", "serve"],
            }
        },
    }


REPOSITORY = "github.com/acme/web"


def _finding_id(number: int) -> str:
    return f"fnd_{number:024x}"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _write_fresh_cache(stage: str, *items: tuple[int, str]) -> None:
    mailbox_cache.write_cache(
        stage,
        mailbox_cache.Cache(
            etag=None,
            fetched_at=time.time(),
            items=tuple(
                mailbox_cache.CachedItem(
                    id=_finding_id(number),
                    repository=repository,
                    severity="high",
                    created_at=_now_iso(),
                )
                for number, repository in items
            ),
        ),
    )


def _fake_git(remote: str, calls: list[dict[str, object]]):
    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append({"args": args, **kwargs})
        return subprocess.CompletedProcess(args, 0, stdout=remote + "\n", stderr="")

    return run


def _hook_input(session_id: object = "session-1", cwd: object = "/work/web") -> str:
    return json.dumps({"session_id": session_id, "cwd": cwd, "prompt": "hello"})


def test_origin_remote_runs_git_by_absolute_path(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _fake_git("git@github.com:Acme/Web.git", calls))

    assert cli._origin_remote("/work/web") == "git@github.com:Acme/Web.git"
    assert len(calls) == 1
    args = calls[0]["args"]
    assert isinstance(args, list)
    assert args[0] == _on_path("git")
    assert args[1:] == ["-C", "/work/web", "remote", "get-url", "origin"]


def test_origin_remote_is_none_when_git_is_not_on_the_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_program_on_path", lambda _name: None)
    monkeypatch.setattr(cli.subprocess, "run", _must_not_run)

    assert cli._origin_remote("/work/web") is None


def test_hook_prints_for_its_repository_only(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    _write_fresh_cache("dev", (1, REPOSITORY), (2, "github.com/acme/api"))
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _fake_git("git@github.com:Acme/Web.git", calls))

    first = runner.invoke(cli.main, ["--stage", "dev", "mailbox-hook"], input=_hook_input())

    assert first.exit_code == 0
    assert _finding_id(1) in first.output
    assert _finding_id(2) not in first.output
    assert first.output.startswith(
        "Scantonomous security mailbox: 1 new item for this repository (1 high).\n"
    )
    assert calls[0]["args"] == [_on_path("git"), "-C", "/work/web", "remote", "get-url", "origin"]
    assert calls[0]["timeout"] == 2
    assert calls[0].get("shell", False) is False
    assert mailbox_cache.hook_ran_within("dev", 60, now=time.time())

    second = runner.invoke(cli.main, ["--stage", "dev", "mailbox-hook"], input=_hook_input())

    assert second.exit_code == 0
    assert second.output == ""


def test_hook_falls_back_to_unknown_session_and_working_directory(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    _write_fresh_cache("dev", (1, REPOSITORY))
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _fake_git("https://github.com/acme/web", calls))
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(
        cli.main, ["--stage", "dev", "mailbox-hook"], input=_hook_input(session_id=7, cwd="")
    )

    assert result.exit_code == 0
    assert _finding_id(1) in result.output
    assert calls[0]["args"] == [
        _on_path("git"),
        "-C",
        str(tmp_path),
        "remote",
        "get-url",
        "origin",
    ]
    told = mailbox_cache.mailbox_dir("dev") / "told"
    assert [marker.name.split("-fnd_")[0] for marker in told.iterdir()] == ["unknown"]


def test_hook_is_silent_on_trouble(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _fake_git("git@github.com:Acme/Web.git", calls))

    def invoke(stdin: str, *args: str) -> None:
        result = runner.invoke(cli.main, [*args, "mailbox-hook"], input=stdin)
        assert result.exit_code == 0, result.output
        assert result.output == ""
        assert result.exception is None or isinstance(result.exception, SystemExit)

    invoke(_hook_input(), "--stage", "dev")  # no cache

    _write_fresh_cache("dev", (1, REPOSITORY))
    invoke("{not json", "--stage", "dev")
    invoke("[1, 2]", "--stage", "dev")
    invoke(_hook_input(), "--stage", "staging")

    def git_missing(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError("git")

    def git_hangs(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="git", timeout=2)

    def no_remote(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 2, stdout="", stderr="error: No such remote")

    for failing_git in (git_missing, git_hangs, no_remote):
        monkeypatch.setattr(cli.subprocess, "run", failing_git)
        invoke(_hook_input(), "--stage", "dev")

    monkeypatch.setattr(cli.subprocess, "run", _fake_git("git@github.com:Acme/Web.git", calls))
    directory = mailbox_cache.mailbox_dir("dev")
    (directory / "told").write_text("not a directory", encoding="utf-8")
    invoke(_hook_input(), "--stage", "dev")  # a marker cannot be made

    (directory / "cache.json").write_text(
        '{"etag": null, "fetched_at": 1' + "0" * 400 + ', "items": []}', encoding="utf-8"
    )
    invoke(_hook_input(), "--stage", "dev")  # a number too large for a float


def test_hook_is_silent_without_a_home_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _fake_git("git@github.com:Acme/Web.git", calls))

    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", no_home)
    monkeypatch.delenv("SCANTONOMOUS_MAILBOX_HOME")

    result = runner.invoke(cli.main, ["--stage", "dev", "mailbox-hook"], input=_hook_input())

    assert result.exit_code == 0
    assert result.output == ""
    assert calls, "the hook should have reached git before the mailbox directory"


def test_hook_gives_up_after_its_time_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    _write_fresh_cache("dev", (1, REPOSITORY))
    exits: list[int] = []
    expired = threading.Event()

    def record_exit(code: int) -> None:
        exits.append(code)
        expired.set()

    def slow_git(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        expired.wait(timeout=5)
        return subprocess.CompletedProcess(args, 0, stdout="git@github.com:Acme/Web.git\n")

    monkeypatch.setattr(cli, "HOOK_TIME_LIMIT_SECONDS", 0.05)
    monkeypatch.setattr(cli.os, "_exit", record_exit)
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", slow_git)

    result = runner.invoke(cli.main, ["--stage", "dev", "mailbox-hook"], input=_hook_input())

    assert exits == [0]
    assert result.exit_code == 0
    assert result.output == ""


def test_hook_is_silent_when_its_time_limit_cannot_be_started(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    _write_fresh_cache("dev", (1, REPOSITORY))
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _fake_git("git@github.com:Acme/Web.git", calls))

    def cannot_start(_timer: threading.Timer) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Timer, "start", cannot_start)

    result = runner.invoke(cli.main, ["--stage", "dev", "mailbox-hook"], input=_hook_input())

    assert result.exit_code == 0, result.output
    assert result.output == ""
    told = mailbox_cache.mailbox_dir("dev") / "told"
    assert not told.exists() or not any(told.iterdir())


def test_hook_is_silent_on_an_oversized_number_in_its_input() -> None:
    runner = CliRunner()
    _write_fresh_cache("dev", (1, REPOSITORY))

    result = runner.invoke(
        cli.main, ["--stage", "dev", "mailbox-hook"], input='{"session_id": ' + "1" * 5000 + "}"
    )

    assert result.exit_code == 0
    assert result.output == ""
    assert result.exception is None or isinstance(result.exception, SystemExit)


@pytest.mark.skipif(os.name == "nt", reason="the stand-in git is a POSIX shell script")
def test_hook_exits_0_when_its_output_is_closed(mailbox_home: Path, tmp_path: Path) -> None:
    mailbox_cache.write_cache(
        "dev",
        mailbox_cache.Cache(
            etag=None,
            fetched_at=time.time(),
            items=(
                mailbox_cache.CachedItem(
                    id=_finding_id(1),
                    repository=REPOSITORY,
                    severity="critical",
                    created_at=_now_iso(),
                ),
            ),
        ),
    )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_git = bin_dir / "git"
    fake_git.write_text("#!/bin/sh\necho git@github.com:Acme/Web.git\n", encoding="utf-8")
    fake_git.chmod(0o755)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["SCANTONOMOUS_MAILBOX_HOME"] = str(mailbox_home)
    script = "from scantonomous_mcp.cli import main\nmain(['--stage', 'dev', 'mailbox-hook'])\n"
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        result = subprocess.run(
            [sys.executable, "-c", script],
            input=_hook_input(cwd=str(tmp_path)),
            stdout=write_end,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=tmp_path,
            timeout=60,
            check=False,
        )
    finally:
        os.close(write_end)

    assert result.returncode == 0, result.stderr
    assert result.stderr == ""


@pytest.mark.skipif(os.name == "nt", reason="file descriptor 0 is closed with os.close")
def test_hook_exits_0_when_its_input_is_closed(mailbox_home: Path, tmp_path: Path) -> None:
    _write_fresh_cache("dev", (1, REPOSITORY))
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["SCANTONOMOUS_MAILBOX_HOME"] = str(mailbox_home)
    script = "from scantonomous_mcp.cli import main\nmain(['--stage', 'dev', 'mailbox-hook'])\n"

    def close_stdin() -> None:
        os.close(0)

    result = subprocess.run(  # noqa: PLW1509 — closes fd 0 in the child only
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
        check=False,
        preexec_fn=close_stdin,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert result.stderr == ""


def test_login_and_logout_clear_the_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    events: list[str] = []

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            self.stage = stage

        def login(self) -> None:
            events.append("login")

        def logout(self) -> None:
            events.append("logout")

    real_clear = mailbox_cache.clear

    def recording_clear(stage: str) -> None:
        events.append(f"clear:{stage}")
        real_clear(stage)

    def recording_kill() -> int:
        events.append("kill")
        return 0

    monkeypatch.setattr(auth, "AuthManager", DummyManager)
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")
    monkeypatch.setattr(cli, "_kill_stale_servers", recording_kill)
    monkeypatch.setattr(mailbox_cache, "clear", recording_clear)
    clears = [f"clear:{stage}" for stage in sorted(mailbox_cache.STAGES)]

    for command, expected in (
        ("login", ["kill", "login", "kill", *clears]),
        ("logout", ["logout", "kill", *clears]),
    ):
        events.clear()
        for stage in mailbox_cache.STAGES:
            _write_fresh_cache(stage, (1, REPOSITORY))

        result = runner.invoke(cli.main, ["--stage", "dev", command])

        assert result.exit_code == 0, result.output
        assert events == expected
        for stage in mailbox_cache.STAGES:
            assert not mailbox_cache.mailbox_dir(stage).exists()


def test_logout_clears_the_cache_when_pgrep_cannot_be_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    events: list[str] = []

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            self.stage = stage

        def logout(self) -> None:
            events.append("logout")

    monkeypatch.setattr(auth, "AuthManager", DummyManager)
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")
    monkeypatch.setattr(cli, "_program_on_path", _on_path)
    monkeypatch.setattr(cli.subprocess, "run", _pgrep_cannot_be_run)
    _write_fresh_cache("dev", (1, REPOSITORY))
    _write_fresh_cache("prod", (1, REPOSITORY))

    result = runner.invoke(cli.main, ["--stage", "dev", "logout"])

    assert result.exit_code == 0, result.output
    assert events == ["logout"]
    for stage in mailbox_cache.STAGES:
        assert not mailbox_cache.mailbox_dir(stage).exists()


def test_logout_keeps_a_mailbox_reached_through_a_link(
    mailbox_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()

    class DummyManager:
        def __init__(self, client_id: str, stage: str) -> None:
            self.stage = stage

        def logout(self) -> None:
            pass

    monkeypatch.setattr(auth, "AuthManager", DummyManager)
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: 0)
    elsewhere = tmp_path / "elsewhere"
    notes = elsewhere / "dev" / "notes.txt"
    notes.parent.mkdir(parents=True)
    notes.write_text("keep me", encoding="utf-8")
    (mailbox_home / ".scantonomous").mkdir(parents=True)
    (mailbox_home / ".scantonomous" / "mailbox").symlink_to(elsewhere, target_is_directory=True)

    result = runner.invoke(cli.main, ["--stage", "dev", "logout"])

    assert result.exit_code == 0, result.output
    assert "Could not clear the dev mailbox cache" in result.output
    assert notes.exists()


@pytest.mark.skipif(os.name == "nt", reason="the stand-in git is a POSIX shell script")
def test_hook_loads_no_credential_code(mailbox_home: Path, tmp_path: Path) -> None:
    _write_fresh_cache("dev", (1, REPOSITORY))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_git = bin_dir / "git"
    fake_git.write_text("#!/bin/sh\necho git@github.com:Acme/Web.git\n", encoding="utf-8")
    fake_git.chmod(0o755)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["SCANTONOMOUS_MAILBOX_HOME"] = str(mailbox_home)
    script = (
        "import json, sys\n"
        "from scantonomous_mcp import cli\n"
        "cli.main.main(args=['--stage', 'dev', 'mailbox-hook'], standalone_mode=False)\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )

    result = subprocess.run(
        [sys.executable, "-c", script],
        input=_hook_input(cwd=str(tmp_path)),
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    *hook_lines, modules_line = result.stdout.splitlines()
    assert _finding_id(1) in "\n".join(hook_lines)
    modules = set(json.loads(modules_line))
    assert "scantonomous_mcp.cli" in modules
    assert not {"keyring", "httpx", "scantonomous_mcp.auth"} & modules


MAILBOX_HOOK = "scantonomous-mcp --stage dev mailbox-hook"
CODEX_SERVER_LINE = 'register the Scantonomous server in Codex too; see "Codex" in the README'
RESTART_LINE = "Restart open Claude Code and Codex sessions to stop their notices."


@pytest.fixture
def client_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home directory for the clients' files, with a stand-in ``scantonomous-mcp``.

    Every home path ``init`` and ``hook_install`` use points inside it, so no test reads
    or writes the real ``~/.claude.json``, ``~/.claude`` or ``~/.codex``.
    """
    home = tmp_path / "home"
    home.mkdir()
    program = tmp_path / "bin" / "scantonomous-mcp"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)
    monkeypatch.setattr(hook_install, "_home", lambda: home)
    monkeypatch.setattr(cli.os.path, "expanduser", lambda path: str(home / path.removeprefix("~/")))
    monkeypatch.setattr(
        hook_install.shutil,
        "which",
        lambda name: str(program) if name == "scantonomous-mcp" else None,
    )
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: 0)
    monkeypatch.setattr(auth, "get_default_client_id", lambda stage: f"{stage}-client")
    return home


def _hook_commands(path: Path) -> list[str]:
    settings = json.loads(path.read_text(encoding="utf-8"))
    return [
        hook["command"]
        for group in settings.get("hooks", {}).get("UserPromptSubmit", [])
        for hook in group["hooks"]
    ]


def test_codex_hook_uses_an_absolute_path(client_home: Path, tmp_path: Path) -> None:
    runner = CliRunner()

    result = runner.invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])

    assert result.exit_code == 0, result.output
    assert _hook_commands(client_home / ".claude" / "settings.json") == [MAILBOX_HOOK]
    assert not (client_home / ".codex").exists()
    assert CODEX_SERVER_LINE not in result.output
    assert "Notices start at the second prompt of a session." in result.output

    (client_home / ".codex").mkdir()

    result = runner.invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])

    assert result.exit_code == 0, result.output
    codex_hooks = client_home / ".codex" / "hooks.json"
    resolved = str((tmp_path / "bin" / "scantonomous-mcp").resolve())
    assert _hook_commands(codex_hooks) == [f"{resolved} --stage dev mailbox-hook"]
    assert f"Mailbox hook written to {codex_hooks}" in result.output
    assert CODEX_SERVER_LINE in result.output
    assert 'choose "Trust all and continue" for the hook once' in result.output
    assert "trust the folder" in result.output
    assert json.loads((client_home / ".claude.json").read_text(encoding="utf-8")) == {
        "mcpServers": {
            "scantonomous": {"command": "scantonomous-mcp", "args": ["--stage", "dev", "serve"]}
        }
    }


def test_codex_hook_needs_the_program_on_the_path(
    client_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (client_home / ".codex").mkdir()
    monkeypatch.setattr(hook_install.shutil, "which", lambda _name: None)

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])

    assert result.exit_code == 1
    assert "scantonomous-mcp is not on PATH" in result.output
    assert not (client_home / ".claude.json").exists()
    assert not (client_home / ".claude" / "settings.json").exists()
    assert not (client_home / ".codex" / "hooks.json").exists()


def test_malformed_settings_are_not_overwritten(client_home: Path) -> None:
    settings = client_home / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_bytes(b"{")
    runner = CliRunner()

    for args in (["--stage", "dev", "init", "--mailbox"], ["--stage", "dev", "mailbox-off"]):
        result = runner.invoke(cli.main, args)

        assert result.exit_code == 1, result.output
        assert str(settings) in result.output
        assert settings.read_bytes() == b"{"


def test_off_removes_everything(client_home: Path) -> None:
    runner = CliRunner()
    (client_home / ".codex").mkdir()
    result = runner.invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])
    assert result.exit_code == 0, result.output
    claude_settings = client_home / ".claude" / "settings.json"
    codex_hooks = client_home / ".codex" / "hooks.json"
    for path in (claude_settings, codex_hooks):
        settings = json.loads(path.read_text(encoding="utf-8"))
        settings["hooks"]["UserPromptSubmit"].insert(
            0, {"hooks": [{"type": "command", "command": "other-hook"}]}
        )
        settings["hooks"]["Stop"] = [{"hooks": [{"type": "command", "command": "on-stop"}]}]
        path.write_text(json.dumps(settings), encoding="utf-8")
    _write_fresh_cache("dev", (1, REPOSITORY))
    _write_fresh_cache("beta", (2, REPOSITORY))

    result = runner.invoke(cli.main, ["--stage", "dev", "mailbox-off"])

    assert result.exit_code == 0, result.output
    for path in (claude_settings, codex_hooks):
        assert json.loads(path.read_text(encoding="utf-8")) == {
            "hooks": {
                "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "other-hook"}]}],
                "Stop": [{"hooks": [{"type": "command", "command": "on-stop"}]}],
            }
        }
        assert f"Removed the mailbox hook from {path}" in result.output
    assert RESTART_LINE in result.output
    assert not mailbox_cache.mailbox_dir("dev").exists()
    assert mailbox_cache.mailbox_dir("beta").exists()

    result = runner.invoke(cli.main, ["--stage", "dev", "mailbox-off"])

    assert result.exit_code == 0, result.output
    assert "Removed the mailbox hook" not in result.output
    assert RESTART_LINE not in result.output


def test_off_without_any_client_file(client_home: Path) -> None:
    _write_fresh_cache("dev", (1, REPOSITORY))

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "mailbox-off"])

    assert result.exit_code == 0, result.output
    assert not mailbox_cache.mailbox_dir("dev").exists()
    assert list(client_home.iterdir()) == []
    assert RESTART_LINE not in result.output


def test_off_keeps_a_malformed_file_and_cleans_the_other(client_home: Path) -> None:
    claude_settings = client_home / ".claude" / "settings.json"
    claude_settings.parent.mkdir()
    claude_settings.write_bytes(b"{")
    codex_hooks = client_home / ".codex" / "hooks.json"
    codex_hooks.parent.mkdir()
    codex_hooks.write_text(
        json.dumps(
            {
                "hooks": {
                    "UserPromptSubmit": [
                        {"hooks": [{"type": "command", "command": f"/x/{MAILBOX_HOOK}"}]}
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    _write_fresh_cache("dev", (1, REPOSITORY))

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "mailbox-off"])

    assert result.exit_code == 1, result.output
    assert str(claude_settings) in result.output
    assert claude_settings.read_bytes() == b"{"
    assert json.loads(codex_hooks.read_text(encoding="utf-8")) == {
        "hooks": {"UserPromptSubmit": []}
    }
    assert not mailbox_cache.mailbox_dir("dev").exists()


def test_off_checks_the_stage_before_changing_anything(client_home: Path) -> None:
    runner = CliRunner()
    (client_home / ".codex").mkdir()
    result = runner.invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])
    assert result.exit_code == 0, result.output
    files = (client_home / ".claude" / "settings.json", client_home / ".codex" / "hooks.json")
    before = [path.read_bytes() for path in files]

    result = runner.invoke(cli.main, ["--stage", "nope", "mailbox-off"])

    assert result.exit_code == 1, result.output
    assert "not 'nope'" in result.output
    assert "Removed the mailbox hook" not in result.output
    assert [path.read_bytes() for path in files] == before


def test_init_without_the_flag_is_unchanged(client_home: Path) -> None:
    (client_home / ".codex").mkdir()

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "init"])

    assert result.exit_code == 0, result.output
    assert (client_home / ".claude.json").exists()
    assert not (client_home / ".claude").exists()
    assert list((client_home / ".codex").iterdir()) == []
    assert "mailbox" not in result.output.lower()


def test_mailbox_needs_macos_or_linux(client_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (client_home / ".codex").mkdir()
    monkeypatch.setattr(cli.sys, "platform", "win32")

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])

    assert result.exit_code == 1
    assert "macOS and Linux only" in result.output
    assert not (client_home / ".claude.json").exists()
    assert not (client_home / ".claude").exists()
    assert list((client_home / ".codex").iterdir()) == []


def test_mailbox_needs_a_known_stage(client_home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["--stage", "nope", "init", "--mailbox"])

    assert result.exit_code == 1
    assert "nope" in result.output
    assert list(client_home.iterdir()) == []


def test_init_mailbox_checks_the_claude_settings_before_writing(
    client_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = client_home / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_bytes(b"{")
    stops: list[str] = []
    monkeypatch.setattr(cli, "_kill_stale_servers", lambda: stops.append("kill") or 0)

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])

    assert result.exit_code == 1, result.output
    assert str(settings) in result.output
    assert settings.read_bytes() == b"{"
    assert not (client_home / ".claude.json").exists()
    assert stops == []


def test_init_mailbox_checks_the_codex_hooks_before_writing(client_home: Path) -> None:
    codex_hooks = client_home / ".codex" / "hooks.json"
    codex_hooks.parent.mkdir()
    codex_hooks.write_bytes(b"{")

    result = CliRunner().invoke(cli.main, ["--stage", "dev", "init", "--mailbox"])

    assert result.exit_code == 1, result.output
    assert str(codex_hooks) in result.output
    assert codex_hooks.read_bytes() == b"{"
    assert not (client_home / ".claude" / "settings.json").exists()
    assert not (client_home / ".claude.json").exists()
