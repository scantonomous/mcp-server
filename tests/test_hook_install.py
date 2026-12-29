"""Tests for registering the mailbox prompt hook with Claude Code and Codex."""

from __future__ import annotations

import json
import os
import shlex
import stat
from pathlib import Path

import pytest

from scantonomous_mcp import hook_install, mailbox_cache


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every home path of these tests inside the test's temporary directory."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(hook_install, "_home", lambda: home)
    monkeypatch.setattr(os.path, "expanduser", lambda path: str(home / path.removeprefix("~/")))
    monkeypatch.setenv(mailbox_cache.MAILBOX_HOME_ENV, str(tmp_path / "mailbox-home"))
    return home


@pytest.fixture
def program(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A stand-in ``scantonomous-mcp``, alone on ``PATH``, in a directory with a space."""
    directory = tmp_path / "tool bin"
    directory.mkdir()
    executable = _stand_in(directory)
    monkeypatch.setenv("PATH", str(directory))
    return executable


def _stand_in(directory: Path, mode: int = 0o755) -> Path:
    executable = directory / "scantonomous-mcp"
    executable.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.chmod(mode)
    return executable


def _mailbox_entry(command: str) -> dict[str, object]:
    return {"hooks": [{"type": "command", "command": command, "timeout": 5}]}


def test_hook_command_shapes(program: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert (
        hook_install.hook_command("dev", absolute=False)
        == "scantonomous-mcp --stage dev mailbox-hook"
    )

    absolute = hook_install.hook_command("beta", absolute=True)
    quoted = shlex.quote(str(program.resolve()))
    assert quoted.startswith("'")  # the stand-in's path has a space
    assert absolute == f"{quoted} --stage beta mailbox-hook"

    empty = program.parent.parent / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    with pytest.raises(FileNotFoundError, match="scantonomous-mcp"):
        hook_install.hook_command("dev", absolute=True)

    with pytest.raises(ValueError, match="nope"):
        hook_install.hook_command("nope", absolute=False)


def test_absolute_command_names_the_target_of_a_link(
    program: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    links = tmp_path / "links"
    links.mkdir()
    link = links / "scantonomous-mcp"
    link.symlink_to(program)
    monkeypatch.setenv("PATH", str(links))

    command = hook_install.hook_command("dev", absolute=True)

    assert command == f"{shlex.quote(str(program.resolve()))} --stage dev mailbox-hook"
    assert not command.startswith(shlex.quote(str(link)))


def test_absolute_command_skips_relative_path_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    relative = tmp_path / "relative"
    relative.mkdir()
    _stand_in(relative)
    absolute = tmp_path / "absolute"
    absolute.mkdir()
    program = _stand_in(absolute)
    monkeypatch.chdir(tmp_path)

    monkeypatch.setenv("PATH", os.pathsep.join(["relative", str(absolute)]))
    assert (
        hook_install.hook_command("dev", absolute=True)
        == f"{shlex.quote(str(program.resolve()))} --stage dev mailbox-hook"
    )

    monkeypatch.setenv("PATH", "relative")
    with pytest.raises(FileNotFoundError, match="scantonomous-mcp"):
        hook_install.hook_command("dev", absolute=True)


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
    assert hook_install.program_on_path("tool") is None

    found = make_tool(tmp_path / "found", 0o755)
    monkeypatch.setenv("PATH", os.pathsep.join([*relative_entries, str(found.parent)]))
    assert hook_install.program_on_path("tool") == str(found)

    not_executable = make_tool(tmp_path / "not-executable", 0o600)
    monkeypatch.setenv("PATH", os.pathsep.join([str(not_executable.parent), str(found.parent)]))
    assert hook_install.program_on_path("tool") == str(found)


def test_claude_hook_is_added_once(home: Path) -> None:
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir()
    other_group = {"hooks": [{"type": "command", "command": "other-hook"}]}
    pre_tool = [{"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}]
    original = {
        "model": "opus",
        "permissions": {"allow": ["Bash(ls)"]},
        "hooks": {"PreToolUse": pre_tool, "UserPromptSubmit": [other_group]},
    }
    settings.write_text(json.dumps(original), encoding="utf-8")
    settings.chmod(0o644)

    assert hook_install.install_claude_hook("dev") == settings
    assert hook_install.install_claude_hook("beta") == settings

    written = json.loads(settings.read_text(encoding="utf-8"))
    assert written == {
        "model": "opus",
        "permissions": {"allow": ["Bash(ls)"]},
        "hooks": {
            "PreToolUse": pre_tool,
            "UserPromptSubmit": [
                other_group,
                _mailbox_entry("scantonomous-mcp --stage beta mailbox-hook"),
            ],
        },
    }
    assert stat.S_IMODE(settings.stat().st_mode) == 0o644
    assert [p.name for p in settings.parent.iterdir()] == ["settings.json"]


def test_claude_hook_creates_a_private_settings_file(home: Path) -> None:
    settings = hook_install.install_claude_hook("prod")

    assert settings == home / ".claude" / "settings.json"
    assert json.loads(settings.read_text(encoding="utf-8")) == {
        "hooks": {
            "UserPromptSubmit": [_mailbox_entry("scantonomous-mcp --stage prod mailbox-hook")]
        }
    }
    assert stat.S_IMODE(settings.stat().st_mode) == 0o600


def test_codex_hook_is_skipped_without_a_codex_directory(home: Path, program: Path) -> None:
    assert hook_install.install_codex_hook("dev") is None
    assert not (home / ".codex").exists()


def test_remove_hooks_keeps_a_group_with_other_hooks(home: Path) -> None:
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir()
    shared = {
        "hooks": [
            {"type": "command", "command": "other-hook"},
            {"type": "command", "command": "scantonomous-mcp --stage dev mailbox-hook"},
        ]
    }
    settings.write_text(json.dumps({"hooks": {"UserPromptSubmit": [shared]}}), encoding="utf-8")

    assert hook_install.remove_hooks() == [settings]
    assert json.loads(settings.read_text(encoding="utf-8")) == {
        "hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "other-hook"}]}]}
    }
    assert hook_install.remove_hooks() == []


def test_only_our_own_hook_is_replaced_or_removed(home: Path) -> None:
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir()
    user_group = {"hooks": [{"type": "command", "command": "~/bin/gmail-mailbox-hook.sh"}]}
    absolute = f"{shlex.quote('/opt/my tools/scantonomous-mcp')} --stage prod mailbox-hook"
    settings.write_text(
        json.dumps(
            {
                "hooks": {
                    "UserPromptSubmit": [
                        user_group,
                        _mailbox_entry("scantonomous-mcp --stage dev mailbox-hook"),
                        _mailbox_entry(absolute),
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    hook_install.install_claude_hook("beta")

    assert json.loads(settings.read_text(encoding="utf-8"))["hooks"]["UserPromptSubmit"] == [
        user_group,
        _mailbox_entry("scantonomous-mcp --stage beta mailbox-hook"),
    ]

    assert hook_install.remove_hooks() == [settings]
    assert json.loads(settings.read_text(encoding="utf-8")) == {
        "hooks": {"UserPromptSubmit": [user_group]}
    }
    assert hook_install.remove_hooks() == []


def test_only_the_exact_hook_command_is_ours(home: Path) -> None:
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir()
    user_groups = [
        _mailbox_entry("scantonomous-mcp status && echo mailbox-hook"),
        _mailbox_entry("scantonomous-mcp --stage nope mailbox-hook"),
        _mailbox_entry("scantonomous-mcp --client dev mailbox-hook"),
        _mailbox_entry("log-prompt&&/opt/scantonomous-mcp --stage dev mailbox-hook"),
    ]
    program = shlex.quote("/opt/my tools/scantonomous-mcp")
    for stage in sorted(mailbox_cache.STAGES):
        ours = [
            _mailbox_entry(f"scantonomous-mcp --stage {stage} mailbox-hook"),
            _mailbox_entry(f"{program} --stage {stage} mailbox-hook"),
        ]
        settings.write_text(
            json.dumps({"hooks": {"UserPromptSubmit": user_groups + ours}}), encoding="utf-8"
        )

        hook_install.install_claude_hook(stage)

        assert json.loads(settings.read_text(encoding="utf-8"))["hooks"]["UserPromptSubmit"] == [
            *user_groups,
            _mailbox_entry(f"scantonomous-mcp --stage {stage} mailbox-hook"),
        ]

        settings.write_text(
            json.dumps({"hooks": {"UserPromptSubmit": user_groups + ours}}), encoding="utf-8"
        )

        assert hook_install.remove_hooks() == [settings]
        assert json.loads(settings.read_text(encoding="utf-8")) == {
            "hooks": {"UserPromptSubmit": user_groups}
        }
        assert hook_install.remove_hooks() == []


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        ("{", "is not valid JSON"),
        ("[]", "does not hold a JSON object"),
        ('{"hooks": []}', 'has a "hooks" that is not an object'),
        ('{"hooks": null}', 'has a "hooks" that is not an object'),
        ('{"hooks": {"UserPromptSubmit": {}}}', 'has a "hooks.UserPromptSubmit" that is not a list'),
        ('{"x": NaN}', "is not valid JSON"),
        ('{"x": -Infinity}', "is not valid JSON"),
        ('{"x": 1, "x": 2}', 'has the key "x" more than once'),
        (
            '{"permissions": {"allow": [{"a": 1, "b": 2, "a": 3}]}}',
            'has the key "a" more than once',
        ),
    ],
)
def test_unsafe_settings_are_left_alone(home: Path, content: str, reason: str) -> None:
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_bytes(content.encode())

    with pytest.raises(hook_install.SettingsFileError) as raised:
        hook_install.install_claude_hook("dev")
    assert raised.value.path == settings
    assert str(raised.value) == f"{settings} {reason}; it was left as it was."

    with pytest.raises(hook_install.HooksNotRemovedError) as not_removed:
        hook_install.remove_hooks()
    assert [error.path for error in not_removed.value.errors] == [settings]
    assert not_removed.value.removed == []

    assert settings.read_bytes() == content.encode()
    assert [p.name for p in settings.parent.iterdir()] == ["settings.json"]
