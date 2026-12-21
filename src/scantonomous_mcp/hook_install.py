"""Register the security mailbox's prompt hook with the user's coding clients.

Claude Code reads the hook from its user settings, ``~/.claude/settings.json``; Codex reads
it only from ``~/.codex/hooks.json``, with an absolute command path. Both take the same
entry under ``hooks.UserPromptSubmit``. Each file is loaded, every other key is kept, any
earlier mailbox entry is replaced, and the result is written through a temporary file and
:func:`os.replace`. A file that cannot be edited safely is left exactly as it was.

This module uses the standard library only.
"""

from __future__ import annotations

import json
import os
import shlex
import stat
import tempfile
from pathlib import Path
from typing import Any, Final, NoReturn

from . import mailbox_cache

HOOK_TIMEOUT_SECONDS: Final[int] = 5

_PROGRAM: Final[str] = "scantonomous-mcp"
_HOOK_SUBCOMMAND: Final[str] = "mailbox-hook"
_EVENT: Final[str] = "UserPromptSubmit"
_NEW_FILE_MODE: Final[int] = 0o600
_NEW_DIR_MODE: Final[int] = 0o700


class SettingsFileError(Exception):
    """A client file that cannot be edited safely; it was left as it was.

    :param path: The file.
    :param reason: What is wrong with it, as a phrase.
    """

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{path} {reason}; it was left as it was.")
        self.path = path


class HooksNotRemovedError(Exception):
    """:func:`remove_hooks` could not edit every file; the others were still processed.

    :param removed: The files the mailbox entry was removed from.
    :param errors: One error for each file that was left as it was.
    """

    def __init__(self, removed: list[Path], errors: list[SettingsFileError]) -> None:
        super().__init__("; ".join(str(error) for error in errors))
        self.removed = removed
        self.errors = errors


class _DuplicateKeyError(ValueError):
    """A JSON object names the same key twice.

    :param key: The key.
    """

    def __init__(self, key: str) -> None:
        super().__init__(f"duplicate key {key!r}")
        self.key = key


def _home() -> Path:
    """Return the home directory, the only source of home paths in this module.

    :returns: :meth:`Path.home`.
    :rtype: Path
    """
    return Path.home()


def program_on_path(name: str) -> str | None:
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


def hook_command(stage: str, *, absolute: bool) -> str:
    """Return the command line a client runs for the hook.

    :param stage: One of :data:`mailbox_cache.STAGES`.
    :param absolute: Name the program by the resolved path :func:`program_on_path` finds,
        quoted for a shell, instead of by its name.
    :returns: ``scantonomous-mcp --stage <stage> mailbox-hook``.
    :rtype: str
    :raises ValueError: If *stage* is not in :data:`mailbox_cache.STAGES`.
    :raises FileNotFoundError: If *absolute* is set and ``scantonomous-mcp`` is not on
        ``PATH``.
    """
    if stage not in mailbox_cache.STAGES:
        raise ValueError(
            f"the mailbox works only for the stages {', '.join(sorted(mailbox_cache.STAGES))},"
            f" not {stage!r}"
        )
    program = _PROGRAM
    if absolute:
        found = program_on_path(_PROGRAM)
        if found is None:
            raise FileNotFoundError(f"{_PROGRAM} is not on PATH")
        program = shlex.quote(str(Path(found).resolve()))
    return f"{program} --stage {stage} {_HOOK_SUBCOMMAND}"


def codex_installed() -> bool:
    """Tell whether Codex is installed for this user (``~/.codex`` is a directory).

    :returns: ``True`` if :func:`install_codex_hook` would write the Codex hook.
    :rtype: bool
    """
    return _codex_hooks().parent.is_dir()


def check_files() -> None:
    """Check, writing nothing, that the files ``init --mailbox`` edits can be edited.

    Loads Claude Code's settings and, when Codex is installed, Codex's hooks file, with
    the same checks an install makes. A missing file passes.

    :raises SettingsFileError: If a file cannot be read or edited safely.
    """
    _load(_claude_settings())
    if codex_installed():
        _load(_codex_hooks())


def install_claude_hook(stage: str) -> Path:
    """Add the mailbox hook to Claude Code's user settings, replacing an earlier one.

    :param stage: One of :data:`mailbox_cache.STAGES`.
    :returns: The settings file, created with its directory if missing.
    :rtype: Path
    :raises ValueError: If *stage* is not in :data:`mailbox_cache.STAGES`.
    :raises SettingsFileError: If the file cannot be edited safely.
    """
    command = hook_command(stage, absolute=False)
    path = _claude_settings()
    _install(path, command, make_parent=True)
    return path


def install_codex_hook(stage: str) -> Path | None:
    """Add the mailbox hook to Codex's ``hooks.json``, replacing an earlier one.

    :param stage: One of :data:`mailbox_cache.STAGES`.
    :returns: The hooks file, or ``None`` (and nothing written) when ``~/.codex`` is not a
        directory.
    :rtype: Path | None
    :raises ValueError: If *stage* is not in :data:`mailbox_cache.STAGES`.
    :raises FileNotFoundError: If ``scantonomous-mcp`` is not on ``PATH``.
    :raises SettingsFileError: If the file cannot be edited safely.
    """
    if not codex_installed():
        return None
    path = _codex_hooks()
    command = hook_command(stage, absolute=True)
    _install(path, command, make_parent=False)
    return path


def remove_hooks() -> list[Path]:
    """Remove the mailbox hook from both clients' files.

    A missing file or directory is skipped. A file that cannot be edited safely is left as
    it was and the other is still processed.

    :returns: The files the hook was removed from.
    :rtype: list[Path]
    :raises HooksNotRemovedError: If a file could not be edited; it carries the files that
        were changed.
    """
    removed: list[Path] = []
    errors: list[SettingsFileError] = []
    for path in (_claude_settings(), _codex_hooks()):
        try:
            if _remove(path):
                removed.append(path)
        except SettingsFileError as e:
            errors.append(e)
    if errors:
        raise HooksNotRemovedError(removed, errors)
    return removed


def _claude_settings() -> Path:
    """Return Claude Code's user settings file."""
    return _home() / ".claude" / "settings.json"


def _codex_hooks() -> Path:
    """Return Codex's user hooks file."""
    return _home() / ".codex" / "hooks.json"


def _install(path: Path, command: str, *, make_parent: bool) -> None:
    """Write *command* as the file's only mailbox entry under ``hooks.UserPromptSubmit``.

    :raises SettingsFileError: If the file cannot be edited safely, read or written.
    """
    settings = _load(path)
    if settings is None:
        settings = {}
    hooks = settings.setdefault("hooks", {})
    groups, _ = _without_mailbox_hooks(hooks.get(_EVENT, []))
    groups.append(
        {"hooks": [{"type": "command", "command": command, "timeout": HOOK_TIMEOUT_SECONDS}]}
    )
    hooks[_EVENT] = groups
    _write(path, settings, make_parent=make_parent)


def _remove(path: Path) -> bool:
    """Remove every mailbox entry from *path*.

    :returns: ``True`` if the file was changed; ``False`` if it is missing or holds none.
    :raises SettingsFileError: If the file cannot be edited safely, read or written.
    """
    settings = _load(path)
    if settings is None or "hooks" not in settings or _EVENT not in settings["hooks"]:
        return False
    groups, changed = _without_mailbox_hooks(settings["hooks"][_EVENT])
    if not changed:
        return False
    settings["hooks"][_EVENT] = groups
    _write(path, settings, make_parent=False)
    return True


def _load(path: Path) -> dict[str, Any] | None:
    """Read a client file and check that its hooks can be edited.

    :returns: The settings, or ``None`` if the file does not exist.
    :raises SettingsFileError: If the file is not valid JSON (``NaN`` and ``Infinity``
        included), names a key twice in one object, is not an object, has a ``hooks`` that
        is not an object or a ``UserPromptSubmit`` that is not a list, or cannot be read: a
        rewrite of such a file would not keep what the user wrote.
    """
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise SettingsFileError(path, f"could not be read ({e.strerror})") from e
    try:
        settings = json.loads(
            raw, object_pairs_hook=_object_of_unique_keys, parse_constant=_refuse_constant
        )
    except _DuplicateKeyError as e:
        raise SettingsFileError(path, f"has the key {json.dumps(e.key)} more than once") from e
    except (ValueError, RecursionError) as e:
        raise SettingsFileError(path, "is not valid JSON") from e
    if not isinstance(settings, dict):
        raise SettingsFileError(path, "does not hold a JSON object")
    if "hooks" in settings:
        hooks = settings["hooks"]
        if not isinstance(hooks, dict):
            raise SettingsFileError(path, 'has a "hooks" that is not an object')
        if _EVENT in hooks and not isinstance(hooks[_EVENT], list):
            raise SettingsFileError(path, f'has a "hooks.{_EVENT}" that is not a list')
    return settings


def _object_of_unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object, refusing a key it names twice.

    :raises _DuplicateKeyError: If a key appears twice.
    """
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(key)
        result[key] = value
    return result


def _refuse_constant(name: str) -> NoReturn:
    """Refuse ``NaN``, ``Infinity`` and ``-Infinity``, which JSON does not have.

    :raises ValueError: Always.
    """
    raise ValueError(f"{name} is not JSON")


def _without_mailbox_hooks(groups: list[object]) -> tuple[list[object], bool]:
    """Drop every hook that runs our hook command, and the groups that leaves empty.

    Groups that are not shaped as ``{"hooks": [...]}`` are kept as they are.

    :returns: The remaining groups, and whether anything was dropped.
    """
    kept: list[object] = []
    changed = False
    for group in groups:
        inner = group.get("hooks") if isinstance(group, dict) else None
        if not isinstance(group, dict) or not isinstance(inner, list):
            kept.append(group)
            continue
        remaining = [hook for hook in inner if not _is_mailbox_hook(hook)]
        if len(remaining) == len(inner):
            kept.append(group)
            continue
        changed = True
        if remaining:
            kept.append({**group, "hooks": remaining})
    return kept, changed


def _is_mailbox_hook(hook: object) -> bool:
    """Tell whether *hook* is a handler running our command, as :func:`hook_command` writes it.

    The command must split into exactly ``<program> --stage <stage> mailbox-hook``, where
    the program is named ``scantonomous-mcp`` (by name or by path) and the stage is one of
    :data:`mailbox_cache.STAGES`, and must be written exactly as :func:`shlex.join` writes
    those words. So a user's own hook whose command merely contains that text, or joins it
    to another command with a shell operator, is never touched.
    """
    if not isinstance(hook, dict):
        return False
    command = hook.get("command")
    if not isinstance(command, str):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    if len(words) != 4:
        return False
    program, flag, stage, subcommand = words
    return (
        command == shlex.join(words)
        and os.path.basename(program) == _PROGRAM
        and flag == "--stage"
        and stage in mailbox_cache.STAGES
        and subcommand == _HOOK_SUBCOMMAND
    )


def _write(path: Path, settings: dict[str, Any], *, make_parent: bool) -> None:
    """Replace *path* with *settings* in one step, keeping an existing file's mode.

    A link is followed, so the file it points at is the one replaced. A new file gets mode
    0600.

    :raises SettingsFileError: If the directory or the file cannot be written.
    """
    target = path.resolve()
    try:
        if make_parent:
            target.parent.mkdir(mode=_NEW_DIR_MODE, parents=True, exist_ok=True)
        try:
            mode = stat.S_IMODE(target.stat().st_mode)
        except FileNotFoundError:
            mode = _NEW_FILE_MODE
        fd, temporary = tempfile.mkstemp(
            dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
        )
        moved = False
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(settings, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
            os.chmod(temporary, mode)
            os.replace(temporary, target)
            moved = True
        finally:
            if not moved:
                Path(temporary).unlink(missing_ok=True)
    except OSError as e:
        raise SettingsFileError(path, f"could not be written ({e.strerror})") from e
