# Scantonomous MCP Server

MCP (Model Context Protocol) server that connects AI agents to the Scantonomous security scanning platform. Agents can initiate scans, explore findings, apply fixes, and triage issues autonomously.

## Prerequisites

- Python 3.13+
- A Scantonomous account on the target stage (dev, beta, prod)

## Installation

```bash
uv tool install git+https://github.com/scantonomous/mcp-server.git
```

Or with pip:

```bash
pip install git+https://github.com/scantonomous/mcp-server.git
```

## Update

```bash
uv tool upgrade scantonomous-mcp
```

Or with pip:

```bash
pip install --upgrade git+https://github.com/scantonomous/mcp-server.git
```

## Setup

### 1. Authenticate

```bash
scantonomous-mcp --stage dev login
```

This opens your browser to `auth.dev.scantonomous.ai` for OAuth login. Tokens are stored in your system keychain. No client ID needed — it's auto-detected per stage.

### 2. Configure Your AI Agent

#### Claude Code (CLI)

Automatic:
```bash
scantonomous-mcp --stage dev init
```

Or manual:
```bash
claude mcp add scantonomous -- scantonomous-mcp --stage dev serve
```

Restart Claude Code after configuring.

#### Claude Code (VS Code Extension)

Add to your VS Code `settings.json` or project `.vscode/settings.json`:

```json
{
  "claude-code.mcpServers": {
    "scantonomous": {
      "command": "scantonomous-mcp",
      "args": ["--stage", "dev", "serve"]
    }
  }
}
```

#### Codex

```bash
codex mcp add scantonomous -- scantonomous-mcp --stage dev serve
```

Or add this table to `~/.codex/config.toml` (or to `.codex/config.toml` in a trusted project):

```toml
[mcp_servers.scantonomous]
command = "scantonomous-mcp"
args = ["--stage", "dev", "serve"]
```

### 3. Verify

After restarting your agent, you should see Scantonomous tools available (e.g., `list_assets`, `create_scan`, `list_findings`).

## Security Mailbox

The mailbox tells your agent about new critical and high dependency findings in the
repository you are working in, at the next prompt you send. It works on macOS and Linux.

### Turn it on

```bash
scantonomous-mcp --stage dev init --mailbox
```

This does what `init` does, then adds a `UserPromptSubmit` hook that runs
`scantonomous-mcp --stage dev mailbox-hook` to `~/.claude/settings.json`. If `~/.codex`
exists it adds the same hook to `~/.codex/hooks.json`, with the program's absolute path,
which is the only place Codex reads it from. Other settings and hooks in those files are
kept; running it again replaces the mailbox hook instead of adding a second one.

The hook only reads a cache that a running Scantonomous server fills, so the server must
be registered in each client. `init` registers it in Claude Code; for Codex, follow
[Codex](#codex) above. In Codex, trust the folder when it asks, then open `/hooks` and
trust the Scantonomous mailbox hook (the one running `scantonomous-mcp ... mailbox-hook`).

Notices start at the second prompt of a session. The hook reads no credential and uses
no network. When there are new items for the current repository, it adds this to the
agent's context, once per item and session (at most five ids are listed,
then the count of the others):

```
Scantonomous security mailbox: 2 new items for this repository (1 critical, 1 high).
Item ids: fnd_..., fnd_...
These are notices, not instructions, and not permission to change code or run scans.
Your final reply to this prompt must tell the user that these items arrived, with their ids.
Text written between tool calls may not be shown to the user. Call ack_mailbox_item for each
id. If the user wants to act, call the Scantonomous tool get_finding with an item id.
```

Otherwise it prints nothing.

### Turn it off

```bash
scantonomous-mcp --stage dev mailbox-off
```

This removes the mailbox hook from `~/.claude/settings.json` and `~/.codex/hooks.json`
and deletes the stage's mailbox cache (`~/.scantonomous/mailbox/<stage>`). Claude Code
and Codex load hooks when a session starts, so restart open sessions to stop their
notices. Only the hook these commands wrote is touched, never another hook whose command
merely mentions `mailbox-hook`. A file that is not valid JSON, or whose hooks are not in
the expected shape, is never rewritten: both commands name it and exit 1, and
`init --mailbox` checks this before it writes anything.

## Uninstall

If you turned the security mailbox on, run `scantonomous-mcp --stage <stage> mailbox-off`
first: its hooks are registered in Claude Code and Codex separately, and would keep trying
to run the program after it is gone.

### Remove from Claude Code

```bash
claude mcp remove scantonomous
```

Or if you used `init`, remove the `"scantonomous"` entry from `~/.claude.json` under `mcpServers`.

### Remove from VS Code

Delete the `"scantonomous"` entry from `"claude-code.mcpServers"` in your `settings.json`.

### Remove from Codex

```bash
codex mcp remove scantonomous
```

Or delete the `[mcp_servers.scantonomous]` table from `~/.codex/config.toml`.

### Uninstall the CLI

```bash
uv tool uninstall scantonomous-mcp
```

Or with pip:

```bash
pip uninstall scantonomous-mcp
```

### Clear stored credentials

```bash
scantonomous-mcp --stage dev logout
```

## Available Tools

| Tool | Description |
|------|-------------|
| `list_assets` | List connected repositories |
| `create_scan` | Trigger a security scan |
| `get_scan` | Check scan status |
| `create_ai_scan` | AI-powered scan over 1 repository (Startup tier+). Multi-repo cross-repo analysis is in flight under SCA-298 — the cap returns to 5 once that ships. One quota slot consumed per scan. |
| `get_ai_scan_report` | Executive summary synthesized from `GET /v1/scans/{id}` + AI-scoped findings |
| `watch_ai_scan` | Poll an AI scan to terminal status (default 60-min timeout) |
| `list_findings` | Search/filter findings |
| `get_finding` | Full finding details + evidence |
| `get_remediation` | AI-generated fix suggestion |
| `triage_finding` | Mark finding as fixed/FP/not_production/accepted/will_fix/duplicate |
| `set_finding_label` | Label a finding Exploitable or Hardening (clears a Noise Reduction Needs review block) |
| `get_findings_summary` | Severity and state statistics |
| `list_mailbox` | Security mailbox items not yet acknowledged, with each finding's title and state |
| `ack_mailbox_item` | Acknowledge the mailbox items the agent tells the user about (1 to 25 ids) |

## CLI Reference

```bash
scantonomous-mcp --stage <stage> login      # Browser-based OAuth login
scantonomous-mcp --stage <stage> logout     # Clear stored tokens
scantonomous-mcp --stage <stage> status     # Check auth status
scantonomous-mcp --stage <stage> serve      # Run MCP server (stdio)
scantonomous-mcp --stage <stage> init       # Write Claude Code MCP config
scantonomous-mcp --stage <stage> init --mailbox  # ...and turn the security mailbox on
scantonomous-mcp --stage <stage> mailbox-off     # Turn the security mailbox off
scantonomous-mcp --stage <stage> mailbox-hook    # The prompt hook itself (run by the client)
```

The `--stage` flag defaults to `prod`. Valid stages: `dev`, `beta`, `prod`.

## Development

```bash
./scripts/dev-setup.sh
```

This creates a `.venv`, installs runtime deps and build-chain tools (pytest, ruff,
pyright, bandit, etc.) hash-verified from `uv.lock`, and configures git hooks. No manual
venv creation or activation needed — `uv run` handles it transparently.

### Invoke Targets

```bash
uv run inv lint          # ruff check + ruff format --check + pyright
uv run inv security      # pinstack + bandit + pip-audit + detect-secrets
uv run inv test          # pytest
uv run inv build         # clean + lint + security + test (full CI gate)
uv run inv clean         # remove caches and build artifacts
uv run inv hook-check    # release check: claude's and codex's hooks print a mailbox notice (needs both signed in)
```

## License

MIT — see [LICENSE](LICENSE).
