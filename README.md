# tmux-mcp

An MCP server for fetching content of tmux sessions, windows, and panes.

## Installation

```sh
cargo install --git ssh://git@github.com/ikornaselur/tmux-mcp.git
```

## Configuration

Add to your MCP client config (e.g. Claude Code `~/.claude/settings.json`):

```json
{
  "mcpServers": {
    "tmux": {
      "command": "tmux-mcp"
    }
  }
}
```

## Tools

### list_sessions

List all tmux sessions. Set `verbose=true` for a full tree with windows and panes.

### list_windows

List tmux windows. Optionally filter by session name. Set `verbose=true` to include pane details.

### get_pane_contents

Get the contents of a specific pane.

- `"1"` - pane 1 in current window
- `"5.1"` - pane 1 in window 5 (current session)
- `"API:5.1"` - pane 1 in window 5 in session API

### get_window_contents

Get the contents of all panes in a window.

- omitted - current window
- `"5"` - window 5 in current session
- `"API:5"` - window 5 in session API

### watch_pane

Wait for new output in a pane and return the new lines.

### get_current_session / get_current_window

Get the session/window this MCP server is running in.

## Secret redaction

Pane contents, pane titles and window names are checked for secrets before they are returned, and
each secret is replaced with `********`. Detected are:

- known formats, such as AWS, GitHub, Slack, Stripe and LLM provider keys, JWTs, private keys, and
  credentials in URLs and `Authorization` or `Cookie` headers
- values with a telling name, such as `DB_PASSWORD=...`, `"apiKey": "..."` or `--token ...`
- long strings that look randomly generated, including hex of more than 40 characters unless it is
  marked as a checksum

This is best effort, not a security boundary. Not detected are, for example, a password without a
name next to it, or a hex key of up to 40 characters without one, since that looks the same as a git
commit.
