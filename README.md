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

### get_current_session / get_current_window

Get the session/window this MCP server is running in.
