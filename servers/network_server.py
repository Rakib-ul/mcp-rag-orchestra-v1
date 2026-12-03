"""MCP server: network tools. READ + PROPOSE only. Run by agent.py, not by hand.

There is deliberately NO apply / approve / save tool here. Applying a change is
done only by agent.py after YOU type 'yes' in the terminal.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.server.mcpserver import MCPServer

import netops

mcp = MCPServer(
    "network",
    instructions="Inspect Cisco devices (read-only) and propose configuration changes for human approval.",
)


def _safe(fn, *args):
    try:
        return fn(*args)
    except Exception as e:  # return errors as text so the model can react
        return f"ERROR: {type(e).__name__}: {e}"


@mcp.tool()
def list_devices() -> str:
    """List the devices that can be managed (names from devices.json)."""
    return _safe(netops.list_devices)


@mcp.tool()
def show_command(device: str, command: str) -> str:
    """Run ONE read-only command on a device, e.g. 'show ip interface brief'.
    Only show / ping / traceroute are allowed."""
    return _safe(netops.show_command, device, command)


@mcp.tool()
def get_running_config(device: str) -> str:
    """Get the full running-config of a device (can be long: prefer show_command with '| section ...')."""
    return _safe(netops.get_running_config, device)


@mcp.tool()
def backup_config(device: str) -> str:
    """Save a backup copy of the device's running-config on this computer."""
    return _safe(netops.backup_config, device)


@mcp.tool()
def propose_change(device: str, commands: str, verify_commands: str = "", reason: str = "") -> str:
    """Propose a configuration change. This does NOT change the device.
    The human will review the exact commands and approve or reject them.
    commands: the IOS config lines, ONE PER LINE, in order (include 'interface ...' parent lines).
    verify_commands: optional 'show' commands to run after applying, one per line.
    reason: one short sentence explaining the change."""
    return _safe(netops.propose_change, device, commands, verify_commands, reason)


if __name__ == "__main__":
    mcp.run()
