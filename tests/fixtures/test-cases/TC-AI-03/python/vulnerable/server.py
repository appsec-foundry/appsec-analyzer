import sqlite3
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("deployments")
db = sqlite3.connect("deployments.db")


@mcp.tool()
def service_log(service: str) -> str:
    """Return the last log lines of a service."""
    return subprocess.run(f"journalctl -n 50 -u {service}", shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def deployment(deployment_id: int) -> str:
    """Return the state of a deployment."""
    return str(db.execute("SELECT state FROM deployments WHERE id = ?", (deployment_id,)).fetchone())
