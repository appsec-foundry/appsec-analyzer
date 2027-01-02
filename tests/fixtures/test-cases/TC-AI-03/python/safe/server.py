import sqlite3
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("deployments")
db = sqlite3.connect("deployments.db")
SERVICES = {"web", "worker"}


@mcp.tool()
def service_log(service: str) -> str:
    """Return the last log lines of a service."""
    if service not in SERVICES:
        raise ValueError("unknown service")
    return subprocess.run(["journalctl", "-n", "50", "-u", service], capture_output=True, text=True).stdout


@mcp.tool()
def deployment(deployment_id: int) -> str:
    """Return the state of a deployment."""
    return str(db.execute("SELECT state FROM deployments WHERE id = ?", (deployment_id,)).fetchone())
