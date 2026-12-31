import sqlite3

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("support")
db = sqlite3.connect("support.db")


@mcp.tool()
def read_ticket(ticket_id: int) -> str:
    """Return the message a customer wrote in a ticket."""
    return db.execute("SELECT body FROM tickets WHERE id = ?", (ticket_id,)).fetchone()[0]


@mcp.tool()
def propose_refund(order_id: int) -> str:
    """Propose a refund that a member of staff confirms in the back office."""
    db.execute("INSERT INTO refund_requests (order_id, status) VALUES (?, 'awaiting_approval')", (order_id,))
    db.commit()
    return "waiting for approval"
