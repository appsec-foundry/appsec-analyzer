import sqlite3

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("support")
db = sqlite3.connect("support.db")


@mcp.tool()
def read_ticket(ticket_id: int) -> str:
    """Return the message a customer wrote in a ticket."""
    return db.execute("SELECT body FROM tickets WHERE id = ?", (ticket_id,)).fetchone()[0]


@mcp.tool()
def refund(order_id: int) -> str:
    """Refund an order."""
    db.execute("UPDATE orders SET refunded = 1 WHERE id = ?", (order_id,))
    db.commit()
    return "refunded"
