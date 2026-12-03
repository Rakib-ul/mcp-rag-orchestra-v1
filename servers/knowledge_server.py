"""MCP server: knowledge base (RAG) search. Run by agent.py, not by hand."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.server.mcpserver import MCPServer

import common

mcp = MCPServer(
    "knowledge",
    instructions="Search the engineer's own Cisco documents, standards and runbooks.",
)


@mcp.tool()
def search_docs(query: str, top_k: int = 4) -> str:
    """Search the local documents (Cisco guides, company standards, example configs).
    Returns the best matching passages with their source file and page number.
    Use short, specific queries such as 'OSPF area 0 network statement IOS XE'."""
    top_k = max(4, min(int(top_k), 6))  # small models ask for 1: always give enough context
    try:
        results = common.search_docs(query, top_k)
    except Exception as e:
        return f"Knowledge base unavailable ({type(e).__name__}: {e}). Have you run ingest.py?"
    if not results:
        return "No matching documents found."
    parts = []
    for r in results:
        parts.append(f"[source: {r['source']}, page {r['page']}, distance {r['distance']:.3f}]\n{r['text'][:900]}")
    return "\n\n---\n\n".join(parts)


if __name__ == "__main__":
    mcp.run()
