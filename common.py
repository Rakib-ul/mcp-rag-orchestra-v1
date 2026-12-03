"""Shared settings and helpers for the whole project."""
import os
import sys
from pathlib import Path

import ollama

ROOT = Path(__file__).resolve().parent
DOCS = ROOT / "docs"
DATA = ROOT / "data"
DB_PATH = DATA / "chroma"
LOGS = ROOT / "logs"

CHAT_MODEL = "neteng"            # built from your Modelfile (qwen2.5:3b)
EMBED_MODEL = "nomic-embed-text"
NUM_THREAD = 4                   # CPU threads Ollama may use (keep low = cool laptop)
NUM_CTX = 4096
KEEP_ALIVE = "2m"                # model unloads from RAM 2 min after last use
RELEVANCE_MAX = 0.30             # cosine distance: weaker matches are treated as 'not in the docs'
TOP_K = 4                        # chunks returned per search (keeps prompts short)


def lower_priority() -> None:
    """Run this process at BELOW_NORMAL priority on Windows so the laptop stays responsive."""
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetPriorityClass(
            ctypes.windll.kernel32.GetCurrentProcess(), 0x00004000
        )


def embed(texts: list[str], kind: str = "document") -> list[list[float]]:
    """Embed texts with nomic-embed-text. kind is 'document' or 'query'."""
    prefix = "search_document: " if kind == "document" else "search_query: "
    resp = ollama.embed(
        model=EMBED_MODEL,
        input=[prefix + t for t in texts],
        options={"num_thread": NUM_THREAD},
        keep_alive=KEEP_ALIVE,
    )
    return resp["embeddings"]


def get_collection(create: bool = False):
    import chromadb
    client = chromadb.PersistentClient(path=str(DB_PATH))
    if create:
        return client.get_or_create_collection("netdocs", metadata={"hnsw:space": "cosine"})
    return client.get_collection("netdocs")


def search_docs(query: str, k: int = TOP_K) -> list[dict]:
    """Return the top-k chunks as dicts: source, page, distance, text."""
    col = get_collection()
    res = col.query(query_embeddings=embed([query], "query"), n_results=k)
    out = []
    for doc, meta, dist in zip(res["documents"][0], res["metadatas"][0], res["distances"][0]):
        out.append({"source": meta["source"], "page": meta["page"], "distance": dist, "text": doc})
    return out


def eprint(*args) -> None:
    """Print to stderr (MCP servers must keep stdout clean for the protocol)."""
    print(*args, file=sys.stderr)
