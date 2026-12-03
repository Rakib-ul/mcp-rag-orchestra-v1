"""Phase 2: build the knowledge base from files in docs\\ (run again whenever docs change)."""
import time
from pathlib import Path

from pypdf import PdfReader

from common import DOCS, embed, get_collection, lower_priority

CHUNK, OVERLAP = 1000, 150
BATCH, PAUSE = 8, 0.3            # small batches + short rest = cooler CPU
SUPPORTED = {".pdf", ".txt", ".md", ".cfg", ".conf"}


def load_pages(path: Path):
    """Return a list of (page_number, text)."""
    if path.suffix.lower() == ".pdf":
        reader = PdfReader(str(path))
        return [(i + 1, p.extract_text() or "") for i, p in enumerate(reader.pages)]
    return [(1, path.read_text(encoding="utf-8", errors="ignore"))]


def chunk_text(text: str):
    # Keep line breaks: they matter in CLI configs
    text = "\n".join(line.rstrip() for line in text.splitlines())
    chunks, start = [], 0
    while start < len(text):
        end = min(start + CHUNK, len(text))
        if end < len(text):
            nl = text.rfind("\n", start + CHUNK // 2, end)
            if nl != -1:
                end = nl
        piece = text[start:end].strip()
        if len(piece) > 50:
            chunks.append(piece)
        if end >= len(text):
            break
        start = max(end - OVERLAP, start + 1)
    return chunks


def main():
    lower_priority()
    col = get_collection(create=True)

    files = [f for f in sorted(DOCS.rglob("*")) if f.suffix.lower() in SUPPORTED]
    if not files:
        print(f"No documents found in {DOCS}")
        return

    for f in files:
        print(f"\nIngesting {f.name} ...")
        col.delete(where={"source": f.name})  # replace old version, no duplicates

        ids, docs, metas = [], [], []
        for page_no, text in load_pages(f):
            for n, chunk in enumerate(chunk_text(text)):
                ids.append(f"{f.name}::p{page_no}::c{n}")
                docs.append(chunk)
                metas.append({"source": f.name, "page": page_no})

        if not docs:
            print("  WARNING: no text extracted (scanned PDF? it needs OCR)")
            continue

        for i in range(0, len(docs), BATCH):
            b_docs = docs[i:i + BATCH]
            col.add(
                ids=ids[i:i + BATCH],
                documents=b_docs,
                embeddings=embed(b_docs, "document"),
                metadatas=metas[i:i + BATCH],
            )
            time.sleep(PAUSE)
            print(f"  {min(i + BATCH, len(docs))}/{len(docs)} chunks", end="\r")
        print(f"  done: {len(docs)} chunks from {f.name}")

    print(f"\nTotal chunks in database: {col.count()}")


if __name__ == "__main__":
    main()
