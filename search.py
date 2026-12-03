"""Test retrieval from the command line:  python search.py "configure OSPF area 0" """
import sys

from common import search_docs

query = " ".join(sys.argv[1:]) or "configure OSPF area 0"

for r in search_docs(query):
    print(f"\n--- {r['source']}  page {r['page']}  (distance {r['distance']:.3f}) ---")
    print(r["text"][:500])
