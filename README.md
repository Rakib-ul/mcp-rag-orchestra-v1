# mcp-rag-orchestra-v1

# my-first-mcp-rag-orchestra

My first MCP + RAG orchestration: a **local AI network engineer** that runs entirely on a laptop (no GPU, no cloud).
Several small parts play together, each with one job:

- a **RAG library** of my own network documents,
- two **MCP tool servers**,
- two **local AI models** (a 3B chat model and an embedding model),
- a **safety guard** that decides what is allowed,
- and **me**, the only one who can approve a change.

It reads my questions and documents, inspects Cisco devices in an EVE-NG lab, proposes configuration, and
applies it **only after I type `yes`**.

> The AI reads and writes text. Code decides. A human approves.

---

## The orchestra (who plays what)

| Part | File | Job |
|---|---|---|
| Conductor | `agent.py` | Reads my sentence, picks the route with plain code rules, calls tools and models, asks me to approve. |
| Chat model | Ollama `neteng` (qwen2.5 3B) | Understands English: writes document answers, picks a read tool, fills in change forms. Never writes commands, never approves. |
| Embedding model | Ollama `nomic-embed-text` | Turns text into 768 numbers (meaning), so search works. Not a chat AI. |
| Library | ChromaDB (`data/chroma`) + `ingest.py` | Stores my PDFs/notes as numbers + text + file + page. |
| MCP server 1 | `servers/knowledge_server.py` | Tool: `search_docs`. |
| MCP server 2 | `servers/network_server.py` | Tools: `list_devices`, `show_command`, `get_running_config`, `backup_config`, `propose_change`. **No apply, approve or save tool.** |
| Safety guard | `netops.py` | Allows only `show`/`ping`/`traceroute`, blocks risky commands, backs up, applies, verifies, audit log. |
| Template engine | `templates.py` | Turns the model's JSON form into tested IOS commands and rejects values I did not say. |
| Planners | `planner.py`, `diagnose.py`, `topology.py` | Deterministic OSPF/static-route planning, ping diagnosis, CDP cabling map. |
| Discovery | `discover.py`, `scan_ports.py` | Finds running EVE-NG nodes, detects router vs switch, keeps `devices.json` up to date. |

```
        you ──► agent.py ──► MCP server 1 ──► ChromaDB ◄──► embedding model
                  │  ▲
                  │  └──► chat model (Ollama)
                  ▼
             MCP server 2 ──► netops.py (guard) ──► Netmiko (telnet) ──► EVE-NG lab
                                  ▲
   you type "yes" ────────────────┘   (direct path, NOT an MCP tool: the AI cannot reach it)
```

## Safety rules

1. The model can only call read tools and `propose_change`. A proposal is just a file in `data/pending/`.
2. Applying and saving exist only in `agent.py` and need a literal `yes` typed by me (near-misses like `ys` ask again).
3. Every change is preceded by a config backup (`data/backups`) and followed by verify commands.
4. Blocked/risky commands (reload, erase, write ...) are rejected by `netops.py` even if the model asks.
5. Everything is logged to `logs/audit.log`.
6. Routers are never sent switch-only tasks (VLANs, access/trunk ports); the agent refuses and names the switches.
7. Resource-friendly on purpose: one model request at a time, short keep-alive, below-normal priority.

## What it can do

- Answer questions from my documents, with file and page number.
- Run read-only `show` commands and print the raw output.
- Create VLANs, access/trunk ports, interface IPs, OSPF networks, hostnames, static routes (single or multi-device).
- Plan static routes automatically, diagnose "why can't A ping B", show the cabling topology (CDP).
- Detect router vs switch and name devices `R1`, `switch1`, `PC1`; rename devices.

## Setup (Windows 11, Python 3.11+)

```powershell
git clone <this repo>
cd my-first-mcp-rag-orchestra
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install mcp ollama chromadb pypdf netmiko rich

ollama pull qwen2.5:3b-instruct
ollama pull nomic-embed-text
ollama create neteng -f Modelfile      # ctx 4096, 4 threads, temperature 0.1
```

Recommended Ollama environment: `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_MAX_LOADED_MODELS=2`.

## Use

```powershell
python ingest.py                         # put PDFs/notes in docs\ first; builds the library
python scan_ports.py 192.168.152.128     # find lab nodes, update devices.json (add --dry-run to preview)
python agent.py                          # start the assistant
```

Example prompts:

```
how do I configure OSPF area 0?          # docs question (RAG)
show ip interface brief on R1            # read-only command
create vlan 10 in switch1                # proposal -> review -> type yes
why can't R1 ping R3?                    # diagnosis
```

Device credentials are asked at start-up or read from `NET_USER`, `NET_PASS`, `NET_SECRET`.
Set `NETAI_MOCK=1` to run against fake devices in `data/mock` (no lab needed).

## Lab

EVE-NG on a separate laptop with Cisco IOL routers and switches; console telnet ports start at `32769`.
`devices.json` maps each device name to host, port and role.

## Project layout

```
agent.py  netops.py  templates.py  planner.py  diagnose.py  topology.py
discover.py  scan_ports.py  ingest.py  search.py  common.py
servers/knowledge_server.py  servers/network_server.py
docs/      your documents          data/  chroma, backups, pending proposals
logs/      audit.log               devices.json  lab inventory
```

## Design lesson

A 3B model cannot be trusted to write configs or choose routes. So code decides and the model only translates
English into a form and words. That is what makes it safe to run on a laptop.

## Roadmap (ideas only)

Cloud and multi-model collaboration under supervision, a privacy gateway with redaction, scheduled backups
and health reports.

## Notes

Do not commit `data/`, `logs/`, `.venv/` or real device configs: backups and the audit log contain them.
