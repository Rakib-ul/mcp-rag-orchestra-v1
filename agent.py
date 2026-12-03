"""The AI network engineer. Run:  python agent.py

 you -> local LLM (Ollama) -> MCP tools (docs search, read-only device access, propose_change)
                                              |
        you review + type 'yes'  <------------+   (approval happens HERE, outside the model)

Safe practice mode (fake devices, nothing real is touched):
    $env:NETAI_MOCK = "1" ; python agent.py
"""
import asyncio
import getpass
import json
import os
import re
import sys
import time
from contextlib import AsyncExitStack

import ollama
from mcp import Client, StdioServerParameters
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

import common
import diagnose
import discover
import netops
import planner
import topology
import templates

SYSTEM_PROMPT = """You are a careful Cisco network engineer assistant.
Rules:
1. For any configuration or how-to question, call search_docs first and base your answer on the results. Mention the source file and page.
2. To look at a device use show_command or get_running_config. Never invent device output.
3. You can NOT change devices directly. To change a device you MUST call propose_change with the exact IOS commands, one per line. The human reviews and approves it. After calling it, say it is waiting for approval. Never say a change was applied. Never ask 'would you like to proceed' in chat: use propose_change instead.
4. If something is missing (device, interface, IP, VLAN id), ask the user. Do not guess.
5. Use exact Cisco IOS syntax. Keep answers short."""

MAX_STEPS = 6          # max tool-call rounds per question (stops loops)
MAX_TOOL_CHARS = 3000  # truncate big tool outputs (context is only 4096 tokens)
KEEP_MESSAGES = 10     # chat history kept (older turns are dropped)

console = Console()


def server_params(script: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,  # the venv's python
        args=[str(common.ROOT / "servers" / script)],
        env=dict(os.environ),
    )


def _role(m) -> str:
    return (m.get("role") if isinstance(m, dict) else getattr(m, "role", None)) or ""


def trim(messages: list) -> list:
    """Keep the system prompt + the last few messages; never start on an orphan tool result."""
    system, rest = messages[0], messages[1:]
    rest = rest[-KEEP_MESSAGES:]
    while rest and _role(rest[0]) == "tool":
        rest = rest[1:]
    return [system] + rest


QUESTION_START = re.compile(r"^\s*(how|what|why|when|where|which|who|explain|show|list|is|are|does|do|can|could|tell|describe|check|verify|compare)\b", re.I)
CHANGE_WORDS = re.compile(r"\b(create|add|configure|config|set|setup|enable|disable|change|remove|delete|assign|shut|shutdown|rename|allow|block|apply|make|turn)\b", re.I)
FALSE_CLAIM = re.compile(r"\b(has|have|was|were)\s+been\s+(created|applied|configured|added|enabled|disabled|changed|set|updated|removed)\b|\bi\s*(?:'ve|have)\s+(created|applied|configured|added)\b", re.I)

ANSWER_SYSTEM = """You are a Cisco network engineer. Answer the question using ONLY the documentation excerpts given.
Give exact IOS commands in a code block, in the right mode order. Do not invent commands that are not in the excerpts or that you are not sure exist.
End with the source file and page number you used. If the excerpts do not contain the answer, say so plainly."""


def device_role(name: str) -> str | None:
    d = netops.load_devices().get(name, {})
    return d.get("role") or (("switch" if re.search(r"sw", name, re.I) else None))


def detect_devices(text: str) -> list[str]:
    known = netops.load_devices()
    found = [n for n in known if re.search(
        rf"(?<![A-Za-z0-9]){re.sub(r'(?<=[A-Za-z])(?=\d)', r'[ ]?', re.escape(n))}(?![A-Za-z0-9])", text, re.I)]
    if not found:
        m = re.search(r"\b(both|all|every)\b[^.?!]*?\b(routers?|switch(?:es)?|devices?|nodes?)\b", text, re.I)
        if m:
            kind = m.group(2).lower()
            if kind.startswith("switch"):
                found = [n for n in known if device_role(n) == "switch"]
            elif kind.startswith("router"):
                found = [n for n in known if device_role(n) == "router" or (device_role(n) is None and not re.search(r"sw", n, re.I))]
            else:
                found = list(known)
    return found


def detect_device(text: str):
    found = detect_devices(text)
    return found[0] if found else None


def split_per_device(text: str, devices: list[str]) -> list[tuple[str, str]] | None:
    """'set hostname of R1 to a and R2 to b' -> [(R1, 'set hostname of R1 to a'), (R2, 'set hostname of R2 to b')].
    Each device must be named exactly once; the words before the first device name are shared by every clause."""
    spots = []
    for d in devices:
        ms = list(re.finditer(rf"(?<![A-Za-z0-9]){re.escape(d)}(?![A-Za-z0-9])", text, re.I))
        if len(ms) != 1:
            return None
        spots.append((ms[0].start(), d))
    spots.sort()
    prefix = text[:spots[0][0]]
    out = []
    for i, (pos, d) in enumerate(spots):
        end = spots[i + 1][0] if i + 1 < len(spots) else len(text)
        seg = re.sub(r"[\s,;]*(?:and\s+)?(?:on\s+|for\s+|in\s+)?$", "", text[pos:end], flags=re.I).strip()
        if out and re.fullmatch(rf"{re.escape(d)}\s*,?\s*(?:do\s+|does\s+)?(?:the\s+)?(?:same|likewise)(?:\s+(?:thing|here|too))?", seg, re.I):
            out.append((d, re.sub(re.escape(out[0][0]), d, out[0][1], flags=re.I)))       # 'and on switch2 do the same'
            continue
        if len(seg.split()) < 3:                       # nothing but a device name: no per-device value given
            return None
        out.append((d, (prefix + seg).strip()))
    return out


def _tokens(clause: str, device: str) -> tuple:
    return tuple(sorted(re.findall(r"[A-Za-z0-9/._-]+", re.sub(re.escape(device), " ", clause, flags=re.I).lower())))


RENAME_RX = re.compile(r"\b(?:rename|change|update|call)\b.*?\b([A-Za-z0-9_-]+)\s+(?:to|as|into)\s+([A-Za-z0-9_-]+)\b[^?!]*(?:json|device\s+name)", re.I)
INV_TABLE_RX = re.compile(r"\b(table|tabulate|inventory|overview)\b", re.I)
INV_IP_RX = re.compile(r"\bips?\b|\bip\s+addr\w*", re.I)
INV_SHOW_RX = re.compile(r"\b(show|list|display|what|which|avail\w*|all|each|every)\b", re.I)
INV_NOT_RX = re.compile(r"\b(set|configure|config|assign|change|add|create|enable|disable|remove|delete|rename)\b"
                        r"|\bip\s+(route|ospf|protocols|arp|bgp|eigrp|interface|access|nat|dhcp|cef|sla)\b|\d+\.\d+\.\d+\.\d+", re.I)


def is_inventory_request(text: str) -> bool:
    if re.search(r"\d+\.\d+\.\d+\.\d+", text):
        return False
    if INV_TABLE_RX.search(text):
        return True
    return bool(INV_IP_RX.search(text) and INV_SHOW_RX.search(text) and not INV_NOT_RX.search(text))
TOPO_RX = re.compile(r"\b(topology|cabling|cabled|neighbou?rs?|connected\s+to|what(?:'s| is)\s+connected|"
                    r"which\s+(?:port|interface)s?|what\s+(?:port|interface)s?|links?\s+between)\b", re.I)
MULTI_OK = {"create_vlan", "ospf_network", "trunk_port", "access_port", "interface_state"}
SWITCH_ONLY = {"create_vlan", "access_port", "trunk_port"}      # tasks that make sense on several devices at once
SAVE_RX = re.compile(r"\b(wr|write\s*mem(?:ory)?|save)\b", re.I)
NEAR_YES = {"y", "ye", "yea", "ys", "yse", "yess", "yes."}


def is_change_request(text: str) -> bool:
    return not QUESTION_START.match(text) and bool(CHANGE_WORDS.search(text))


class Agent:
    def __init__(self, clients: list[Client], chat_fn=None):
        self.clients = clients
        self.tools: list[dict] = []
        self.route: dict[str, Client] = {}
        self.messages: list = [{"role": "system", "content": SYSTEM_PROMPT}]
        self.chat_fn = chat_fn or ollama.Client(timeout=300).chat

    async def load_tools(self) -> None:
        for c in self.clients:
            for t in (await c.list_tools()).tools:
                self.route[t.name] = c
                self.tools.append({"type": "function", "function": {
                    "name": t.name, "description": t.description or "", "parameters": t.input_schema}})

    async def call_tool(self, name: str, args: dict) -> str:
        client = self.route.get(name)
        if client is None:
            return f"ERROR: unknown tool '{name}'. Available: {', '.join(self.route)}"
        try:
            res = await client.call_tool(name, dict(args or {}))
            text = "\n".join(getattr(b, "text", "") for b in res.content)
            if res.is_error:
                text = "ERROR: " + text
        except Exception as e:
            text = f"ERROR: {type(e).__name__}: {e}"
        if len(text) > MAX_TOOL_CHARS:
            text = text[:MAX_TOOL_CHARS] + "\n...[truncated]"
        return text

    async def _propose(self, device: str, cmds: list[str], verify: list[str], reason: str) -> bool:
        result = await self.call_tool("propose_change", {
            "device": device, "commands": "\n".join(cmds),
            "verify_commands": "\n".join(verify), "reason": reason})
        if result.startswith(("REJECTED", "ERROR")):
            console.print(Panel(result, title=f"Safety check ({device})", border_style="red"))
            return False
        return True

    async def ospf_auto(self, devices: list[str], process: str, area: str, assumed: list[str]) -> list[str]:
        """Read each device's live config, work out the OSPF networks, and propose them."""
        proposed = []
        for dev in devices:
            with console.status(f"[cyan]Reading {dev}'s live configuration...[/cyan]"):
                try:
                    cfg = await asyncio.to_thread(netops.show_command, dev, "show running-config")
                except Exception as e:
                    console.print(f"[red]Could not read {dev}: {type(e).__name__}: {e}[/red]")
                    continue
            used, skipped = planner.discover_ospf(cfg)
            lines = [f"{u['name']}: {u['ip']}/{u['prefix']}  ->  network {u['network']} {u['wildcard']}" for u in used]
            lines += [f"skipped {n}: {why}" for n, why in skipped]
            console.print(Panel("\n".join(lines) or "nothing found", title=f"Discovered on {dev}", border_style="blue"))
            if not used:
                console.print(f"[yellow]{dev}: no usable interfaces, nothing to propose.[/yellow]")
                continue
            note = ("; assumed " + ", ".join(assumed)) if assumed else ""
            if await self._propose(dev, planner.ospf_commands(used, process, area),
                                   ["show ip ospf neighbor", "show ip protocols | section ospf"],
                                   f"OSPF {process} area {area}: networks discovered from live config{note}"):
                proposed.append(dev)
        return proposed

    async def diagnose_flow(self, user_text: str) -> None:
        """Troubleshooting: a fixed read-only playbook gathers evidence, code ranks the causes.
        Any fix becomes a normal proposal that you approve."""
        known = [d for d in netops.load_devices() if device_role(d) != "host"]
        plan = diagnose.plan_target(user_text, known)
        if plan["error"]:
            console.print(Panel(plan["error"], title="AI", border_style="cyan"))
            return
        with netops.ReadSession() as sess, console.status(
                f"[cyan]Collecting read-only evidence from {plan['src']} and its neighbours (10-60 s)...[/cyan]"):
            result = await asyncio.to_thread(diagnose.run_playbook, sess.run, plan["src"], plan["dst_ip"],
                                             known, plan["dst_dev"])
        result["assumed"] = plan["assumed"] + result["assumed"]
        border = {"works": "green", "error": "red"}.get(result["verdict"], "yellow")
        console.print(Panel(Text(diagnose.format_report(result)), title="Diagnosis", border_style=border))
        proposed, seen = [], set()
        for f in result["findings"]:
            fx = f.get("fix")
            if not fx or (fx["device"], fx["interface"]) in seen:
                continue
            seen.add((fx["device"], fx["interface"]))
            out = templates.build({**{k: "" for k in templates.FIELDS}, "template": "interface_state",
                                   "interface": fx["interface"], "state": "up"})
            if out[0] != "ok":
                continue
            _, cmds, verify, _, _ = out
            if fx["device"] == result["src"]:
                verify = [f"ping {result['dst_ip']} repeat 3 timeout 1"] + verify
            if await self._propose(fx["device"], cmds, verify, f"Diagnosis fix: {f['title']}"):
                proposed.append(f"{fx['device']} {fx['interface']}")
        summary = (f"I diagnosed {result['src']} -> {result['dst_ip']}: {result['verdict']}. "
                   + (f"Top cause: {result['findings'][0]['title']}. " if result["findings"] else "")
                   + (f"I proposed fixes for {', '.join(proposed)}; waiting for approval." if proposed else ""))
        self.messages += [{"role": "user", "content": user_text}, {"role": "assistant", "content": summary}]

    async def static_auto(self, devices: list[str], iface: str | None) -> None:
        """'set static route between R1 and R2 on e0/1': reads both live configs, finds/creates the link addressing
        and the routes each side needs. No model involved. One approval per device."""
        if len(devices) != 2:
            console.print(Panel("Name exactly two devices, e.g. 'set static route between R1 and R2 on e0/1'.",
                                title="AI", border_style="cyan"))
            return
        cfgs = {}
        for dev in devices:
            with console.status(f"[cyan]Reading {dev}'s live configuration...[/cyan]"):
                try:
                    cfgs[dev] = await asyncio.to_thread(netops.show_command, dev, "show running-config")
                except Exception as e:
                    console.print(f"[red]Could not read {dev}: {type(e).__name__}: {e}[/red]")
                    return
        if not iface:
            links, _notes, _problems = await self._links(devices)
            found = topology.links_between(links, devices[0], devices[1])
            if len(found) == 1:
                iface = {devices[0]: found[0][0], devices[1]: found[0][1]}
                console.print(f"[dim]Cable found with CDP: {devices[0]} {found[0][0]} <-> {devices[1]} {found[0][1]}[/dim]")
        plan = planner.plan_static(cfgs, iface)
        if plan["error"]:
            console.print(Panel(plan["error"], title="AI", border_style="cyan"))
            return
        lines = [f"{d}: link interface {l['if']} = {l['ip']} ({l['net']})" for d, l in plan["link"].items()] + plan["notes"]
        console.print(Panel("\n".join(lines), title="Static routing plan (from live configs)", border_style="blue"))
        done = []
        for d, cmds in plan["plans"].items():
            if not cmds:
                console.print(f"[yellow]{d}: nothing to change.[/yellow]")
                continue
            peer_ip = next(l["ip"] for k, l in plan["link"].items() if k != d)
            if await self._propose(d, cmds, ["show ip route static", "show ip interface brief"],
                                   f"Static routes toward the other device via {peer_ip}"
                                   + (" (+ link address)" if plan["link"][d]["cmds"] else "")):
                done.append(d)
        peer_of = {d: next(l["ip"] for k, l in plan["link"].items() if k != d) for d in plan["link"]}
        console.print(f"[dim]After approving BOTH devices, test with: ping {peer_of[devices[0]]} from {devices[0]}, "
                      f"or ask \"why can't {devices[0]} ping <the other device's IP>\".[/dim]")
        self.messages += [{"role": "user", "content": "static routes"}, {"role": "assistant",
                          "content": f"I proposed static routes for {', '.join(done) or 'no devices'}; waiting for approval."}]

    async def change_flow(self, user_text: str, devices: list[str]) -> None:
        """Change requests: the model only PICKS a template and EXTRACTS values (JSON form).
        Code validates the values, discovers missing OSPF values from the live device, renders the
        IOS commands from tested templates, and proposes them. You approve each one."""
        t0 = time.time()
        with console.status("[cyan]Model is reading your request (CPU: 5-40 s on a laptop)...[/cyan]"):
            resp = await asyncio.to_thread(
                self.chat_fn, model=common.CHAT_MODEL,
                messages=[{"role": "system", "content": templates.SYSTEM},
                          {"role": "user", "content": f"Request: {user_text}"}],
                format=templates.SCHEMA,
                options={"num_ctx": common.NUM_CTX, "num_thread": common.NUM_THREAD,
                         "temperature": 0.0, "num_predict": 300},
                keep_alive=common.KEEP_ALIVE,
            )
        console.print(f"[dim]model {time.time() - t0:.1f}s[/dim]")
        try:
            form = json.loads(resp.message.content)
        except Exception:
            console.print("[yellow]The model did not return a usable answer. Try rephrasing.[/yellow]")
            return
        form = templates.ground(form, user_text)   # values must really come from your sentence
        tname, out, assumed = form.get("template"), templates.build(form), []

        if tname == "trunk_port" and len(devices) == 2 and not str(form.get("interface", "")).strip():
            return await self.trunk_auto(devices, str(form.get("allowed_vlans") or "all"))

        if tname == "ospf_network" and out[0] == "missing":
            # OSPF: fill conventional defaults, and discover networks from the live device if not given
            if not form.get("ospf_process"):
                form["ospf_process"] = "1"
                assumed.append("process 1")
            if not form.get("ospf_area"):
                form["ospf_area"] = "0"
                assumed.append("area 0")
            if form.get("network") and form.get("wildcard"):
                out = templates.build(form)
            else:
                done = await self.ospf_auto(devices, form["ospf_process"], form["ospf_area"], assumed)
                self.messages += [{"role": "user", "content": user_text}, {"role": "assistant",
                                  "content": f"I proposed OSPF for {', '.join(done) or 'no devices'}; waiting for approval."}]
                return

        if out[0] == "none":
            console.print(Panel("I can only auto-build these tasks (so the commands are always correct):\n"
                                + "\n".join(f"- {v[1]}" for v in templates.TEMPLATES.values())
                                + "\n\nFor anything else, ask it as a 'how do I ...' question and I will answer from your docs.",
                                title="AI", border_style="cyan"))
            return
        if out[0] in ("missing", "invalid"):
            console.print(Panel(f"{out[-1].replace('On R1', 'On ' + devices[0])}\n\n"
                                "Please send the whole request again with the missing/corrected value.",
                                title="AI", border_style="cyan"))
            return
        _, cmds, verify, reason, tname = out
        if tname in SWITCH_ONLY:
            wrong = [d for d in devices if device_role(d) == "router"]
            if wrong:
                switches = [n for n in netops.load_devices() if device_role(n) == "switch"]
                console.print(Panel(f"{', '.join(wrong)} {'is a router' if len(wrong) == 1 else 'are routers'}: routers have no VLAN database "
                                    f"or switch ports, so I will not send '{tname}' there.\n"
                                    + (f"Switches I know: {', '.join(switches)}" if switches else "No switch is in devices.json yet (run scan_ports.py)."),
                                    title="AI", border_style="yellow"))
                devices = [d for d in devices if d not in wrong]
                if not devices:
                    return
        parts = split_per_device(user_text, devices) if len(devices) > 1 else None
        differ = bool(parts) and len({_tokens(c, d) for d, c in parts}) > 1
        if len(devices) > 1 and (tname not in MULTI_OK or differ):
            if parts:
                console.print(f"[dim]Different values per device: handling {len(parts)} separate requests, "
                              f"one approval each.[/dim]")
                for dev, clause in parts:
                    console.print(f"[bold]-> {dev}:[/bold] {clause}")
                    await self.change_flow(clause, [dev])
                return
            console.print(Panel(f"'{tname}' needs different values per device. Name each device once with its own "
                                f"value, e.g. 'set hostname of R1 to edge1 and R2 to edge2', or do one device at a time.",
                                title="AI", border_style="cyan"))
            return
        note = ("; assumed " + ", ".join(assumed)) if assumed else ""
        done = [d for d in devices if await self._propose(d, cmds, verify, f"{reason} (template: {tname}){note}")]
        self.messages += [{"role": "user", "content": user_text}, {"role": "assistant",
                          "content": f"I proposed: {reason} for {', '.join(done) or 'no devices'}; waiting for approval."}]

    async def answer_flow(self, user_text: str) -> None:
        """How-to / theory questions: code searches the docs, the model only writes the answer (no tools)."""
        t0 = time.time()
        with console.status("[cyan]Searching your documents...[/cyan]"):
            docs = await self.call_tool("search_docs", {"query": user_text, "top_k": 3})
        t1 = time.time()
        dists = [float(d) for d in re.findall(r"distance (\d\.\d+)\]", docs)]
        if not dists:
            if "[source:" in docs:
                console.print(Panel("Your servers\\knowledge_server.py is an OLD version (it does not send relevance scores). "
                                    "Re-extract netai.zip into C:\\netai and overwrite ALL files.", title="Setup problem", border_style="red"))
            else:
                console.print(Panel(docs, title="Knowledge base said", border_style="yellow"))
            return
        if min(dists) > common.RELEVANCE_MAX:
            best = f"{min(dists):.2f}"
            console.print(Panel(
                f"I found nothing relevant in your documents for that (best match score {best}, "
                f"needs <= {common.RELEVANCE_MAX}). I will not guess.\n"
                "Try different words, or add a document that covers it to docs\\ and run ingest.py.\n"
                "Type /help to see what I can do.", title="AI", border_style="yellow"))
            return
        prompt = f"Question: {user_text}\n\nDocumentation excerpts:\n{docs[:1800]}"
        with console.status("[cyan]Model is answering (CPU: 20-90 s on a laptop)...[/cyan]"):
            resp = await asyncio.to_thread(
                self.chat_fn, model=common.CHAT_MODEL,
                messages=[{"role": "system", "content": ANSWER_SYSTEM}, {"role": "user", "content": prompt}],
                options={"num_ctx": common.NUM_CTX, "num_thread": common.NUM_THREAD,
                         "temperature": 0.1, "num_predict": 350},
                keep_alive=common.KEEP_ALIVE,
            )
        console.print(Panel(Markdown(resp.message.content or "(empty answer)"), title="AI", border_style="cyan"))
        srcs = re.findall(r"\[source: (.+?), page (\d+), distance (\d\.\d+)\]", docs)
        console.print("[dim]Sources used (from search, not from the model): "
                      + "; ".join(f"{s} p{p} ({d})" for s, p, d in srcs) + "[/dim]")
        console.print("[dim]Check the commands against these pages before using them.[/dim]")
        console.print(f"[dim]docs search {t1 - t0:.1f}s, model {time.time() - t1:.1f}s[/dim]")

    async def inventory_flow(self, user_text: str) -> None:
        """'make a table of all IP addresses on every device': read-only, built by code from the live devices
        (no model, so nothing can be invented)."""
        devs = [d for d in (detect_devices(user_text) or list(netops.load_devices())) if device_role(d) != "host"]
        if not devs:
            console.print(Panel("No manageable devices in devices.json. Run scan_ports.py first.", title="AI", border_style="cyan"))
            return
        only_ips = bool(re.search(r"\bip\s+addr|\bips?\b", user_text, re.I)) and not re.search(r"\b(interfaces?|status|ports?)\b", user_text, re.I)

        def collect():
            rows, problems = [], []
            with netops.ReadSession() as sess:
                for d in devs:
                    try:
                        brief = diagnose.parse_brief(sess.run(d, "show ip interface brief"))
                    except Exception as e:
                        problems.append(f"{d}: {type(e).__name__}: {e}")
                        continue
                    for ifname, v in brief.items():
                        rows.append((d, ifname, v["ip"], v["status"], v["proto"]))
            return rows, problems

        with console.status("[cyan]Reading interfaces from each device...[/cyan]"):
            rows, problems = await asyncio.to_thread(collect)
        table = Table(title="Interfaces (live, from 'show ip interface brief')", header_style="bold cyan")
        for col in ("Device", "Interface", "IP address", "Status", "Protocol"):
            table.add_column(col)
        hidden = 0
        for d, ifname, ip, st, pr in rows:
            if ip == "unassigned" and only_ips:
                hidden += 1
                continue
            table.add_row(d, ifname, "-" if ip == "unassigned" else ip, st, pr, style=None if pr == "up" else "yellow")
        console.print(table)
        if hidden:
            console.print(f"[dim]{hidden} interface(s) without an IP address are not listed.[/dim]")
        for pmsg in problems:
            console.print(f"[red]Could not read {pmsg}[/red]")

    async def rename_flow(self, old: str, new: str) -> None:
        """Rename a device in devices.json only (the router itself is not touched). You confirm; old file is backed up."""
        devs = netops.load_devices()
        key = next((k for k in devs if k.lower() == old.lower()), None)
        if not key:
            console.print(Panel(f"No device called '{old}'. Known devices: {', '.join(devs) or 'none'}",
                                title="AI", border_style="cyan"))
            return
        if any(k.lower() == new.lower() for k in devs):
            console.print(Panel(f"A device called '{new}' already exists.", title="AI", border_style="cyan"))
            return
        answer = console.input(f"[bold]Rename '{key}' to '{new}' in devices.json? The router itself is NOT changed. "
                               f"Type 'yes' to confirm: [/bold]").strip().lower()
        if answer != "yes":
            console.print("[dim]Not renamed.[/dim]")
            return

        def real_hostname():
            try:
                with netops.ReadSession() as sess:
                    m = re.search(r"^hostname\s+(\S+)", sess.run(key, "show running-config | include hostname"), re.M)
                    return m.group(1) if m else None
            except Exception:
                return None

        with console.status("[cyan]Reading the router's hostname so scan_ports.py keeps your name...[/cyan]"):
            hostname = await asyncio.to_thread(real_hostname)
        if not hostname:                      # router unreachable: the old name most likely WAS its hostname
            hostname = key
            console.print(f"[yellow]Could not read the router's hostname; assuming it is '{key}'.[/yellow]")
        updated = {}
        for k, v in devs.items():
            if k == key:
                v = dict(v)
                if hostname:
                    v["hostname"] = hostname
                updated[new] = v
            else:
                updated[k] = v
        backup = discover.write_devices(updated)
        console.print(f"[green]Renamed '{key}' to '{new}' in devices.json.[/green] Backup: {backup}")
        if hostname:
            console.print(f"[dim]Remembered that '{new}' is the router whose hostname is '{hostname}', "
                          f"so scan_ports.py will keep the name '{new}'.[/dim]")

    async def _links(self, devs: list[str]):
        """Read CDP neighbours from devs and work out the cabling between them. Returns (links, notes, problems)."""
        devs = [d for d in devs if device_role(d) != "host"]

        def collect():
            cdp, names, problems = {}, {}, []
            with netops.ReadSession() as sess:
                for d in devs:
                    try:
                        names[d] = sess.hostname(d)
                        cdp[d] = topology.parse_cdp(sess.run(d, "show cdp neighbors"))
                    except Exception as e:
                        problems.append(f"{d}: {type(e).__name__}: {e}")
            links, notes = topology.resolve_links(cdp, names)
            return links, notes, problems

        with console.status("[cyan]Reading CDP neighbours to learn the cabling...[/cyan]"):
            return await asyncio.to_thread(collect)

    async def topology_flow(self, user_text: str, devs: list[str]) -> None:
        """'which port of switch1 and switch2 should I use as trunk?' / 'show the topology': read-only."""
        targets = devs if len(devs) >= 2 else [d for d in netops.load_devices() if device_role(d) != "host"]
        links, notes, problems = await self._links(targets)
        if len(devs) == 2:
            a, b = devs
            found = topology.links_between(links, a, b)
            if found:
                lines = [f"{a} {pa}  <->  {b} {pb}" for pa, pb in found]
                console.print(Panel("\n".join(lines) + ("\n\nTo use it as a trunk: 'make a trunk between "
                                     f"{a} and {b}' (I will use these ports)." if "switch" in (device_role(a) or "") + (device_role(b) or "") else ""),
                                    title=f"Cable(s) between {a} and {b} (found with CDP)", border_style="green"))
            else:
                console.print(Panel(f"No direct cable between {a} and {b} was found. CDP only shows links that are up, "
                                    f"so check that both ends are connected in EVE-NG and not shut down.",
                                    title="AI", border_style="yellow"))
        else:
            table = Table(title="Cabling (found with CDP)", header_style="bold cyan")
            for col in ("Device", "Port", "Connected to", "Its port"):
                table.add_column(col)
            for a, pa, b, pb in links:
                table.add_row(a, pa, b, pb)
            console.print(table if links else Panel("No links found. Start the devices, bring the links up and try again.",
                                                    title="AI", border_style="yellow"))
        for n in notes:
            console.print(f"[dim]{n}[/dim]")
        for pm in problems:
            console.print(f"[red]Could not read {pm}[/red]")

    async def trunk_auto(self, devices: list[str], allowed: str) -> None:
        """'make a trunk between switch1 and switch2': finds the cable by CDP and trunks both ends."""
        if len(devices) != 2:
            console.print(Panel("Name exactly two devices, e.g. 'make a trunk between switch1 and switch2'.",
                                title="AI", border_style="cyan"))
            return
        a, b = devices
        links, notes, problems = await self._links(devices)
        found = topology.links_between(links, a, b)
        for pm in problems:
            console.print(f"[red]Could not read {pm}[/red]")
        if not found:
            console.print(Panel(f"I could not find a cable between {a} and {b} (CDP shows only links that are up). "
                                f"Name the port yourself: 'on {a} and {b} make e0/1 a trunk allowing all vlans'.",
                                title="AI", border_style="yellow"))
            return
        pa, pb = found[0]
        extra = f" ({len(found)} cables found; using the first, a second trunk would create a loop)" if len(found) > 1 else ""
        console.print(Panel(f"{a} {pa}  <->  {b} {pb}{extra}\nAllowed VLANs: {allowed}",
                            title="Trunk plan (cable found with CDP)", border_style="blue"))
        done = []
        for dev, port in ((a, pa), (b, pb)):
            out = templates.build({**{k: "" for k in templates.FIELDS}, "template": "trunk_port",
                                   "interface": port, "allowed_vlans": allowed})
            if out[0] != "ok":
                console.print(Panel(str(out[-1]), title="AI", border_style="yellow"))
                return
            _, cmds, verify, reason, _t = out
            if await self._propose(dev, cmds, verify, f"{reason} (cable to {b if dev == a else a})"):
                done.append(dev)
        self.messages += [{"role": "user", "content": "trunk"}, {"role": "assistant",
                          "content": f"I proposed a trunk on {', '.join(done) or 'no devices'}; waiting for approval."}]

    async def host_flow(self, user_text: str, hosts: list[str]) -> None:
        """Virtual PCs (VPCS) have no IOS CLI: explain, and give the exact command to type in their own console."""
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s*(?:/(\d{1,2})|\s+(255\.\d+\.\d+\.\d+))", user_text)
        msg = (f"{', '.join(hosts)} {'is a virtual PC' if len(hosts) == 1 else 'are virtual PCs'} (VPCS): it has no router-style CLI, "
               f"so I cannot configure it. Open its console in EVE-NG and type the command yourself.")
        if m:
            import ipaddress
            prefix = m.group(2) or str(ipaddress.IPv4Network(f"0.0.0.0/{m.group(3)}").prefixlen)
            gw = None
            try:
                net = ipaddress.ip_network(f"{m.group(1)}/{prefix}", strict=False)
                with console.status("[cyan]Looking for a router address in that subnet to use as gateway...[/cyan]"):
                    def find():
                        with netops.ReadSession() as sess:
                            for d in netops.load_devices():
                                if device_role(d) == "router":
                                    try:
                                        for v in diagnose.parse_brief(sess.run(d, "show ip interface brief")).values():
                                            if v["ip"] != "unassigned" and ipaddress.ip_address(v["ip"]) in net and v["ip"] != m.group(1):
                                                return d, v["ip"]
                                    except Exception:
                                        continue
                        return None
                    hit = await asyncio.to_thread(find)
                if hit:
                    gw = hit[1]
                    msg += f"\nGateway guess: {hit[0]} has {gw} in that subnet."
            except ValueError:
                pass
            msg += f"\n\n    ip {m.group(1)}/{prefix} {gw or '<gateway>'}\n    save"
        console.print(Panel(msg, title="AI", border_style="yellow"))

    async def ask(self, user_text: str) -> None:
        m = RENAME_RX.search(user_text)
        if m:
            return await self.rename_flow(m.group(1), m.group(2))
        known = netops.load_devices()
        if known:
            lowered = {k.lower() for k in known}
            unknown = sorted({t for t in re.findall(r"(?<![A-Za-z0-9])(?:R|SW|S)\d+(?![A-Za-z0-9.])", user_text, re.I)
                              if t.lower() not in lowered}, key=str.lower)
            if unknown:
                console.print(f"[yellow]Note: no device called {', '.join(unknown)} in devices.json "
                              f"(known: {', '.join(known)}). It will be ignored.[/yellow]")
        if diagnose.is_diagnostic(user_text, list(netops.load_devices())):
            return await self.diagnose_flow(user_text)
        if re.search(r"\b(how many|list|which|what)\b[^.?!]*\b(devices?|routers?|nodes?)\b", user_text, re.I) \
                and not detect_devices(user_text):
            known = netops.load_devices()
            rows = "\n".join(f"- {n} ({device_role(n) or 'type unknown'}): {d.get('host')}:{d.get('port')}" for n, d in known.items())
            console.print(Panel(f"{len(known)} device(s) in devices.json:\n{rows}", title="Devices", border_style="cyan"))
            return
        if is_inventory_request(user_text):
            return await self.inventory_flow(user_text)
        devs = detect_devices(user_text)
        hosts = [d for d in devs if device_role(d) == "host"]
        if hosts and (is_change_request(user_text) or re.search(r"\bip\b", user_text, re.I)) and not re.search(r"\b(show|display)\b", user_text, re.I):
            return await self.host_flow(user_text, hosts)
        if TOPO_RX.search(user_text) and not is_change_request(user_text):
            return await self.topology_flow(user_text, devs)
        if len(devs) >= 2 and templates.route_hint(user_text) == "static_route" and is_change_request(user_text):
            m_if = re.search(r"(?<![A-Za-z0-9])((?:gigabit|gi|fast|fa|ten|te|eth|ethernet|e|serial|se)[a-z]*\s?\d+(?:/\d+)*(?:\.\d+)?)(?![A-Za-z0-9])",
                             re.sub(r"\b[Rr]\d+\b", " ", user_text), re.I)
            return await self.static_auto(devs, m_if.group(1) if m_if else None)
        if is_change_request(user_text):
            if devs:
                return await self.change_flow(user_text, devs)
            if load := netops.load_devices():
                console.print(Panel("Which device? Include its name (or say 'both routers').\n"
                                    f"Known devices: {', '.join(load)}", title="AI", border_style="cyan"))
                return
        if not devs and not re.search(r"\bdevices?\b", user_text, re.I):
            return await self.answer_flow(user_text)   # no device involved: pure documentation question
        self.messages.append({"role": "user", "content": user_text})
        for _ in range(MAX_STEPS):
            resp = await asyncio.to_thread(
                self.chat_fn,
                model=common.CHAT_MODEL,
                messages=trim(self.messages),
                tools=self.tools,
                options={"num_ctx": common.NUM_CTX, "num_thread": common.NUM_THREAD, "temperature": 0.1},
                keep_alive=common.KEEP_ALIVE,
            )
            msg = resp.message
            self.messages.append(msg)
            if not msg.tool_calls:
                if msg.content:
                    console.print(Panel(Markdown(msg.content), title="AI", border_style="cyan"))
                    if FALSE_CLAIM.search(msg.content):
                        console.print("[bold yellow]Note: nothing was changed on any device. "
                                      "Only changes you approve in a review panel are applied.[/bold yellow]")
                return
            raw = []
            for tc in msg.tool_calls:
                name, args = tc.function.name, tc.function.arguments
                console.print(f"[dim]-> {name}({', '.join(f'{k}={str(v)[:60]!r}' for k, v in (args or {}).items())})[/dim]")
                result = await self.call_tool(name, args)
                self.messages.append({"role": "tool", "tool_name": name, "content": result})
                raw.append((name, args or {}, result))
            if raw and all(n in ("show_command", "get_running_config") for n, _, _ in raw):
                # Show the device's own words. A small model re-typing router output makes mistakes.
                for n, a, result in raw:
                    title = f"{a.get('device', '?')}: {a.get('command', 'running-config')}"
                    console.print(Panel(Text(result.strip() or "(no output)"), title=title, border_style="green"))
                self.messages.append({"role": "assistant", "content": "I showed the device output above."})
                return
        console.print("[yellow]Stopped: too many tool steps. Rephrase or be more specific.[/yellow]")


# --------------------------------------------------------------------------- human approval
def review_pending(input_fn=None) -> None:
    """Show every pending proposal and let the HUMAN approve or reject it."""
    ask = input_fn or console.input
    for rec in netops.list_pending():
        body = Syntax("\n".join(rec["commands"]), "cisco", theme="ansi_dark", line_numbers=True)
        console.print(Panel(body, title=f"PROPOSED CHANGE {rec['id']} on {rec['device']}", border_style="yellow"))
        if rec["reason"]:
            console.print(f"[bold]Reason:[/bold] {rec['reason']}")
        for w in rec["warnings"]:
            console.print(f"[bold red]WARNING:[/bold red] {w}")
        if rec["already_present"]:
            console.print("[dim]Already in running-config (no-op): " + ", ".join(rec["already_present"]) + "[/dim]")
        if rec["verify_commands"]:
            console.print("[bold]Will verify with:[/bold] " + " | ".join(rec["verify_commands"]))

        while True:
            answer = ask("[bold]Is everything right? Type 'yes' to apply, anything else to reject: [/bold]").strip().lower()
            if answer in NEAR_YES:
                console.print("[yellow]Please type the full word 'yes' to apply, or 'no' to reject.[/yellow]")
                continue
            break
        if answer != "yes":
            reason = ask("Why reject? (optional, the AI will see this): ").strip()
            netops.reject(rec["id"], reason)
            console.print("[yellow]Rejected. Nothing was changed.[/yellow]")
            note = f"I REJECTED proposal {rec['id']}." + (f" Reason: {reason}" if reason else "")
            note_decision(note)
            continue

        netops.approve(rec["id"])
        try:
            r = netops.apply_change(rec["id"])
        except Exception as e:
            console.print(f"[bold red]Apply failed: {type(e).__name__}: {e}[/bold red]")
            continue
        console.print(f"[green]Applied to {r['device']}.[/green] Backup of previous config: {r['backup']}")
        if r["errors"]:
            console.print("[bold red]The device reported errors:[/bold red]\n" + "\n".join(r["errors"]))
        console.print(Panel(Syntax(r["diff"], "diff", theme="ansi_dark"), title="Config diff", border_style="green"))
        for cmd, out in r["verify"].items():
            console.print(Panel(out or "(empty)", title=f"verify: {cmd}", border_style="blue"))
        if r["errors"]:
            console.print("[yellow]Not offering to save because the device reported errors. Check the output above; "
                          "'save config on " + r["device"] + "' saves it anyway.[/yellow]")
        elif ask("Save to startup-config so it survives a reload? (yes/no): ").strip().lower() == "yes":
            try:
                console.print(netops.save_config(rec["device"]))
            except Exception as e:
                console.print(f"[bold red]Save failed: {type(e).__name__}: {e}[/bold red]\n"
                              f"[yellow]The change IS applied but not saved. Try 'save config on {r['device']}' again.[/yellow]")
        else:
            console.print("[dim]Not saved. A reload will undo this change.[/dim]")
        note_decision(f"I APPROVED and applied proposal {rec['id']} on {r['device']}.")


_NOTES: list[str] = []


def note_decision(text: str) -> None:
    _NOTES.append(text)


# --------------------------------------------------------------------------- save (human only)
def handle_save(text: str, input_fn=None) -> bool:
    """'save config on R2' / 'on R2 run wr': ask the HUMAN to confirm, then write memory. Returns True if handled."""
    if not SAVE_RX.search(text) or re.search(r"\b(how|what|why|which|explain)\b", text, re.I):
        return False
    ask = input_fn or console.input
    devs = detect_devices(text)
    if not devs:
        console.print(Panel(f"Which device should I save? Known devices: {', '.join(netops.load_devices())}",
                            title="AI", border_style="cyan"))
        return True
    for d in devs:
        if ask(f"[bold]Save {d}'s running-config to startup-config (write memory)? Type 'yes' to confirm: [/bold]").strip().lower() == "yes":
            try:
                console.print(netops.save_config(d))
            except Exception as e:
                console.print(f"[red]Save failed on {d}: {type(e).__name__}: {e}[/red]")
        else:
            console.print(f"[dim]{d} not saved.[/dim]")
    return True


# --------------------------------------------------------------------------- main loop
async def run() -> None:
    common.lower_priority()
    mock = netops.mock_enabled()
    if mock:
        console.print("[bold magenta]MOCK MODE: fake devices, nothing real is touched.[/bold magenta]")
    elif "NET_USER" not in os.environ:
        os.environ["NET_USER"] = console.input("Device username (blank if none): ").strip()
        os.environ["NET_PASS"] = getpass.getpass("Device password (hidden, blank if none): ")
        secret = getpass.getpass("Enable secret (hidden, blank if none): ")
        if secret:
            os.environ["NET_SECRET"] = secret

    async with AsyncExitStack() as stack:
        clients = [
            await stack.enter_async_context(Client(server_params("knowledge_server.py"))),
            await stack.enter_async_context(Client(server_params("network_server.py"))),
        ]
        agent = Agent(clients)
        await agent.load_tools()
        console.print(f"[green]Ready.[/green] Model: {common.CHAT_MODEL} | tools: {', '.join(agent.route)}")
        console.print("Type your request. Commands: /quit  /reset  /pending\n")

        while True:
            try:
                text = (await asyncio.to_thread(console.input, "[bold green]you> [/bold green]")).strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not text:
                continue
            if text.lower() in ("/quit", "/exit", "quit", "exit", "q", "bye"):
                break
            if text == "/help":
                console.print(Panel(
                    "Ask a how-to question: 'how do I configure OSPF area 0?' (answered from your docs)\n"
                    "Look at a device: 'show interfaces on R1'\n"
                    "Auto OSPF (reads live interfaces, you approve): 'configure ospf on both routers'\n"
                    "Static routes between two devices (finds the link + networks itself): 'set static route between R1 and R2 on e0/1'\n"
                    "Troubleshoot (read-only, fixes need your yes): 'why can't R1 ping 10.1.1.2' or 'R1 has no internet'\n"
                    "Save a config (you confirm): 'save config on R2'\n"
                    "Change a device (you approve first), name the device:\n"
                    + "\n".join(f"  - {v[1]}" for v in templates.TEMPLATES.values())
                    + "\nCommands: /help /pending /reset /quit", title="Help", border_style="cyan"))
                continue
            if len(text.split()) < 2 and not text.startswith("/"):
                console.print("[dim]Please write a full sentence (or type /help).[/dim]")
                continue
            if text == "/reset":
                agent.messages = agent.messages[:1]
                console.print("[dim]Conversation cleared.[/dim]")
                continue
            if text == "/pending":
                review_pending()
                continue
            if await asyncio.to_thread(handle_save, text):
                continue
            try:
                await agent.ask(text)
            except ollama.ResponseError as e:
                console.print(f"[red]Ollama error: {e}[/red]")
            except Exception as e:
                console.print(f"[red]{type(e).__name__}: {e}[/red]")
            review_pending()
            while _NOTES:  # tell the model what you decided
                agent.messages.append({"role": "user", "content": _NOTES.pop(0)})


if __name__ == "__main__":
    asyncio.run(run())
