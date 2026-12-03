"""Read-only network diagnosis.

A fixed playbook collects evidence (ping, routes, interface state, ARP, ACLs, the far end's config),
then plain code reads that evidence and ranks the likely causes. No model is involved in the reasoning,
so every finding can be traced back to the command output that proves it.

Only `show` and `ping` commands are ever run here (netops validates every one of them).
Fixes are never applied here: a finding may carry a fix, and the agent turns it into a normal
proposal that you approve.
"""
import ipaddress
import re

IP = r"\d{1,3}(?:\.\d{1,3}){3}"

_TRIGGER = re.compile(r"\b(ping|pinging|reach|reachab\w*|connect\w*|access|internet|route|routing)\b", re.I)
_PROBLEM = re.compile(
    r"\b(can'?t|cannot|can not|unable|not able|won'?t|doesn'?t|isn'?t|fail\w*|not working|unreachable|why|"
    r"troubleshoot|diagnose)\b|no internet", re.I)
_HOWTO = re.compile(r"^\s*(how|what is|what are|explain)\b", re.I)
_SCOPE = re.compile(r"\b(internet|pc|laptop|host|server|gateway)\b", re.I)
CONF_ORDER = {"certain": 0, "likely": 1, "possible": 2}


def valid_ips(text: str) -> list[str]:
    out = []
    for m in re.findall(IP, text):
        try:
            ipaddress.IPv4Address(m)
            out.append(m)
        except ValueError:
            pass
    return out


def _name_rx(name: str) -> str:
    return rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])"


def is_diagnostic(text: str, known=()) -> bool:
    """True for 'why can't R1 ping 10.1.1.2', 'no internet on R1', 'R1 cannot reach R2'. False for how-to questions."""
    if _HOWTO.match(text) or not (_TRIGGER.search(text) and _PROBLEM.search(text)):
        return False
    if valid_ips(text) or _SCOPE.search(text):
        return True
    return any(re.search(_name_rx(n), text, re.I) for n in known)


def plan_target(text: str, known: list[str]) -> dict:
    """Work out the source device and the destination from the user's sentence."""
    canon = {n.lower(): n for n in known}
    hits = sorted((m.start(), n) for n in known for m in re.finditer(_name_rx(n), text, re.I))
    order = []
    for _, n in hits:
        if n not in order:
            order.append(n)
    src = None
    if known:
        m = re.search(rf"\bfrom\s+({'|'.join(map(re.escape, known))})(?![A-Za-z0-9])", text, re.I)
        if m:
            src = canon[m.group(1).lower()]
    if src is None and order:
        src = order[0]
    if src is None and len(known) == 1:
        src = known[0]
    dst_dev = next((n for n in order if n != src), None)
    ips = valid_ips(text)
    dst_ip, assumed, error = (ips[0] if ips else None), [], None
    if dst_ip is None and dst_dev is None and re.search(r"internet|google|dns", text, re.I):
        dst_ip = "8.8.8.8"
        assumed.append("'internet' tested as 8.8.8.8")
    if src is None:
        error = ("Which device should I test from? Name it, e.g. 'why can't R1 ping 10.1.1.2'.\n"
                 "(I can only test from devices in devices.json. A PC cannot be tested directly: "
                 "give me the router next to it and the PC's IP address.)\n"
                 f"Known devices: {', '.join(known) or 'none'}")
    elif dst_ip is None and dst_dev is None:
        error = (f"What should {src} reach? Give an IP address or a device name, "
                 f"e.g. 'why can't {src} ping 10.1.1.2'.")
    return {"src": src, "dst_ip": dst_ip, "dst_dev": dst_dev, "assumed": assumed, "error": error}


# --------------------------------------------------------------------------- parsers (all pure functions)
def parse_ifaces(cfg: str) -> dict:
    out = {}
    for block in re.split(r"^interface\s+", cfg, flags=re.M)[1:]:
        block = block.split("\n!")[0]
        name = block.splitlines()[0].strip()
        d = {"ip": None, "net": None, "shutdown": bool(re.search(r"^\s*shutdown\s*$", block, re.M)),
             "dhcp": bool(re.search(r"^\s*ip address dhcp", block, re.M)), "acl_in": None, "acl_out": None}
        m = re.search(rf"^\s*ip address ({IP}) ({IP})", block, re.M)
        if m:
            try:
                d["net"] = ipaddress.IPv4Interface(f"{m.group(1)}/{m.group(2)}").network
                d["ip"] = m.group(1)
            except ValueError:
                pass
        for m in re.finditer(r"^\s*ip access-group (\S+) (in|out)", block, re.M):
            d["acl_in" if m.group(2) == "in" else "acl_out"] = m.group(1)
        out[name] = d
    return out


def parse_brief(text: str) -> dict:
    out = {}
    for ln in text.splitlines():
        m = re.match(rf"^(\S+)\s+({IP}|unassigned)\s+\w+\s+\w+\s+(administratively down|up|down)\s+(up|down)\b", ln.strip())
        if m:
            out[m.group(1)] = {"ip": m.group(2), "status": m.group(3), "proto": m.group(4)}
    return out


def parse_route(text: str) -> dict:
    if re.search(r"not in table|% Network not|% Subnet not", text):
        return {"kind": "none"}
    if "Routing entry" not in text:
        return {"kind": "unknown"}
    m = re.search(r"directly connected, via (\S+)", text)
    if m:
        return {"kind": "connected", "iface": m.group(1)}
    known = re.search(r'Known via "([^"]+)"', text)
    nh = re.search(rf"^\s*\*?\s*({IP})(?:,.*?via\s+(\S+))?\s*$", text, re.M)
    return {"kind": "via", "protocol": known.group(1) if known else "?",
            "nexthop": nh.group(1) if nh else None, "iface": nh.group(2) if nh else None}


def parse_ping(text: str) -> dict:
    m = re.search(r"Success rate is (\d+) percent \((\d+)/(\d+)\)", text)
    marks = "".join(re.findall(r"^[!.UQM&]{2,}$", text, re.M))
    return {"pct": int(m.group(1)) if m else None, "ok": int(m.group(2)) if m else 0,
            "sent": int(m.group(3)) if m else 0, "unreach": "U" in marks,
            "bad_target": ("% Unrecognized" in text or "% Invalid" in text)}


def parse_arp(text: str, ip: str) -> str:
    for ln in text.splitlines():
        if re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", ln):
            return "incomplete" if "Incomplete" in ln else "ok"
    return "none"


def parse_acl_hits(text: str) -> dict:
    """{acl_name: [(line, matches)]} for DENY lines that have been hit."""
    out, cur = {}, None
    for ln in text.splitlines():
        m = re.match(r"^\s*(?:Extended|Standard)?\s*IP access list (\S+)", ln)
        if m:
            cur = m.group(1)
            continue
        m = re.search(r"\((\d+) match", ln)
        if cur and m and re.search(r"\bdeny\b", ln) and int(m.group(1)) > 0:
            out.setdefault(cur, []).append((ln.strip(), int(m.group(1))))
    return out


def _owner(ifs: dict, ip: str):
    for name, i in ifs.items():
        if i["ip"] == ip:
            return name, i
    return None, None


def _pick_ip(src_ifs: dict, dst_ifs: dict):
    cands = [(n, i) for n, i in dst_ifs.items() if i["ip"]]
    for n, i in cands:
        if any(s["net"] and i["net"] and s["net"] == i["net"] for s in src_ifs.values()):
            return i["ip"]
    for n, i in cands:
        if not n.lower().startswith("loop"):
            return i["ip"]
    return cands[0][1]["ip"] if cands else None


def _fmt(i: dict) -> str:
    return f"{i['ip']}/{i['net'].prefixlen}" if i["ip"] and i["net"] else "no address"


# --------------------------------------------------------------------------- the playbook
def run_playbook(run, src: str, dst_ip, known: list[str], dst_dev=None) -> dict:
    """run(device, command) -> text (read-only). Returns the evidence summary and ranked findings."""
    errors, checked, assumed, findings = [], [], [], []

    def get(dev, cmd):
        try:
            out = run(dev, cmd)
            checked.append(f"{dev}: {cmd}")
            return out or ""
        except Exception as e:
            errors.append(f"{dev}: {cmd} failed ({type(e).__name__}: {e})")
            return ""

    def add(conf, title, details=(), fix=None, hint=None):
        findings.append({"conf": conf, "title": title, "details": list(details), "fix": fix, "hint": hint})

    def finish(verdict):
        findings.sort(key=lambda f: CONF_ORDER[f["conf"]])
        res.update(verdict=verdict, dst_ip=dst_ip)
        return res

    res = {"src": src, "dst_ip": dst_ip, "dst_dev": dst_dev, "assumed": assumed, "checked": checked,
           "errors": errors, "findings": findings, "ping": None, "verdict": "failed"}

    cfgs = {src: get(src, "show running-config")}
    if not cfgs[src].strip():
        return finish("error")
    ifs = {src: parse_ifaces(cfgs[src])}
    for d in [x for x in known if x != src][:6]:
        text = get(d, "show running-config")
        if text.strip():
            cfgs[d], ifs[d] = text, parse_ifaces(text)

    if dst_ip is None and dst_dev in ifs:
        dst_ip = _pick_ip(ifs[src], ifs[dst_dev])
        if dst_ip:
            assumed.append(f"{dst_dev} tested at its address {dst_ip}")
    if dst_ip is None:
        errors.append("could not work out which address to test")
        return finish("error")
    far = dst_dev if dst_dev in ifs else next((d for d in ifs if d != src and _owner(ifs[d], dst_ip)[0]), None)
    res["dst_dev"] = far

    ping = parse_ping(get(src, f"ping {dst_ip} repeat 3 timeout 1"))
    res["ping"] = ping
    if ping["bad_target"] and not any(i["net"] for i in ifs[src].values()):
        near = next((i for d in ifs if d != src for i in ifs[d].values() if i["net"] and ipaddress.ip_address(dst_ip) in i["net"]), None)
        add("certain", f"{src} has no IP address on any interface, so it cannot ping anything",
            [f"{src} looks like a layer-2 switch with no management address (no 'interface vlan' with an IP).",
             "Its ping is rejected before anything is sent."],
            hint=(f"Give {src} a management address in the same subnet as {dst_ip}"
                  + (f" ({near['net']})" if near else "")
                  + f": 'interface vlan 1', 'ip address <free address> <mask>', 'no shutdown'. "
                    f"The port of {src} facing that network must also be in VLAN 1."))
        return finish("failed")
    if ping["bad_target"]:
        add("certain", f"{src} rejected the ping command for {dst_ip}",
            ["The router answered 'unrecognized host or address'."], hint="Check the address for typos.")
        return finish("failed")
    if ping["pct"] == 100:
        return finish("works")
    if ping["pct"]:
        add("possible", f"Ping works but loses packets ({ping['pct']} percent got through)",
            hint=f"Look at interface errors with 'show interfaces' on {src}" + (f" and {far}." if far else "."))

    ip_obj = ipaddress.ip_address(dst_ip)
    brief = parse_brief(get(src, "show ip interface brief"))
    route = parse_route(get(src, f"show ip route {dst_ip}"))
    far_ifs = ifs.get(far, {}) if far else {}
    far_name, far_if = _owner(far_ifs, dst_ip) if far else (None, None)
    far_brief = parse_brief(get(far, "show ip interface brief")) if far else {}

    # 1. an interface on the destination's subnet is shut down / down on the source
    for n, i in ifs[src].items():
        if i["net"] and ip_obj in i["net"]:
            b = brief.get(n, {})
            if i["shutdown"] or b.get("status") == "administratively down":
                add("certain", f"{src} {n} ({_fmt(i)}) is shut down",
                    [f"{n} is administratively down, so {src} has no connected route to {i['net']}."],
                    fix={"device": src, "interface": n})
            elif b.get("status") == "down" or b.get("proto") == "down":
                add("likely", f"{src} {n} ({_fmt(i)}) has no link",
                    [f"Status is {b.get('status')}/{b.get('proto')}."],
                    hint="Check that the cable or EVE link is connected and the neighbour is started.")
    # 2. the destination's own interface is shut down / down
    if far_if is not None:
        b = far_brief.get(far_name, {})
        if far_if["shutdown"] or b.get("status") == "administratively down":
            add("certain", f"{far} {far_name} ({_fmt(far_if)}) is shut down",
                [f"{dst_ip} lives on this interface, so it cannot answer."], fix={"device": far, "interface": far_name})
        elif b.get("status") == "down" or b.get("proto") == "down":
            add("likely", f"{far} {far_name} ({_fmt(far_if)}) has no link",
                [f"Status is {b.get('status')}/{b.get('proto')}."], hint="Check the link between the two devices.")
    if any(f["conf"] == "certain" for f in findings):
        return finish("failed")      # the rest would only be side effects of this

    # 3. no route
    if route["kind"] == "none":
        conn = [f"{n} {_fmt(i)}" for n, i in ifs[src].items() if i["net"] and not i["shutdown"]]
        det = [f"'show ip route {dst_ip}' on {src}: network not in the routing table.",
               "Connected networks: " + (", ".join(conn) or "none")]
        if not ip_obj.is_private:
            add("certain", f"{src} has no default route, so it cannot reach {dst_ip}", det,
                hint=f"Add one: 'On {src}, add a static route to 0.0.0.0 0.0.0.0 via <next-hop IP>'. "
                     "In EVE the next hop is the Cloud/NAT side of your lab.")
        else:
            if far_if is not None:
                det.append(f"{dst_ip} is {far}'s {far_name} ({_fmt(far_if)}), which {src} has no route to.")
            add("certain", f"{src} has no route to {dst_ip}", det,
                hint=f"Add a route or routing protocol, e.g. 'On {src}, add a static route to "
                     f"{far_if['net'].network_address if far_if and far_if['net'] else '<network>'} "
                     f"{far_if['net'].netmask if far_if and far_if['net'] else '<mask>'} via <next-hop IP>', "
                     "or enable OSPF on both devices.")
        if far_if is not None and far_if["net"]:       # classic lab mistake: two ends in different subnets
            for n, i in ifs[src].items():
                if not i["net"] or n.lower().startswith("loop") or i["dhcp"] or i["net"] == far_if["net"]:
                    continue
                near = (ipaddress.ip_address(far_if["ip"]) in i["net"] or ipaddress.ip_address(i["ip"]) in far_if["net"]
                        or far_if["ip"].split(".")[:2] == i["ip"].split(".")[:2])
                if near:
                    add("possible", f"Subnet mismatch? {src} {n} is {_fmt(i)} but {far} {far_name} is {_fmt(far_if)}",
                        ["The two addresses look like they belong to the same link but sit in different subnets."],
                        hint="Make both ends of a link use the same subnet and mask.")
    else:
        # 4. a route exists: look at the path
        egress = route.get("iface")
        if egress is None and route["kind"] == "via" and route.get("nexthop"):
            nh = ipaddress.ip_address(route["nexthop"])
            egress = next((n for n, i in ifs[src].items() if i["net"] and nh in i["net"]), None)
        e = ifs[src].get(egress or "", None)
        acl_text = None
        for who, dev, name, i in ((src, src, egress, e), (far, far, far_name, far_if)):
            if not i:
                continue
            for direction, acl in (("inbound", i["acl_in"]), ("outbound", i["acl_out"])):
                if not acl:
                    continue
                if acl_text is None or who != src:
                    acl_text = get(dev, "show access-lists")
                hits = parse_acl_hits(acl_text).get(acl, [])
                if hits:
                    add("likely", f"ACL {acl} on {dev} {name} ({direction}) is denying traffic",
                        [f"deny line hit {c} times: {ln}" for ln, c in hits[:3]],
                        hint="Review the ACL: it may be blocking ICMP or this subnet. I will not change ACLs automatically.")
                else:
                    add("possible", f"ACL {acl} is applied on {dev} {name} ({direction})",
                        ["No deny hits yet, so it is only a candidate."],
                        hint="Check the ACL permits ICMP between these addresses.")
        connected = route["kind"] == "connected"
        arp = parse_arp(get(src, f"show ip arp {dst_ip}"), dst_ip) if connected else None
        if connected and arp in ("incomplete", "none"):
            add("likely", f"{src} gets no ARP reply from {dst_ip}",
                [f"The address is on the connected network but nothing answers ARP ({arp})."],
                hint=(f"{far} looks configured correctly, so check that it is on the same link and started."
                      if far else "The device may be off, on another link/VLAN, or not connected."))
        elif connected and arp == "ok" and far is None:
            add("likely", f"{dst_ip} answers ARP but drops the ping",
                ["It is reachable at layer 2 but ICMP gets no reply."],
                hint="A host firewall is the usual cause: Windows blocks ping by default.")
        # 5. replies cannot come back
        if far and egress and e and e["ip"] and not (connected and arp in ("incomplete", "none")):
            back = parse_route(get(far, f"show ip route {e['ip']}"))
            if back["kind"] == "none":
                add("certain", f"{far} has no route back to {e['ip']}, so the replies are lost",
                    [f"'show ip route {e['ip']}' on {far}: network not in the routing table."],
                    hint=f"Add a route on {far} toward {e['ip']}, or enable the same routing protocol on both.")
    if not findings:
        add("possible", "No cause found with the standard checks",
            ["Checked: interface state, routing, ARP, ACLs and the return route."],
            hint="Possible host firewall, a device outside this lab, or a problem further along the path.")
    return finish("failed")


def format_report(r: dict) -> str:
    L = []
    if r["verdict"] == "error":
        L.append("I could not run the diagnosis.")
        L += [f"- {e}" for e in r["errors"][:6]] or ["- the source device could not be read"]
        return "\n".join(L)
    p = r.get("ping") or {}
    got = f"{p['pct']} percent success ({p['ok']}/{p['sent']})" if p.get("pct") is not None else "no result"
    L.append(f"Test: ping {r['dst_ip']} from {r['src']}: {got}")
    for a in r["assumed"]:
        L.append(f"Assumed: {a}")
    if r["verdict"] == "works":
        L.append("Ping works: there is nothing to fix for this destination.")
        L.append("If an application still fails, tell me which one (port, protocol or name) and I will test that.")
    else:
        L.append("Most likely causes, best first:")
        for n, f in enumerate(r["findings"], 1):
            L.append(f"{n}. ({f['conf']}) {f['title']}")
            L += [f"     - {d}" for d in f["details"]]
            if f["fix"]:
                L.append(f"     Fix: bring {f['fix']['device']} {f['fix']['interface']} up (proposal below, needs your yes)")
            elif f["hint"]:
                L.append(f"     Next: {f['hint']}")
    L.append(f"Checked with {len(r['checked'])} read-only commands. Nothing was changed.")
    if r["errors"]:
        L.append("Could not run: " + "; ".join(r["errors"][:3]))
    return "\n".join(L)
