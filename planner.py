"""Deterministic planning from LIVE device config (no model involved).

discover_ospf() reads a device's running-config and works out which networks to put into OSPF,
so you do not have to type network/wildcard values yourself.
"""
import ipaddress
import re


def discover_ospf(cfg: str):
    """Return (used, skipped).
    used:    [{name, ip, mask, network, wildcard, prefix}] interfaces that should run OSPF
    skipped: [(interface, reason)] interfaces left out, with the reason."""
    used, skipped = [], []
    for block in re.split(r"^interface\s+", cfg, flags=re.M)[1:]:
        block = block.split("\n!")[0]
        name = block.splitlines()[0].strip()
        if re.search(r"^\s*shutdown\s*$", block, re.M):
            skipped.append((name, "shutdown"))
            continue
        if re.search(r"^\s*ip address dhcp", block, re.M):
            skipped.append((name, "DHCP address (probably management/cloud link)"))
            continue
        m = re.search(r"^\s*ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", block, re.M)
        if not m:
            skipped.append((name, "no IP address"))
            continue
        try:
            iface = ipaddress.IPv4Interface(f"{m.group(1)}/{m.group(2)}")
        except ValueError:
            skipped.append((name, "unreadable address"))
            continue
        used.append({"name": name, "ip": m.group(1), "mask": m.group(2),
                     "network": str(iface.network.network_address),
                     "wildcard": str(iface.hostmask), "prefix": iface.network.prefixlen})
    return used, skipped


def ospf_commands(entries: list[dict], process: str = "1", area: str = "0") -> list[str]:
    cmds, seen = [f"router ospf {process}"], set()
    for e in entries:
        key = (e["network"], e["wildcard"])
        if key not in seen:
            seen.add(key)
            cmds.append(f" network {e['network']} {e['wildcard']} area {area}")
    return cmds


# --------------------------------------------------------------------------- static routes between two devices
def parse_interfaces(cfg: str) -> list[dict]:
    """Every interface in a running-config: name, ip/mask/network (or None), shutdown, dhcp."""
    out = []
    for block in re.split(r"^interface\s+", cfg, flags=re.M)[1:]:
        block = block.split("\n!")[0]
        name = block.splitlines()[0].strip()
        m = re.search(r"^\s*ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", block, re.M)
        net = ip = mask = None
        if m:
            try:
                iface = ipaddress.IPv4Interface(f"{m.group(1)}/{m.group(2)}")
                ip, mask, net = m.group(1), m.group(2), iface.network
            except ValueError:
                pass
        out.append({"name": name, "ip": ip, "mask": mask, "net": net,
                    "shutdown": bool(re.search(r"^\s*shutdown\s*$", block, re.M)),
                    "dhcp": bool(re.search(r"^\s*ip address dhcp", block, re.M))})
    return out


def _split_if(name: str):
    m = re.match(r"([A-Za-z-]+)\s*([\d/.]+)$", name.strip())
    return (m.group(1).lower(), m.group(2)) if m else (None, None)


def find_interface(ifaces: list[dict], want: str):
    """Match 'e0/1', 'Eth0/1', 'gi0/1' ... to the full name in the config (e.g. 'Ethernet0/1')."""
    pre, num = _split_if(want)
    if not pre:
        return None
    for i in ifaces:
        p2, n2 = _split_if(i["name"])
        if n2 == num and p2 and p2.startswith(pre):
            return i
    return None


def plan_static(cfgs: dict[str, str], iface: str | None = None) -> dict:
    """Plan static routes between exactly two devices, from their LIVE configs (no model involved).
    Returns {error, notes, link, plans}: plans[device] = list of IOS commands (routes first, then link set-up)."""
    res = {"error": None, "notes": [], "link": {}, "plans": {}}
    if len(cfgs) != 2:
        res["error"] = "Static routing between devices works with exactly two devices, e.g. 'set static route between R1 and R2 on e0/1'."
        return res
    (a, ca), (b, cb) = cfgs.items()
    ifs = {a: parse_interfaces(ca), b: parse_interfaces(cb)}
    pair = (a, b)

    def usable(i):
        return i["ip"] and not i["shutdown"] and not i["dhcp"]

    link = {}
    if iface:
        chosen = {}
        for d in pair:
            want = iface[d] if isinstance(iface, dict) else iface
            f = find_interface(ifs[d], want)
            if not f:
                res["error"] = f"{d} has no interface '{want}'. Interfaces on {d}: {', '.join(i['name'] for i in ifs[d])}"
                return res
            chosen[d] = f
        fa, fb = chosen[a], chosen[b]
        if fa["ip"] and fb["ip"]:
            if fa["net"] != fb["net"]:
                res["error"] = (f"{a} {fa['name']} is {fa['ip']}/{fa['net'].prefixlen} but {b} {fb['name']} is "
                                f"{fb['ip']}/{fb['net'].prefixlen}: not the same subnet, so they cannot talk. "
                                f"Fix one first, e.g. 'On {b}, set {fb['name']} to <free address in {fa['net']}> {fa['mask']}'.")
                return res
            ips = {a: (fa["ip"], fa["mask"], fa["net"]), b: (fb["ip"], fb["mask"], fb["net"])}
        else:
            known = fa if fa["ip"] else fb if fb["ip"] else None
            if known:
                net, mask = known["net"], known["mask"]
                if net.prefixlen >= 31:
                    res["error"] = f"{known['name']} uses a /{net.prefixlen} network; set both ends by hand."
                    return res
                other_d = b if known is fa else a
                taken = {known["ip"]}
                free = next(str(h) for h in net.hosts() if str(h) not in taken)
                ips = {a: (fa["ip"] or free, mask, net), b: (fb["ip"] or free, mask, net)}
                res["notes"].append(f"{other_d} {chosen[other_d]['name']} had no IP: will use {free} (same subnet as the other end).")
            else:
                used = [i["net"] for d in pair for i in ifs[d] if i["net"]]
                net = next((ipaddress.IPv4Network(f"10.{k}.{k}.0/30") for k in range(12, 250)
                            if not any(ipaddress.IPv4Network(f"10.{k}.{k}.0/30").overlaps(u) for u in used)), None)
                if net is None:
                    res["error"] = "Could not find a free /30 for the link; give the addresses by hand."
                    return res
                h = list(net.hosts())
                ips = {a: (str(h[0]), "255.255.255.252", net), b: (str(h[1]), "255.255.255.252", net)}
                res["notes"].append(f"Neither end had an IP on this link: using {net} ({a} {h[0]}, {b} {h[1]}).")
        for d in pair:
            f = chosen[d]
            ip, mask, net = ips[d]
            cmds = []
            if f["ip"] != ip:
                cmds += [f"interface {f['name']}", f" ip address {ip} {mask}"]
            if f["shutdown"] or f["ip"] != ip:
                if not cmds:
                    cmds.append(f"interface {f['name']}")
                cmds.append(" no shutdown")
            link[d] = {"if": f["name"], "ip": ip, "net": net, "cmds": cmds}
    else:
        found = [(ia, ib) for ia in ifs[a] if usable(ia) for ib in ifs[b] if usable(ib) and ia["net"] == ib["net"]]
        if len(found) != 1:
            res["error"] = ("I could not tell which link to use (" + ("no shared subnet found" if not found else "several shared subnets found")
                            + f"). Name the interface, e.g. 'set static route between {a} and {b} on e0/1'.")
            return res
        ia, ib = found[0]
        link[a] = {"if": ia["name"], "ip": ia["ip"], "net": ia["net"], "cmds": []}
        link[b] = {"if": ib["name"], "ip": ib["ip"], "net": ib["net"], "cmds": []}
        res["notes"].append(f"Link found by itself: {a} {ia['name']} <-> {b} {ib['name']} ({ia['net']}).")
    res["link"] = link

    for d in pair:
        peer = b if d == a else a
        cfg = ca if d == a else cb
        own = [i["net"] for i in ifs[d] if i["net"] and not i["shutdown"]] + [link[d]["net"]]
        cmds = []
        for i in ifs[peer]:
            if not usable(i) or i["name"] == link[peer]["if"]:
                continue
            n = i["net"]
            if any(n.overlaps(o) for o in own):
                res["notes"].append(f"Skipped {peer} {i['name']} ({n}): {d} already has an overlapping network.")
                continue
            if re.search(rf"^ip route {re.escape(str(n.network_address))} {re.escape(str(n.netmask))}\b", cfg, re.M):
                res["notes"].append(f"{d} already has a route to {n}.")
                continue
            cmds.append(f"ip route {n.network_address} {n.netmask} {link[peer]['ip']}")
        if not cmds:
            res["notes"].append(f"{peer} has no other networks for {d} to reach.")
        res["plans"][d] = cmds + link[d]["cmds"]
    return res
