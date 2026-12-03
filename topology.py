"""Work out which port of which device is cabled to which, from CDP ('show cdp neighbors', read-only).

No model involved. Works even when several devices share a hostname (all switches called 'Switch'): a neighbour
is matched to the device whose own CDP table points back at the same pair of ports."""
import re

ROW = re.compile(r"^(?P<id>\S+)\s+(?P<local>[A-Za-z]+\s?\d+(?:/\d+)+)\s+(?P<hold>\d+)\s+(?P<rest>.*?)\s+"
                 r"(?P<remote>[A-Za-z]+\s?\d+(?:/\d+)+)\s*$")
LONG = {"eth": "Ethernet", "gig": "GigabitEthernet", "fas": "FastEthernet", "ten": "TenGigabitEthernet",
        "ser": "Serial", "lo": "Loopback", "tun": "Tunnel"}


def canon(name: str) -> str:
    """'Eth 0/1' and 'Ethernet0/1' -> 'eth0/1' (what CDP abbreviates and the config spells out are the same port)."""
    m = re.match(r"([A-Za-z]+)\s*([\d/.]+)$", name.strip())
    return f"{m.group(1)[:3].lower()}{m.group(2)}" if m else name.strip().lower()


def pretty(name: str) -> str:
    m = re.match(r"([A-Za-z]+)\s*([\d/.]+)$", name.strip())
    if not m:
        return name
    return f"{LONG.get(m.group(1)[:3].lower(), m.group(1))}{m.group(2)}"


def parse_cdp(text: str) -> list[tuple[str, str, str]]:
    """[(neighbour device id, local port, remote port)] from 'show cdp neighbors'."""
    rows, lines, started = [], text.replace("\r", "").splitlines(), False
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.strip().startswith("Device ID"):
            started = True
            i += 1
            continue
        if started and ln.strip():
            cand = ln.rstrip()
            if len(cand.split()) == 1 and i + 1 < len(lines) and lines[i + 1].startswith(" "):
                cand = f"{cand.strip()} {lines[i + 1].strip()}"          # long device id wrapped onto its own line
                i += 1
            m = ROW.match(cand.strip())
            if m:
                rows.append((m.group("id"), m.group("local").strip(), m.group("remote").strip()))
        i += 1
    return rows


def resolve_links(cdp: dict[str, list], hostnames: dict[str, str]) -> tuple[list[tuple], list[str]]:
    """cdp[device] = parse_cdp(...);  hostnames[device] = the hostname that device announces.
    Returns (links, notes); link = (deviceA, portA, deviceB, portB) with full port names."""
    links, notes, seen = [], [], set()
    for a, rows in cdp.items():
        for nid, local, remote in rows:
            base = nid.split(".")[0].lower()
            cands = [b for b in cdp if b != a and hostnames.get(b, "").lower() == base]
            if len(cands) > 1:        # same hostname on several devices: keep the one whose table points back at us
                cands = [b for b in cands
                         if any(canon(l) == canon(remote) and canon(r) == canon(local)
                                and i.split(".")[0].lower() == hostnames.get(a, "").lower() for i, l, r in cdp[b])]
            if len(cands) == 1:
                b = cands[0]
                key = frozenset({(a, canon(local)), (b, canon(remote))})
                if key not in seen:
                    seen.add(key)
                    links.append((a, pretty(local), b, pretty(remote)))
            elif not cands:
                notes.append(f"{a} {pretty(local)} sees '{nid}' ({pretty(remote)}), which is not in devices.json.")
            else:
                notes.append(f"{a} {pretty(local)} sees '{nid}' but several devices could be it: "
                             f"give them different hostnames.")
    return sorted(links), notes


def links_between(links: list[tuple], a: str, b: str) -> list[tuple[str, str]]:
    """[(port on a, port on b)] for every cable directly joining a and b."""
    out = []
    for x, px, y, py in links:
        if (x, y) == (a, b):
            out.append((px, py))
        elif (x, y) == (b, a):
            out.append((py, px))
    return out
