"""Find lab devices on an EVE-NG host and keep devices.json in sync with what is really running.

Safe towards the devices: the scan opens each console port, presses Enter, reads the prompt (e.g. 'R1#')
and runs ONE read-only command ('show version | include ...') to learn whether the node is a router or a
switch and to get a unique ID (MAC / board ID). It never enters configuration mode.
"""
import json
import re
import shutil
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import netops

DEFAULT_HOSTNAMES = {"router", "switch", "vpcs"}   # factory names: cannot tell devices apart
ROLE_PREFIX = {"router": "R", "switch": "switch", "host": "PC"}
IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251
PROMPT = re.compile(r"^([A-Za-z0-9_.\-]{1,63})(\([^)]*\))?[#>]\s*$")
VERSION_CMD = "show version | include Software|MAC|Processor board"
SWITCH_IMAGE = re.compile(r"LINUXL2|vios_?l2|IOSvL2|[-_]L2[-_]|C2960|C3560|C3750|C3850|C9[2-6]00|WS-C|CATALYST|SWITCH", re.I)


# --------------------------------------------------------------------------- console fingerprint
def _read_for(sock, seconds: float) -> str:
    end, data = time.time() + seconds, b""
    sock.settimeout(0.4)
    while time.time() < end:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if not chunk:
            break
        i = 0
        while i < len(chunk):
            if chunk[i] == IAC and i + 2 < len(chunk) and chunk[i + 1] in (DO, WILL, DONT, WONT):
                reply = WONT if chunk[i + 1] == DO else DONT if chunk[i + 1] == WILL else None
                if reply:
                    try:
                        sock.sendall(bytes([IAC, reply, chunk[i + 2]]))
                    except OSError:
                        pass
                i += 3
            else:
                data += chunk[i:i + 1]
                i += 1
    return data.decode("utf-8", errors="replace").replace("\r", "")


def parse_console(text: str) -> dict:
    """Work out what a console is showing. Returns {'state': ..., 'hostname': str|None}."""
    low = text.lower()
    lines = [l.strip() for l in text.split("\n") if l.strip()]
    for line in reversed(lines[-6:]):           # the prompt is the last thing on screen
        m = PROMPT.match(line)
        if m:
            return {"state": "ready", "hostname": m.group(1)}
    if "initial configuration dialog" in low or "[yes/no]" in low:
        return {"state": "setup-dialog", "hostname": None}
    if "username:" in low or "login:" in low or "password:" in low:
        return {"state": "login", "hostname": None}
    if not lines:
        return {"state": "silent", "hostname": None}      # booting, or another console session holds it
    return {"state": "unknown", "hostname": None}


def parse_version(text: str) -> dict:
    """From 'show version | include Software|MAC|Processor board': role (router/switch), unique id, image."""
    out = {"role": None, "uid": None, "image": None}
    if re.search(r"Virtual PC Simulator|\bVPCS\b", text):
        return {"role": "host", "uid": None, "image": "VPCS"}
    sw = [l for l in text.splitlines() if "software" in l.lower() and "| include" not in l.lower()
          and "show version" not in l.lower()]
    if sw:
        out["image"] = sw[0].strip()[:120]
        out["role"] = "switch" if any(SWITCH_IMAGE.search(l) for l in sw) else "router"
    m = re.search(r"Base ethernet MAC Address\s*:\s*([0-9A-Fa-f:.\-]{12,17})", text)
    if m:
        out["uid"] = m.group(1).lower()
    else:
        m = re.search(r"Processor board ID\s+(\S+)", text)
        if m:
            out["uid"] = m.group(1)
    return out


def fingerprint(host: str, port: int) -> dict:
    info = {"port": port, "state": "silent", "hostname": None, "role": None, "uid": None, "tail": ""}
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            text = _read_for(s, 1.2)
            for _ in range(2):                           # Enter only: harmless on any console
                try:
                    s.sendall(b"\r\n")
                except OSError:
                    break
                text += _read_for(s, 1.8)
                if parse_console(text)["state"] == "ready":
                    break
            state = parse_console(text)
            if state["state"] == "ready" and state["hostname"] and state["hostname"].lower() == "vpcs":
                info["role"] = "host"                    # virtual PC: not an IOS device, send nothing
            elif state["state"] == "ready" and "(" not in text.strip().splitlines()[-1]:
                try:                                     # one read-only command
                    s.sendall(VERSION_CMD.encode() + b"\r\n")
                    ver = _read_for(s, 3.5)
                    info.update({k: v for k, v in parse_version(ver).items() if k in ("role", "uid")})
                    info["image"] = parse_version(ver)["image"]
                except OSError:
                    pass
    except OSError:
        info["state"] = "unreachable"
        return info
    info.update(parse_console(text))
    info["tail"] = "\n".join(text.strip().splitlines()[-4:])
    return info


def probe(host: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "timeout"


def scan(host: str, lo: int, hi: int) -> tuple[dict, list[dict]]:
    """Returns (counts, found) where found = fingerprints of every open port."""
    ports = list(range(lo, hi + 1))
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda p: probe(host, p), ports))
    counts = {k: results.count(k) for k in ("open", "refused", "timeout")}
    open_ports = [p for p, r in zip(ports, results) if r == "open"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        found = list(pool.map(lambda p: fingerprint(host, p), open_ports))
    return counts, sorted(found, key=lambda f: f["port"])


# --------------------------------------------------------------------------- planning (pure, tested)
def plan_update(existing: dict, found: list[dict], host: str, lo: int, hi: int,
                device_type: str = "cisco_ios_telnet") -> tuple[dict, list[str], list[str]]:
    """Decide the new devices.json. Returns (new_devices, changes, warnings). Does no I/O.

    Naming rules:
      * a node you already named is recognised by its unique ID (MAC/board ID), then by its recorded hostname,
        then by its port: it keeps YOUR name even if its port or hostname changed;
      * a node with a real hostname (not 'Router'/'Switch') is named after that hostname;
      * a new node with a factory hostname is named by what it is: R1, R2... for routers, switch1, switch2... for switches."""
    changes, warnings = [], []

    def in_scope(d):
        try:
            return d.get("host") == host and lo <= int(d.get("port")) <= hi
        except (TypeError, ValueError):
            return False

    scoped = {n: d for n, d in existing.items() if in_scope(d)}
    by_uid = {str(d["uid"]).lower(): n for n, d in scoped.items() if d.get("uid")}
    by_alias = {str(d["hostname"]).lower(): n for n, d in scoped.items() if d.get("hostname")}
    by_port = {int(d["port"]): n for n, d in scoped.items()}
    used = {n.lower() for n, d in existing.items() if n not in scoped}      # names of entries we never touch
    claimed: set[str] = set()
    placed: dict[int, tuple[str, dict]] = {}

    def is_real(f):
        return bool(f["hostname"]) and f["hostname"].lower() not in DEFAULT_HOSTNAMES

    def compatible(old_name, f):
        r = scoped[old_name].get("role")
        return not (r and f.get("role") and r != f["role"])

    def place(f, name, old_name):
        entry = dict(scoped[old_name]) if old_name else {}
        entry.update({"host": host, "device_type": entry.get("device_type", device_type), "port": f["port"]})
        if is_real(f):
            entry["hostname"] = f["hostname"]
        if f.get("role"):
            entry["role"] = f["role"]
        if f.get("uid"):
            entry["uid"] = f["uid"]
        used.add(name.lower())
        placed[f["port"]] = (name, entry)
        if old_name:
            claimed.add(old_name)

    unmatched = []
    for f in found:                                                    # pass 1: nodes we can recognise
        port, uid = f["port"], str(f.get("uid") or "").lower()
        old = None
        if uid and uid in by_uid and by_uid[uid] not in claimed:
            old = by_uid[uid]
        elif is_real(f) and f["hostname"].lower() in by_alias and by_alias[f["hostname"].lower()] not in claimed:
            old = by_alias[f["hostname"].lower()]
        elif is_real(f) and f["hostname"] in scoped and f["hostname"] not in claimed:
            old = f["hostname"]
        if old:
            place(f, old, old)
            continue
        if is_real(f):                                                 # new real hostname (or renamed router)
            same = by_port.get(port)
            old = same if same and same not in claimed and compatible(same, f) and not scoped[same].get("uid") else None
            name = f["hostname"]
            if name.lower() in used:
                name = f"{name}_{port}"
                warnings.append(f"Name '{f['hostname']}' was already taken, so port {port} is called '{name}'.")
            place(f, name, old)
            continue
        same = by_port.get(port)                                       # factory hostname or no prompt: trust the port
        if same and same not in claimed and compatible(same, f) \
                and not (uid and scoped[same].get("uid") and scoped[same]["uid"].lower() != uid):
            place(f, same, same)
            if f["state"] != "ready":
                warnings.append(f"{same} (port {port}) is '{f['state']}': kept as is, not verified.")
            continue
        unmatched.append(f)

    orphans = [n for n in scoped if n not in claimed]                  # pass 2: carry names over, else name by type
    for role in ("router", "switch", None):
        group = [f for f in unmatched if f.get("role") == role and f["state"] == "ready"]
        olds = [n for n in orphans if scoped[n].get("role") == role or (role is None and not scoped[n].get("role"))]
        if len(group) == 1 and len(olds) == 1:
            f, old = group[0], olds[0]
            place(f, old, old)
            orphans.remove(old)
            unmatched.remove(f)
            warnings.append(f"{old} moved to port {f['port']} (the only unmatched {role or 'node'}). "
                            f"Give devices different hostnames to make this certain.")
    for f in unmatched:
        role = f.get("role")
        if role in ROLE_PREFIX:
            n = 1
            while f"{ROLE_PREFIX[role]}{n}".lower() in used:
                n += 1
            name = f"{ROLE_PREFIX[role]}{n}"
            how = f"a {role}"
        else:
            name, how = f"Node{f['port']}", "a node whose type could not be read"
        place(f, name, None)
        warnings.append(f"Port {f['port']} is {how} with no real hostname: named {name}. "
                        f"Rename it in devices.json (or: 'rename {name} to <name> in devices.json') if you prefer.")

    new = {placed[p][0]: placed[p][1] for p in sorted(placed)}
    for name, d in existing.items():                                   # other hosts / outside the range: untouched
        if name not in scoped and name.lower() not in {n.lower() for n in new}:
            new[name] = d
            if d.get("host") == host and d.get("port") is not None:
                warnings.append(f"{name} uses port {d.get('port')}, outside the scanned range {lo}-{hi}: left alone.")

    for n in new:
        if n not in existing:
            kind = f" [{new[n]['role']}]" if new[n].get("role") else ""
            changes.append(f"+ added   {n}{kind}  ({new[n]['host']}:{new[n]['port']})")
        elif existing[n] != new[n]:
            if existing[n].get("port") != new[n]["port"]:
                changes.append(f"~ updated {n}  port {existing[n].get('port')} -> {new[n]['port']}")
            else:
                got = [k for k in ("role", "hostname", "uid") if new[n].get(k) != existing[n].get(k)]
                changes.append(f"~ updated {n}  (identified: {', '.join(f'{k}={new[n][k]}' for k in got if k != 'uid') or 'unique ID'})")
    for n in existing:
        if n not in new:
            changes.append(f"- removed {n}  ({existing[n].get('host')}:{existing[n].get('port')}) not running any more")
    return new, changes, warnings


# --------------------------------------------------------------------------- writing
def dumps(devices: dict) -> str:
    rows = [f'  {json.dumps(n)}: {json.dumps(d)}' for n, d in devices.items()]
    return "{\n" + ",\n".join(rows) + "\n}\n"


def write_devices(devices: dict) -> str | None:
    """Back up the old file, then write the new one. Returns the backup path (or None)."""
    path = netops.DEVICES_FILE
    backup = None
    if path.exists():
        backup = path.with_name(f"devices.{datetime.now():%Y%m%d_%H%M%S}.bak.json")
        shutil.copy2(path, backup)
    path.write_text(dumps(devices), encoding="utf-8")
    return str(backup) if backup else None
