"""Network operations + safety layer.

Everything that can touch a device lives here. The rules are enforced in CODE,
not in the model's prompt:
  * the model can only READ (show commands) and PROPOSE changes
  * only the human-run agent.py can approve and apply a change
  * dangerous commands are blocked, risky ones are flagged
  * every action is written to logs/audit.log

Set NETAI_MOCK=1 to use fake in-file devices (safe practice mode, no network needed).
"""
import difflib
import ipaddress
import json
import os
import re
import time
import uuid
from datetime import datetime

from common import DATA, LOGS, ROOT

PENDING = DATA / "pending"
BACKUPS = DATA / "backups"
MOCKDIR = DATA / "mock"
DEVICES_FILE = ROOT / "devices.json"
AUDIT = LOGS / "audit.log"

for _d in (PENDING, BACKUPS, MOCKDIR, LOGS):
    _d.mkdir(parents=True, exist_ok=True)


def mock_enabled() -> bool:
    return os.environ.get("NETAI_MOCK") == "1"


# --------------------------------------------------------------------------- audit
def audit(event: str, **fields) -> None:
    rec = {"time": datetime.now().isoformat(timespec="seconds"), "event": event, **fields}
    with AUDIT.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- devices
def load_devices() -> dict:
    if not DEVICES_FILE.exists():
        return {}
    return json.loads(DEVICES_FILE.read_text(encoding="utf-8"))


def get_device(name: str) -> tuple[str, dict]:
    devices = load_devices()
    for key, dev in devices.items():
        if key.lower() == name.strip().lower():
            return key, dev
    raise KeyError(f"Unknown device '{name}'. Known devices: {', '.join(devices) or 'none (edit devices.json)'}")


# --------------------------------------------------------------------------- validation
# Hard blocks: these are never allowed in a proposal.
BLOCKED = [
    (r"^(reload|erase|format|delete|copy|tclsh|license|boot)\b", "destructive or system-level command"),
    (r"^write\b", "saving is a separate step that only YOU can approve"),
    (r"^crypto\s+key\s+zeroize\b", "would break SSH access"),
    (r"^(show|debug|undebug)\b", "not a configuration command (use show_command to read)"),
    (r"[;`]|\$\(", "unsafe characters"),
]

# Soft warnings: allowed, but shown to you in red before you approve.
RISKY = [
    (r"^shutdown\b", "shuts something down: could cut your own access"),
    (r"^no\s+(?!shutdown\b)", "REMOVES configuration"),
    (r"\bip\s+address\b", "changes an IP address: if this is the management interface you may lose access"),
    (r"access-list|access-class|access-group", "ACL change: check you do not block management traffic"),
    (r"^line\s+(vty|con|aux)|transport\s+input|^login\b|^password\b", "changes device access settings"),
    (r"^(username|enable\s+(secret|password))\b", "changes credentials"),
    (r"^ip\s+route\b", "static route change"),
    (r"^router\s+(ospf|bgp|eigrp|rip)\b", "routing protocol change"),
    (r"switchport\s+trunk\s+allowed\s+vlan\s+(?!add\b|remove\b|except\b|all\b)", "REPLACES the whole allowed-VLAN list (did you mean 'add'?)"),
    (r"spanning-tree", "spanning-tree change can cause a network-wide outage"),
]

_NOOP_LINES = {"conf t", "configure terminal", "end", "exit-config"}
READ_PREFIXES = ("show ", "ping ", "traceroute ")
PIPE_OK = {"include", "exclude", "begin", "section", "count", "format"}


def validate_show(cmd: str) -> str:
    """Return the cleaned read-only command, or raise ValueError."""
    cmd = " ".join(cmd.strip().split())
    low = cmd.lower()
    if not low.startswith(READ_PREFIXES):
        raise ValueError("Only read-only commands are allowed here (show / ping / traceroute).")
    if re.search(r"[;`\n]|\$\(", cmd):
        raise ValueError("Unsafe characters in command.")
    for part in cmd.split("|")[1:]:
        first = part.strip().split(" ")[0].lower()
        if first not in PIPE_OK:
            raise ValueError(f"Pipe filter '{first}' is not allowed (use include/exclude/begin/section).")
    return cmd


def normalize_commands(text: str) -> list[str]:
    """Turn multi-line text into a clean list of config lines (keeps indentation-free form)."""
    lines = []
    for raw in text.replace("\r", "").split("\n"):
        line = raw.strip()
        if not line or line.startswith("!") or line.lower() in _NOOP_LINES:
            continue
        lines.append(line)
    return lines


def check_commands(lines: list[str]) -> tuple[list[str], list[str]]:
    """Return (blocked_messages, warnings)."""
    blocked, warnings = [], []
    if not lines:
        blocked.append("No commands given.")
    if len(lines) > 200:
        blocked.append("Too many lines (max 200 per proposal).")
    for ln in lines:
        probe = re.sub(r"^do\s+", "", ln.lower())
        for pat, why in BLOCKED:
            if re.search(pat, probe):
                blocked.append(f"'{ln}': {why}")
                break
        else:
            for pat, why in RISKY:
                if re.search(pat, probe):
                    warnings.append(f"'{ln}': {why}")
    return blocked, warnings


# --------------------------------------------------------------------------- mock devices
_MOCK_BASE = """\
Building configuration...

hostname {name}
!
vlan 10
 name USERS
!
interface Loopback0
 ip address 10.255.0.{n} 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 192.168.100.{n} 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 no ip address
 shutdown
!
router ospf 1
 router-id 10.255.0.{n}
!
line vty 0 4
 transport input ssh
end
"""


def _mock_cfg_path(name: str):
    return MOCKDIR / f"{name}.cfg"


def _mock_cfg(name: str) -> str:
    p = _mock_cfg_path(name)
    if not p.exists():
        n = (abs(hash(name)) % 200) + 1
        p.write_text(_MOCK_BASE.format(name=name, n=n), encoding="utf-8")
    return p.read_text(encoding="utf-8")


def _mock_show(name: str, cmd: str) -> str:
    low = cmd.lower()
    cfg = _mock_cfg(name)
    if low.startswith(("show running-config", "show run")):
        out = cfg
        if "| section" in low or "| include" in low:
            word = cmd.split("|", 1)[1].strip().split(" ", 1)[1].strip().lower()
            out = "\n".join(l for l in cfg.splitlines() if word in l.lower())
        return out
    if low.startswith("show ip interface brief"):
        rows = ["Interface              IP-Address      OK? Method Status                Protocol"]
        iface = None
        for l in cfg.splitlines():
            if l.startswith("interface "):
                iface = l.split(" ", 1)[1]
                ip, down = "unassigned", False
            elif iface and l.startswith(" ip address "):
                ip = l.split()[2]
            elif iface and l.strip() == "shutdown":
                down = True
            if l.strip() == "!" and iface:
                st = "administratively down  down" if down else "up                    up"
                rows.append(f"{iface:<22} {ip:<15} YES manual {st}")
                iface = None
        return "\n".join(rows)
    if low.startswith("show version"):
        return f"Cisco IOS Software [MOCK], Version 15.9(3)M6\n{name} uptime is 3 days, 2 hours"
    if low.startswith("show vlan"):
        vlans = re.findall(r"^vlan (\d+)\n name (\S+)", cfg, flags=re.M)
        rows = ["VLAN Name                             Status"]
        rows += [f"{v:<4} {n:<33} active" for v, n in vlans]
        return "\n".join(rows)
    if low.startswith("ping "):
        ip = cmd.split()[1]
        ok = _mock_reach(name, cfg, ip)
        marks, pct = ("!!!", 100) if ok else ("...", 0)
        return (f"Type escape sequence to abort.\nSending 3, 100-byte ICMP Echos to {ip}, timeout is 1 seconds:\n{marks}\n"
                f"Success rate is {pct} percent ({3 if ok else 0}/3)" + (", round-trip min/avg/max = 1/1/1 ms" if ok else ""))
    if low.startswith("show ip route "):
        try:
            ip = ipaddress.ip_address(cmd.split()[3])
        except ValueError:                       # 'show ip route static' / 'connected' etc.
            rows = [f"S    {m.group(1)} [1/0] via {m.group(3)}" for m in
                    re.finditer(r"^ip route (\S+) (\S+) (\S+)", cfg, re.M)]
            return "\n".join(rows) if rows else "(no static routes)"
        for ifn, _, net, shut in _mock_ifaces(cfg):
            if not shut and ip in net:
                return (f"Routing entry for {net}\n  Known via \"connected\", distance 0, metric 0 (connected, via interface)\n"
                        f"  Routing Descriptor Blocks:\n  * directly connected, via {ifn}\n      Route metric is 0, traffic share count is 1")
        return "% Network not in table"
    if low.startswith("show ip arp"):
        return "Protocol  Address          Age (min)  Hardware Addr   Type   Interface"
    if low.startswith("show access-lists"):
        return ""
    return f"% [mock device] no canned output for: {cmd}"


def _mock_ifaces(cfg: str):
    """[(name, ip, network, shutdown)] for interfaces that have an IPv4 address."""
    out = []
    for block in re.split(r"^interface\s+", cfg, flags=re.M)[1:]:
        block = block.split("\n!")[0]
        name = block.splitlines()[0].strip()
        m = re.search(r"^\s*ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", block, re.M)
        if m:
            shut = bool(re.search(r"^\s*shutdown\s*$", block, re.M))
            out.append((name, m.group(1), ipaddress.IPv4Interface(f"{m.group(1)}/{m.group(2)}").network, shut))
    return out


def _mock_reach(name: str, cfg: str, ip: str) -> bool:
    """Mock ping: own address, or an address on another mock device that is up and on a connected subnet."""
    ifs = _mock_ifaces(cfg)
    if any(i == ip and not s for _, i, _, s in ifs):
        return True
    if not any(not s and ipaddress.ip_address(ip) in net for _, _, net, s in ifs):
        return False
    for p in MOCKDIR.glob("*.cfg"):
        if p.stem != name and any(i == ip and not s for _, i, _, s in _mock_ifaces(p.read_text(encoding="utf-8"))):
            return True
    return False


_MOCK_PARENT = re.compile(r"^(interface|router|vlan|line|ip access-list|policy-map|class-map|route-map|vrf definition)\b")
_MOCK_TOPLEVEL = re.compile(r"^(hostname|ip route|ip domain|ip name-server|username|enable|service|no service|banner|logging|ntp|snmp-server|access-list)\b")


def _mock_push(name: str, lines: list[str]) -> str:
    """Mock device: merge config lines into the stored config like IOS would (no shutdown removes shutdown, etc.)."""
    blocks, cur = [], None
    for ln in _mock_cfg(name).rstrip().splitlines():
        if ln.startswith(" "):
            if cur:
                cur[1].append(ln)
        else:
            cur = [ln, []]
            blocks.append(cur)
    parents = {b[0]: b for b in blocks}
    cur = None
    for raw in lines:
        text = raw.strip()
        is_child = raw.startswith(" ") and cur is not None
        if not is_child:
            if _MOCK_PARENT.match(text):
                is_header = True
            elif _MOCK_TOPLEVEL.match(text) or cur is None:
                is_header = None          # a standalone global command
            else:
                is_child = True           # IOS infers the sub-mode: it belongs to the current parent
                is_header = False
            if not is_child:
                if text.split()[0] == "hostname":
                    blocks[:] = [b for b in blocks if not b[0].startswith("hostname ")]
                    parents = {b[0]: b for b in blocks}
                if text in parents:
                    cur = parents[text] if is_header else None
                else:
                    new_block = [text, []]
                    parents[text] = new_block
                    end = next((i for i, b in enumerate(blocks) if b[0].strip() == "end"), len(blocks))
                    blocks.insert(end, new_block)
                    blocks.insert(end + 1, ["!", []])
                    cur = new_block if is_header else None
                continue
        if text == "no shutdown":
            cur[1] = [c for c in cur[1] if c.strip() != "shutdown"]
        elif text.startswith("no "):
            cur[1] = [c for c in cur[1] if c.strip() != text[3:]]
        else:
            key = " ".join(text.split()[:2])
            cur[1] = [c for c in cur[1] if " ".join(c.split()[:2]) != key] + [" " + text]
    out = []
    for hdr, kids in blocks:
        out.append(hdr)
        out += kids
    if not out or out[-1].strip() != "end":
        out.append("end")
    _mock_cfg_path(name).write_text("\n".join(out) + "\n", encoding="utf-8")
    return "\n".join(f"{name}(config)#{l}" for l in lines)


# --------------------------------------------------------------------------- real devices
def _connect(dev: dict):
    from netmiko import ConnectHandler
    params = {
        "device_type": dev.get("device_type", "cisco_ios"),
        "host": dev["host"],
        "username": os.environ.get("NET_USER", dev.get("username", "")),
        "password": os.environ.get("NET_PASS", ""),
        "secret": os.environ.get("NET_SECRET", ""),
        "conn_timeout": 20,
        "auth_timeout": 20,
        "banner_timeout": 20,
    }
    if dev.get("port"):
        params["port"] = int(dev["port"])
    if params["device_type"].endswith("_telnet"):
        params["global_delay_factor"] = 2      # lab consoles are slow
    if dev.get("role") == "host":
        raise RuntimeError("this is a virtual PC (VPCS), not an IOS device: it has no CLI the agent can manage. "
                           "Use its own console (e.g. 'ip 192.168.10.100/24 192.168.10.1').")
    conn, last = None, None
    for attempt in range(3):                    # EVE consoles sometimes need a moment after the previous session closed
        try:
            conn = ConnectHandler(**params)
            break
        except Exception as e:
            last = e
            time.sleep(3 * (attempt + 1))
    if conn is None:
        raise last
    try:
        if not conn.check_enable_mode():
            conn.enable()                       # works with or without an enable secret
    except Exception:
        pass
    return conn


def _run_show(name: str, dev: dict, cmd: str) -> str:
    if mock_enabled():
        return _mock_show(name, cmd)
    conn = _connect(dev)
    try:
        return conn.send_command(cmd, read_timeout=60)
    finally:
        conn.disconnect()


class ReadSession:
    """Keeps ONE connection per device open while a playbook runs (EVE consoles allow a single login, and
    reconnecting for every command is slow). Every command is validated as read-only, exactly like show_command."""

    def __init__(self):
        self.conns = {}

    def run(self, device: str, command: str) -> str:
        name, dev = get_device(device)
        cmd = validate_show(command)
        audit("show", device=name, command=cmd)
        if mock_enabled():
            return _mock_show(name, cmd)
        if name not in self.conns:
            self.conns[name] = _connect(dev)
        return self.conns[name].send_command(cmd, read_timeout=60)

    def hostname(self, device: str) -> str:
        """The hostname the device announces (its prompt), used to match CDP neighbours."""
        name, dev = get_device(device)
        if mock_enabled():
            return name
        if name not in self.conns:
            self.conns[name] = _connect(dev)
        return self.conns[name].base_prompt

    def close(self) -> None:
        for c in self.conns.values():
            try:
                c.disconnect()
            except Exception:
                pass
        self.conns.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# --------------------------------------------------------------------------- READ tools (model may call)
def show_command(device: str, command: str) -> str:
    name, dev = get_device(device)
    cmd = validate_show(command)
    audit("show", device=name, command=cmd)
    return _run_show(name, dev, cmd)


def get_running_config(device: str) -> str:
    return show_command(device, "show running-config")


def backup_config(device: str) -> str:
    name, dev = get_device(device)
    cfg = _run_show(name, dev, "show running-config")
    path = BACKUPS / f"{name}_{datetime.now():%Y%m%d_%H%M%S}.cfg"
    path.write_text(cfg, encoding="utf-8")
    audit("backup", device=name, file=str(path))
    return f"Backup saved: {path}"


def list_devices() -> str:
    devices = load_devices()
    if not devices:
        return "No devices defined. Edit devices.json."
    return "\n".join(f"{k}: {v.get('host')} ({v.get('device_type', 'cisco_ios')})" for k, v in devices.items())


# --------------------------------------------------------------------------- PROPOSE (model may call, applies nothing)
def propose_change(device: str, commands: str, verify_commands: str = "", reason: str = "") -> str:
    name, dev = get_device(device)
    lines = normalize_commands(commands)
    blocked, warnings = check_commands(lines)
    if blocked:
        audit("proposal_blocked", device=name, commands=lines, blocked=blocked)
        return "REJECTED by safety checks:\n- " + "\n- ".join(blocked) + "\nFix the commands and propose again."

    verify = []
    for v in normalize_commands(verify_commands):
        try:
            verify.append(validate_show(v))
        except ValueError as e:
            return f"REJECTED: verify command '{v}': {e}"

    already = []
    try:
        running = {l.strip() for l in _run_show(name, dev, "show running-config").splitlines()}
        already = [l for l in lines if l in running and not re.match(r"^(interface|router|vlan|line)\b", l)]
    except Exception as e:  # device unreachable: still allow the proposal, say so
        warnings.append(f"Could not read current config to compare ({type(e).__name__}).")

    cid = uuid.uuid4().hex[:8]
    record = {
        "id": cid, "status": "pending", "device": name, "commands": lines,
        "verify_commands": verify, "reason": reason, "warnings": warnings,
        "already_present": already, "created": datetime.now().isoformat(timespec="seconds"),
    }
    (PENDING / f"{cid}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    audit("proposal", **record)
    return (f"Proposal {cid} saved for {name}. NOTHING HAS BEEN APPLIED. "
            f"The human must review and approve it in the terminal. "
            f"Tell the user it is waiting for their approval.")


# --------------------------------------------------------------------------- HUMAN-ONLY (used by agent.py, never exposed as tools)
def _load(cid: str) -> dict:
    return json.loads((PENDING / f"{cid}.json").read_text(encoding="utf-8"))


def _store(rec: dict) -> None:
    (PENDING / f"{rec['id']}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")


def list_pending() -> list[dict]:
    recs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(PENDING.glob("*.json"))]
    return [r for r in recs if r["status"] == "pending"]


def reject(cid: str, reason: str = "") -> None:
    rec = _load(cid)
    rec["status"], rec["reject_reason"] = "rejected", reason
    _store(rec)
    audit("rejected", id=cid, reason=reason)


def approve(cid: str) -> None:
    rec = _load(cid)
    if rec["status"] != "pending":
        raise RuntimeError(f"Proposal {cid} is {rec['status']}, not pending.")
    rec["status"] = "approved"
    _store(rec)
    audit("approved", id=cid)


def apply_change(cid: str) -> dict:
    """Apply an APPROVED proposal. Backs up first, diffs after, runs verify commands."""
    rec = _load(cid)
    if rec["status"] != "approved":
        raise PermissionError(f"Proposal {cid} is '{rec['status']}': refusing to apply without approval.")
    blocked, _ = check_commands(rec["commands"])  # re-check, in case the file was edited
    if blocked:
        raise PermissionError("Safety re-check failed: " + "; ".join(blocked))

    name, dev = get_device(rec["device"])
    before = _run_show(name, dev, "show running-config")
    backup = BACKUPS / f"{name}_{datetime.now():%Y%m%d_%H%M%S}_before_{cid}.cfg"
    backup.write_text(before, encoding="utf-8")

    if mock_enabled():
        output = _mock_push(name, rec["commands"])
    else:
        conn = _connect(dev)
        try:
            output = conn.send_config_set(rec["commands"], read_timeout=60)
        finally:
            conn.disconnect()

    errors = [l for l in output.splitlines() if l.strip().startswith("%")]
    after = _run_show(name, dev, "show running-config")
    diff = "\n".join(difflib.unified_diff(
        before.splitlines(), after.splitlines(), "before", "after", lineterm="", n=1))
    verify = {v: _run_show(name, dev, v) for v in rec["verify_commands"]}

    rec.update(status="applied", backup=str(backup), errors=errors, applied=datetime.now().isoformat(timespec="seconds"))
    _store(rec)
    audit("applied", id=cid, device=name, errors=errors, backup=str(backup))
    return {"output": output, "errors": errors, "diff": diff or "(no change in running-config)",
            "verify": verify, "backup": str(backup), "device": name}


def save_config(device: str) -> str:
    """Write running-config to startup-config. Human-approved only."""
    name, dev = get_device(device)
    audit("save", device=name)
    if mock_enabled():
        return f"[mock] {name}: configuration saved"
    conn = _connect(dev)
    try:
        return conn.save_config()
    finally:
        conn.disconnect()
