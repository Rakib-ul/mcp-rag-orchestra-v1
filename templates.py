"""Tested Cisco IOS config templates.

The 3B model does NOT write commands. It only (1) picks a template and (2) extracts values
from your sentence. This module validates every value and renders the commands, so the
output is always correct IOS syntax and always contains only what you asked for.
"""
import ipaddress
import re

IFACE = re.compile(r"^[A-Za-z][A-Za-z-]*\s?\d+(/\d+)*(\.\d+)?$")        # Gi0/1, GigabitEthernet0/0, Vlan10
NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
VLAN_LIST = re.compile(r"^\d{1,4}([,-]\d{1,4})*$")


def _vlan_id(v: str) -> int:
    if not str(v).strip().isdigit() or not 1 <= int(v) <= 4094:
        raise ValueError(f"vlan_id '{v}' must be a number from 1 to 4094")
    return int(v)


def _iface(v: str) -> str:
    v = str(v).strip()
    if not IFACE.match(v):
        raise ValueError(f"interface '{v}' does not look like an interface name (example: GigabitEthernet0/1)")
    return v


def _ipv4(label: str, v: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except ValueError:
        raise ValueError(f"{label} '{v}' is not a valid IPv4 address") from None


def _mask(v: str) -> str:
    v = _ipv4("subnet_mask", v)
    try:
        ipaddress.IPv4Network(f"0.0.0.0/{v}")
    except ValueError:
        raise ValueError(f"subnet_mask '{v}' is not a valid subnet mask") from None
    return v


def _name(label: str, v: str) -> str:
    v = str(v).strip().replace(" ", "_")
    if not NAME.match(v):
        raise ValueError(f"{label} '{v}' may only contain letters, digits, _ and - (max 32)")
    return v


def _num(label: str, v: str, lo: int, hi: int) -> int:
    if not str(v).strip().isdigit() or not lo <= int(v) <= hi:
        raise ValueError(f"{label} '{v}' must be a number from {lo} to {hi}")
    return int(v)


def _area(v: str) -> str:
    v = str(v).strip()
    if v.isdigit():
        return str(int(v))
    return _ipv4("ospf_area", v)


# --- renderers: each returns (commands, verify_commands, reason) -----------------------------
def create_vlan(p):
    pairs = p.get("vlans") or [(p["vlan_id"], p.get("vlan_name", ""))]     # several VLANs in one request
    cmds, ids = [], []
    for vid, name in pairs:
        vid = _vlan_id(vid)
        ids.append(str(vid))
        cmds.append(f"vlan {vid}")
        if str(name or "").strip():
            cmds.append(f" name {_name('vlan_name', name)}")
    return cmds, ["show vlan brief"], f"Create VLAN {', '.join(ids)}"


def access_port(p):
    vid, itf = _vlan_id(p["vlan_id"]), _iface(p["interface"])
    cmds = [f"interface {itf}"]
    if p.get("description", "").strip():
        cmds.append(f" description {_name('description', p['description'])}")
    cmds += [" switchport mode access", f" switchport access vlan {vid}"]
    return cmds, [f"show running-config interface {itf}", "show vlan brief"], f"Set {itf} as access port in VLAN {vid}"


def trunk_port(p):
    itf = _iface(p["interface"])
    vl = str(p["allowed_vlans"]).replace(" ", "").lower()
    cmds = [f"interface {itf}", " switchport trunk encapsulation dot1q", " switchport mode trunk"]
    if vl == "all":
        cmds.append(" switchport trunk allowed vlan all")
        what = "all VLANs"
    elif VLAN_LIST.match(vl):
        cmds.append(f" switchport trunk allowed vlan add {vl}")
        what = f"VLANs {vl} (added to existing list)"
    else:
        raise ValueError(f"allowed_vlans '{vl}' must look like 10,20,30, 10-20 or all")
    return cmds, [f"show running-config interface {itf}", "show interfaces trunk"], f"Make {itf} a trunk and allow {what}"


def interface_ip(p):
    itf, ip, mask = _iface(p["interface"]), _ipv4("ip_address", p["ip_address"]), _mask(p["subnet_mask"])
    cmds = [f"interface {itf}"]
    if p.get("description", "").strip():
        cmds.append(f" description {_name('description', p['description'])}")
    cmds += [f" ip address {ip} {mask}", " no shutdown"]
    return cmds, [f"show running-config interface {itf}", "show ip interface brief"], f"Set {itf} to {ip} {mask}"


def interface_state(p):
    itf = _iface(p["interface"])
    st = str(p["state"]).strip().lower()
    if st not in ("up", "down"):
        raise ValueError("state must be 'up' or 'down'")
    cmds = [f"interface {itf}", " no shutdown" if st == "up" else " shutdown"]
    return cmds, ["show ip interface brief"], f"Bring {itf} {st} (administratively)"


def ospf_network(p):
    proc = _num("ospf_process", p["ospf_process"], 1, 65535)
    net, wild = _ipv4("network", p["network"]), _ipv4("wildcard", p["wildcard"])
    area = _area(p["ospf_area"])
    cmds = [f"router ospf {proc}"]
    if p.get("router_id", "").strip():
        cmds.append(f" router-id {_ipv4('router_id', p['router_id'])}")
    cmds.append(f" network {net} {wild} area {area}")
    return cmds, ["show ip ospf neighbor", "show ip protocols | section ospf"], f"Enable OSPF {proc} on {net} {wild} in area {area}"


def static_route(p):
    net, mask, nh = _ipv4("network", p["network"]), _mask(p["subnet_mask"]), _ipv4("next_hop", p["next_hop"])
    return [f"ip route {net} {mask} {nh}"], ["show ip route static"], f"Static route to {net} {mask} via {nh}"


def set_hostname(p):
    h = _name("hostname", p["hostname"])
    return [f"hostname {h}"], ["show running-config | include hostname"], f"Set hostname to {h}"


# name -> (required fields, description for the model, renderer)
TEMPLATES = {
    "create_vlan":     (["vlan_id"], "create a VLAN (vlan_id, optional vlan_name)", create_vlan),
    "access_port":     (["interface", "vlan_id"], "make an interface an access port in a VLAN (interface, vlan_id, optional description)", access_port),
    "trunk_port":      (["interface", "allowed_vlans"], "make an interface a trunk (interface, allowed_vlans)", trunk_port),
    "interface_ip":    (["interface", "ip_address", "subnet_mask"], "assign an IPv4 address to an interface (interface, ip_address, subnet_mask, optional description)", interface_ip),
    "interface_state": (["interface", "state"], "enable or disable an interface (interface, state=up|down)", interface_state),
    "ospf_network":    (["ospf_process", "network", "wildcard", "ospf_area"], "enable OSPF on a network (ospf_process, network, wildcard mask, ospf_area, optional router_id)", ospf_network),
    "static_route":    (["network", "subnet_mask", "next_hop"], "add a static route (network, subnet_mask, next_hop)", static_route),
    "set_hostname":    (["hostname"], "set the device hostname (hostname)", set_hostname),
}

EXAMPLES = {
    "create_vlan": "On R1, create VLAN 20 named VOICE",
    "access_port": "On R1, set GigabitEthernet0/1 as an access port in VLAN 20",
    "trunk_port": "On switch1, make Ethernet0/1 a trunk allowing VLANs 10,20 (or: allowing all VLANs)",
    "interface_ip": "On R1, set GigabitEthernet0/0 to 10.1.1.1 255.255.255.0",
    "interface_state": "On R1, shut down GigabitEthernet0/1 (or: enable GigabitEthernet0/1)",
    "ospf_network": "On R1, enable OSPF 1 on 10.0.0.0 0.0.0.255 area 0",
    "static_route": "On R1, add a static route to 10.9.0.0 255.255.0.0 via 192.168.1.1",
    "set_hostname": "On R1, set the hostname to DHK-CORE-01",
}

FIELDS = ["vlan_id", "vlan_name", "interface", "description", "allowed_vlans", "ip_address", "subnet_mask",
          "state", "ospf_process", "network", "wildcard", "ospf_area", "router_id", "next_hop", "hostname"]

SCHEMA = {
    "type": "object",
    "properties": {"template": {"type": "string", "enum": list(TEMPLATES) + ["none"]},
                   **{f: {"type": "string"} for f in FIELDS}},
    "required": ["template"] + FIELDS,
}

SYSTEM = ("You convert a network engineer's request into a JSON form. Pick the ONE template that matches, "
          "and copy the values from the request. Use an empty string for any value the request does not state. "
          "NEVER invent or guess values. If no template matches, use \"none\".\nTemplates:\n"
          + "\n".join(f"- {k}: {v[1]}" for k, v in TEMPLATES.items()))


def build(form: dict):
    """Return ('ok', commands, verify, reason) or ('missing', [field names], msg) or ('invalid', msg) or ('none',)."""
    name = form.get("template", "none")
    if name not in TEMPLATES:
        return ("none",)
    required, _, render = TEMPLATES[name]
    missing = [f for f in required if not str(form.get(f, "")).strip()]
    if missing:
        return ("missing", missing, f"For '{name}' I still need: {', '.join(missing)}.\nExample: {EXAMPLES[name]}")
    try:
        cmds, verify, reason = render(form)
    except ValueError as e:
        return ("invalid", f"{e}\nExample: {EXAMPLES[name]}")
    return ("ok", cmds, verify, reason, name)


# --- anti-hallucination: values must really come from the user's sentence -----------------------
_RX = {
    "vlan_id": r"\bvlan\s*(?:id\s*)?(\d{1,4})\b",
    "vlan_name": r"\b(?:named|name|called)\s+['\"]?([A-Za-z0-9_-]+)",
    "ospf_process": r"\bospf\s+(?:process(?:-id)?\s+)?(\d{1,5})\b",
    "ospf_area": r"\barea\s+(\d+(?:\.\d+\.\d+\.\d+)?)\b",
    "interface": r"\b((?:gigabitethernet|gigabit|gig|gi|fastethernet|fast|fa|tengigabitethernet|te|ethernet|eth|loopback|lo|serial|se)\s?\d+(?:/\d+)*(?:\.\d+)?|(?:e|et)\d+/\d+(?:/\d+)?)\b",
    "hostname": r"\bhostname\s+(?:to\s+|as\s+)?([A-Za-z0-9_-]+)",
}


def _norm(s) -> str:
    return re.sub(r"\s+", "", str(s)).lower()


def ground(form: dict, text: str) -> dict:
    """Drop any value the model produced that is not actually in the user's text (e.g. 'default_vlan_id'),
    then recover the unambiguous ones with regexes. The model can never inject a value you did not write."""
    out, t = dict(form), _norm(text)
    for f in FIELDS:
        v = str(out.get(f, "")).strip()
        if not v or f == "state":
            continue
        tail = re.search(r"\d+(?:/\d+)*(?:\.\d+)?$", v) if f == "interface" else None
        if _norm(v) not in t and not (tail and tail.group(0) in t):
            out[f] = ""
    for f, rx in _RX.items():
        if not str(out.get(f, "")).strip():
            m = re.search(rx, text, re.I)
            if m:
                out[f] = m.group(1)
    return out


# --- keyword routing: obvious phrases choose the template in code; the model is only a fallback ----
_IFACE_WORD = r"\b(?:interface|(?:gi|gig|fa|fast|te|eth|lo|serial|se)[a-z]*\s?\d)"
_ROUTES = [
    (r"static route|ip route", "static_route"),
    (r"\bospf\b", "ospf_network"),
    (r"\btrunk", "trunk_port"),
    (r"access port|switchport access|access vlan|\bin\s+vlan\s*\d", "access_port"),
    (r"\bhostname\b", "set_hostname"),
    (r"ip\s+addr", "interface_ip"),
    (r"\b(?:create|add|new|make)\b.*\bvlan\b|\bvlan\s*\d+\s+(?:named|name|called)\b", "create_vlan"),
    (r"\b(?:shut\s*down|shutdown|no\s*shut|bring|enable|disable|turn)\b.*" + _IFACE_WORD, "interface_state"),
    (r"\d+\.\d+\.\d+\.\d+\s+255\.\d+\.\d+\.\d+", "interface_ip"),
]


def route_hint(text: str):
    low = text.lower()
    for rx, name in _ROUTES:
        if re.search(rx, low):
            return name
    return None


def _derive_state(text: str):
    low = text.lower()
    if re.search(r"no\s*shut|\benable|bring\s+up|turn\s+on|\bup\b", low):
        return "up"
    if re.search(r"shut|disable|bring\s+down|turn\s+off|\bdown\b", low):
        return "down"
    return None


_ground_values = ground


def extract_vlans(text: str) -> list[tuple[str, str]]:
    """'vlan 10 name HR and vlan 20 name IT' -> [('10','HR'), ('20','IT')];  'vlans 10, 20 and 30' -> ids without names."""
    pairs, seen = [], set()
    for m in re.finditer(r"\bvlan\s*(\d{1,4})\b(?:\s+(?:named|name|called)\s+['\"]?([A-Za-z0-9_-]+))?", text, re.I):
        if m.group(1) not in seen:
            seen.add(m.group(1))
            pairs.append((m.group(1), m.group(2) or ""))
    for m in re.finditer(r"\bvlans\s+((?:\d{1,4}\s*(?:,|and|&)?\s*)+)", text, re.I):
        for vid in re.findall(r"\d{1,4}", m.group(1)):
            if vid not in seen:
                seen.add(vid)
                pairs.append((vid, ""))
    return pairs


def ground(form: dict, text: str) -> dict:  # noqa: F811  (wraps the value check above)
    out = _ground_values(form, text)
    m = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})(?!\d)", text)   # 10.10.10.1/24 style
    if m and 0 <= int(m.group(2)) <= 32 and not str(out.get("subnet_mask", "")).strip():
        out["ip_address"] = out.get("ip_address") or m.group(1)
        out["subnet_mask"] = str(ipaddress.IPv4Network(f"0.0.0.0/{m.group(2)}").netmask)
    hint = route_hint(text)
    if hint:
        out["template"] = hint
    if out.get("template") == "trunk_port" and not re.search(r"\d", str(out.get("allowed_vlans", ""))) \
            and re.search(r"\ball\s+vlans?\b|\bvlans?\s+all\b|\ballow(?:ing|ed)?\s+all\b", text, re.I):
        out["allowed_vlans"] = "all"
    if out.get("template") == "create_vlan":
        pairs = extract_vlans(text)
        if pairs:
            out["vlans"] = pairs
            out["vlan_id"], out["vlan_name"] = pairs[0]
    if out.get("template") == "interface_state":
        st = _derive_state(text)
        if st:
            out["state"] = st
    return out
