"""Find the running EVE-NG nodes and keep devices.json up to date automatically.

    python scan_ports.py 192.168.152.128            # scan 32769-32868, then update devices.json
    python scan_ports.py 192.168.152.128 32769 33000
    python scan_ports.py 192.168.152.128 --dry-run  # show what would change, write nothing
    python scan_ports.py                            # uses the host already in devices.json

What it does: finds open console ports, reads each prompt and runs one read-only 'show version' to learn if the
node is a router or a switch (it never enters configuration mode), then adds new devices, fixes changed ports and removes entries whose node is
no longer running. The old file is saved first as devices.<time>.bak.json.
Start your lab nodes first: a console port only exists while its node is running.
"""
import sys

import discover
import netops

args = [a for a in sys.argv[1:] if not a.startswith("--")]
dry_run = "--dry-run" in sys.argv

existing = netops.load_devices()
host = args[0] if args else next((d["host"] for d in existing.values() if d.get("host")), "") \
    or input("EVE-NG IP: ").strip()
lo = int(args[1]) if len(args) > 1 else 32769
hi = int(args[2]) if len(args) > 2 else 32868


def web_ok() -> bool:
    return any(discover.probe(host, p, 3) == "open" for p in (80, 443))


if web_ok():
    print(f"EVE-NG web interface reachable on {host}: OK")
else:
    print(f"WARNING: cannot reach {host} on port 80/443 from this computer.")
    print("  -> It is probably on a different network (e.g. VMware NAT). Fix the network first.")

print(f"Scanning {host} ports {lo}-{hi} and reading each console (about 10-30 seconds)...")
counts, found = discover.scan(host, lo, hi)
print(f"Scanned {lo}-{hi}: open={counts['open']}  refused={counts['refused']}  timed out={counts['timeout']}")

if not found:
    if counts["refused"] > counts["timeout"]:
        print("\nThe host answers, but nothing is listening on these ports: your nodes are not running yet.")
        print("Add the nodes, right-click -> Start, wait about a minute, then run this again.")
    else:
        print("\nConnections time out: something is DROPPING traffic to these ports (firewall on the EVE")
        print("VM/laptop, or the VM network mode). Fix that first.")
    print("\ndevices.json was NOT changed (an empty scan is never used to wipe your devices).")
    sys.exit(1)

print("\nConsoles found:")
for f in found:
    label = f["hostname"] or f"({f['state']})"
    kind = f"  {f['role']}" if f.get("role") else ""
    uid = f"  id {f['uid']}" if f.get("uid") else ""
    print(f"  port {f['port']}: {label}{kind}{uid}" + (f"   [{f['state']}]" if f["hostname"] and f["state"] != "ready" else ""))
    if f["state"] in ("unknown", "silent") and f.get("tail"):
        print("      console shows: " + f["tail"].replace("\n", " | ")[-140:])

new, changes, warnings = discover.plan_update(existing, found, host, lo, hi)
print()
if changes:
    print("Changes to devices.json:")
    for c in changes:
        print("  " + c)
else:
    print("devices.json is already up to date. Nothing to change.")
for w in warnings:
    print(f"NOTE: {w}")

if changes and not dry_run:
    backup = discover.write_devices(new)
    print(f"\nSaved devices.json ({len(new)} devices). Previous version: {backup}")
    print("The agent reads this file on every request, so no restart is needed.")
elif changes:
    print("\n--dry-run: nothing was written.")
