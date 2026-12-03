"""Test the connection to ONE device from devices.json (read-only):  python connect_test.py R1"""
import getpass
import os
import sys

import netops

name = sys.argv[1] if len(sys.argv) > 1 else "R1"
if "NET_USER" not in os.environ:
    os.environ["NET_USER"] = input("Device username (Enter if none): ").strip()
    os.environ["NET_PASS"] = getpass.getpass("Device password (Enter if none): ")
    sec = getpass.getpass("Enable secret (Enter if none): ")
    if sec:
        os.environ["NET_SECRET"] = sec
try:
    _dev = netops.get_device(name)[1]
    print(f"Connecting to {name} at {_dev['host']}:{_dev.get('port', 'default')} ({_dev.get('device_type')}) from devices.json")
    print(netops.show_command(name, "show ip interface brief"))
    print("\nCONNECTION OK")
except Exception as e:
    print(f"\nFAILED: {type(e).__name__}: {e}")
    print("Check: node is started | port is right | no other telnet/web console is open on that node | "
          "this computer can reach the EVE-NG IP")
