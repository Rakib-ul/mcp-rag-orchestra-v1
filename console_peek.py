"""Show what a device console is saying right now (read-only: it only presses Enter twice).

    python console_peek.py R1
    python console_peek.py 192.168.152.128 32769
"""
import socket
import sys
import time

import netops

if len(sys.argv) == 3:
    host, port = sys.argv[1], int(sys.argv[2])
else:
    name, dev = netops.get_device(sys.argv[1] if len(sys.argv) > 1 else "R1")
    host, port = dev["host"], int(dev["port"])

IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251


def read_for(sock, seconds):
    """Read for a while, refusing telnet option negotiation, return the visible text."""
    end, data = time.time() + seconds, b""
    sock.settimeout(0.5)
    while time.time() < end:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        except OSError:          # connection reset/closed by the console: keep what we already have
            break
        if not chunk:
            break
        i, clean = 0, b""
        while i < len(chunk):
            if chunk[i] == IAC and i + 2 < len(chunk) + 0 and chunk[i + 1] in (DO, WILL, DONT, WONT):
                reply = WONT if chunk[i + 1] == DO else DONT if chunk[i + 1] == WILL else None
                if reply:
                    try:
                        sock.sendall(bytes([IAC, reply, chunk[i + 2]]))
                    except OSError:
                        pass
                i += 3
            else:
                clean += chunk[i:i + 1]
                i += 1
        data += clean
    return data.decode("utf-8", errors="replace")


print(f"Connecting to {host}:{port} ...")
try:
    s = socket.create_connection((host, port), timeout=10)
except OSError as e:
    sys.exit(f"Could not connect: {e}")
with s:
    def enter():
        try:
            s.sendall(b"\r\n")
        except OSError:
            pass

    first = read_for(s, 2)
    enter()
    second = read_for(s, 3)
    enter()
    third = read_for(s, 3)

shown = (first + second + third).replace("\r", "")
print("----- console output (last 25 lines) -----")
print("\n".join(shown.strip("\n").split("\n")[-25:]) or "(nothing at all - the node may still be booting)")
print("-----------------------------------------")
low = shown.lower()
if "initial configuration dialog" in low or "[yes/no]" in low:
    print("DIAGNOSIS: the router is at the first-boot setup dialog. In the EVE web console type: no  (Enter),\n"
          "           wait for 'Router>' then close that console tab and run connect_test.py again.")
elif "username:" in low or "login:" in low:
    print("DIAGNOSIS: the router asks for a login. Run connect_test.py and enter the username and password.")
elif "password:" in low:
    print("DIAGNOSIS: the router asks for a password. Run connect_test.py and enter it.")
elif shown.rstrip().endswith((">", "#")):
    print("DIAGNOSIS: the router is at a normal prompt. Netmiko should work; send me this output.")
elif not shown.strip():
    print("DIAGNOSIS: silent console. Wait 1-2 minutes for boot, close other console tabs for this node, retry.")
else:
    print("DIAGNOSIS: unrecognised. Send me the output above.")
