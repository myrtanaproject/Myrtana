"""Diagnostics of step 0b WITH A BRIDGE: the node's HS_DESC, the client's bootstrap, the CONNECT outcome.

Only counters and event codes: addresses, IPs, bridges and variable values are not printed.
Run from crypto\\v2 with the venv interpreter. The bridge is taken from the user's environment.
"""
import os
import re
import sys
import time

sys.path.insert(0, os.getcwd())

import onion_transport as ot  # noqa: E402
import tor_bridges  # noqa: E402
import tor_control  # noqa: E402
from stem.control import EventType  # noqa: E402

WAIT_S = 300


def watch_hs(tor, store):
    ctl = getattr(tor, "_ctl", None)
    if ctl is None:
        return False

    def on_event(ev):
        store.append((str(getattr(ev, "action", "")), str(getattr(ev, "reason", None) or "")))

    ctl.add_event_listener(on_event, EventType.HS_DESC)
    return True


def summarize(events):
    counts = {}
    for a, r in list(events):
        key = a + ("/" + r[:40] if r else "")
        key = re.sub(r"[0-9A-Fa-f]{16,}", "<hex>", key)
        counts[key] = counts.get(key, 0) + 1
    return counts


def main():
    cfg = tor_bridges.bridge_config()
    print("bridge in the configuration:", "yes (number of bridges: %d)" % cfg.count if cfg else "no (aborting)")
    if cfg is None:
        return 2
    seed = os.urandom(32)
    node = tor_control.TorNode(seed, network=True)
    listener = None
    client = None
    try:
        node.start()
        node_ev = []
        print("node HS_DESC subscription:", watch_hs(node, node_ev))
        listener = ot.OnionListener(lambda p: None)
        listener.start()
        addr = listener.publish(node)
        print("node: published with a listener")
        client = ot.SocksTor(network=True, startup_timeout=120, control=True)
        client.start()
        cli_ev = []
        print("client HS_DESC subscription:", watch_hs(client, cli_ev))
        t0 = time.monotonic()
        boot_seen = {}
        while time.monotonic() - t0 < WAIT_S:
            for m in re.finditer(r"Bootstrapped (\d+)%", client.log_text()):
                p = int(m.group(1))
                if p not in boot_seen:
                    boot_seen[p] = round(time.monotonic() - t0, 1)
            if 100 in boot_seen and any(a == "UPLOADED" for a, _ in list(node_ev)):
                break
            time.sleep(3)
        print("client bootstrap (percent and seconds from the start of polling):", boot_seen or "no data")
        print("node HS_DESC events:", summarize(node_ev) or "none")
        print("client HS_DESC events:", summarize(cli_ev) or "none")
        sender = client.sender(timeout=60)
        try:
            s = sender._socks_connect(addr.encode("ascii"), ot.VIRTUAL_PORT, time.monotonic() + 60)
            s.close()
            print("CONNECT: success")
        except ot.TransportError as e:
            print("CONNECT: TransportError:", str(e))
    finally:
        if client is not None:
            client.stop()
        if listener is not None:
            listener.stop()
        node.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
