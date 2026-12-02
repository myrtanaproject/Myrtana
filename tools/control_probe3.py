"""Control of the probe WITH A BRIDGE (option A). Argument: neg (step 0) or pos (step 0b).

The bridge is taken from the user's MYRTANA_BRIDGES environment variable; the values are not printed. The output is only
the fact of a bridge's presence (the number of bridges from bridge_config), the response codes and the time.
"""
import os
import sys
import time

sys.path.insert(0, os.getcwd())

import onion_transport as ot  # noqa: E402
import tor_bridges  # noqa: E402
import tor_control  # noqa: E402


def main(mode):
    print("mode:", mode)
    cfg = tor_bridges.bridge_config()
    if cfg is None:
        print("bridge in the configuration: no (aborting: the measurement is with a bridge)")
        return 2
    print("bridge in the configuration: yes (number of bridges: %d)" % cfg.count)
    seed = os.urandom(32)  # control seed, not written to a file
    node = tor_control.TorNode(seed, network=True)
    listener = None
    client = None
    try:
        node.start()
        print("node: tor started")
        if mode == "neg":
            addr = node.publish()  # backend 127.0.0.1:1 — does not listen
            print("node: address published without a listener")
        else:
            listener = ot.OnionListener(lambda packet: None)
            listener.start()
            addr = listener.publish(node)
            print("node: address published, listener started")
        client = ot.SocksTor(network=True, startup_timeout=120)
        client.start()
        print("client: SOCKS up")
        sender = client.sender(timeout=60)
        # The descriptor is not published instantly: repeat CONNECT every 10 s, up to 300 s
        # (as in test_b2_onion: waiting for the descriptor publication and retries).
        t0 = time.monotonic()
        codes = {}
        first_ok = None
        while time.monotonic() - t0 < 300:
            try:
                s = sender._socks_connect(ot._onion_host(addr), ot.VIRTUAL_PORT,
                                          time.monotonic() + 60)
                s.close()
                first_ok = time.monotonic() - t0
                codes["success"] = codes.get("success", 0) + 1
                break
            except ot.TransportError as e:
                key = str(e)
                codes[key] = codes.get(key, 0) + 1
            except Exception as e:  # noqa: BLE001
                key = "another exception: " + type(e).__name__
                codes[key] = codes.get(key, 0) + 1
            time.sleep(10)
        if first_ok is not None:
            print("CONNECT: success after %.1f s" % first_ok)
        else:
            print("CONNECT: no success within 300 s")
        for k, v in codes.items():
            print("  attempts with the outcome «%s»: %d" % (k, v))
    finally:
        if client is not None:
            client.stop()
        if listener is not None:
            listener.stop()
        node.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "neg"))
