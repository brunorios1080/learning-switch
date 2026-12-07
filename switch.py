#!/usr/bin/env python3
"""A learning Ethernet switch for a small Linux lab."""

import argparse
from collections import OrderedDict
from contextlib import ExitStack
import selectors
import socket
import struct
import sys
import time


ETH_P_ALL = 0x0003
ETHERNET = struct.Struct("!6s6sH")
TAGGED_ETHERTYPES = {0x8100, 0x88A8}
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
PACKET_IGNORE_OUTGOING = 23
TABLE_CAPACITY = 1024


def event(message):
    print(message, flush=True)


class ForwardingTable:
    def __init__(self, aging_seconds):
        self.aging_seconds = aging_seconds
        # Insertion order doubles as least-recently-seen order.
        self.entries = OrderedDict()

    def expire(self, now):
        """Remove stale entries and return the wait until the next expiry."""
        while self.entries:
            mac, (port, seen) = next(iter(self.entries.items()))
            remaining = seen + self.aging_seconds - now
            if remaining > 0:
                return remaining
            del self.entries[mac]
            event(f"AGE mac={mac.hex(':')} port={port}")
        return None

    def learn(self, mac, port, now):
        previous = self.entries.pop(mac, None)
        if previous is None:
            if len(self.entries) == TABLE_CAPACITY:
                old_mac, (old_port, _) = self.entries.popitem(last=False)
                event(f"EVICT mac={old_mac.hex(':')} port={old_port}")
            event(f"LEARN mac={mac.hex(':')} port={port}")
        elif previous[0] != port:
            event(f"MOVE mac={mac.hex(':')} from={previous[0]} to={port}")
        self.entries[mac] = port, now

    def lookup(self, mac):
        entry = self.entries.get(mac)
        return entry[0] if entry else None


def open_port(stack, name):
    endpoint = stack.enter_context(
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    )
    endpoint.bind((name, ETH_P_ALL))
    membership = struct.pack("=IHH8s", socket.if_nametoindex(name), PACKET_MR_PROMISC, 0, b"")
    endpoint.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, membership)
    endpoint.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
    return endpoint


def forward_frame(frame, ingress, ports, table):
    if len(frame) < ETHERNET.size:
        return
    destination, source, ethertype = ETHERNET.unpack_from(frame)
    if ethertype in TAGGED_ETHERTYPES or source[0] & 1 or not any(source):
        return

    now = time.monotonic()
    table.expire(now)
    table.learn(source, ingress, now)
    known_port = table.lookup(destination)
    if destination[0] & 1:
        decision = "broadcast" if destination == b"\xff" * 6 else "multicast"
        egress = [port for port in ports if port != ingress]
    elif known_port is None:
        decision = "unknown-unicast"
        egress = [port for port in ports if port != ingress]
    elif known_port == ingress:
        decision = "same-port"
        egress = []
    else:
        decision = "known-unicast"
        egress = [known_port]

    for name in egress:
        ports[name].send(frame)
    event(f"FORWARD ingress={ingress} src={source.hex(':')} dst={destination.hex(':')} "
          f"type=0x{ethertype:04x} decision={decision} egress={','.join(egress) or '-'}")


def run(port_names, aging_seconds):
    table = ForwardingTable(aging_seconds)
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        ports = {name: open_port(stack, name) for name in port_names}
        for name, endpoint in ports.items():
            selector.register(endpoint, selectors.EVENT_READ, name)
        event(f"READY ports={','.join(ports)} aging={aging_seconds:g}s capacity={TABLE_CAPACITY}")

        while True:
            timeout = table.expire(time.monotonic())
            for key, _ in selector.select(timeout):
                forward_frame(key.fileobj.recv(65535), key.data, ports, table)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ports", nargs="+", help="separate interfaces in a loop-free Ethernet lab")
    parser.add_argument("--aging-seconds", type=float, default=300, help="idle timeout per learned MAC")
    args = parser.parse_args()
    if len(args.ports) < 2 or len(set(args.ports)) != len(args.ports):
        parser.error("specify at least two distinct interfaces")
    if not 0 < args.aging_seconds <= 86400:
        parser.error("aging time must be greater than zero and at most one day")
    if not hasattr(socket, "AF_PACKET"):
        parser.error("run on Linux or use the supplied Docker lab")
    try:
        run(args.ports, args.aging_seconds)
    except KeyboardInterrupt:
        return 130
    except OSError as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
