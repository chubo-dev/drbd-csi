"""Forward Ethernet frames between three loopback-only QEMU socket NICs."""

import select
import socket
import time


def serve():
    peers = {}
    for node in (1, 2, 3):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 32200 + node))
        peers[sock] = ("127.0.0.1", 32300 + node)

    deadline = time.monotonic() + 3600
    while time.monotonic() < deadline:
        for source in select.select(list(peers), [], [], 3)[0]:
            frame, sender = source.recvfrom(65536)
            if sender != peers[source]:
                continue
            for dest, address in peers.items():
                if dest != source:
                    dest.sendto(frame, address)


if __name__ == "__main__":
    serve()
