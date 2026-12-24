#!/usr/bin/env python3
"""TCP throughput for a fixed time.

  netbench.py serve ADDR PORT SECONDS   accept one connection, read until the sender stops
  netbench.py send  ADDR PORT SECONDS   connect and send as fast as possible for SECONDS

The server prints one JSON line with the bytes received and the rate it saw.
"""
import json
import socket
import sys
import time


def main():
    mode, addr, port, secs = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    if mode == "serve":
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((addr, port))
        srv.listen(1)
        srv.settimeout(30)
        conn, _ = srv.accept()
        conn.settimeout(30)
        total, first, last = 0, None, None
        while True:
            chunk = conn.recv(1 << 20)
            if not chunk:
                break
            now = time.monotonic()
            first = first or now
            last = now
            total += len(chunk)
        dt = max((last or 0) - (first or 0), 1e-9)
        print(json.dumps({"bytes": total, "seconds": round(dt, 3), "gbit_s": round(total * 8 / dt / 1e9, 3)}))
        return
    c = socket.create_connection((addr, port), timeout=30)
    buf = b"\x5a" * (1 << 18)
    end = time.monotonic() + secs
    while time.monotonic() < end:
        c.sendall(buf)
    c.shutdown(socket.SHUT_WR)
    c.close()


main()
