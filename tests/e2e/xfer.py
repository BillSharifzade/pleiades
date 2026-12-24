#!/usr/bin/env python3
"""One TCP transfer of a deterministic blob, verified by SHA-256.

  xfer.py serve ADDR PORT SIZE   wait for one connection, read SIZE bytes, compare
  xfer.py send  ADDR PORT SIZE   connect and send SIZE bytes

Both sides derive the same bytes from a fixed seed, so no file is needed.
"""
import hashlib
import random
import socket
import sys
import time


def blob(size):
    return random.Random(1234).randbytes(size)


def main():
    mode, addr, port, size = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    want = hashlib.sha256(blob(size)).hexdigest()
    if mode == "serve":
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((addr, port))
        srv.listen(1)
        srv.settimeout(60)
        conn, _ = srv.accept()
        conn.settimeout(60)
        h, got, t0 = hashlib.sha256(), 0, time.monotonic()
        while got < size:
            chunk = conn.recv(1 << 16)
            if not chunk:
                break
            h.update(chunk)
            got += len(chunk)
        dt = time.monotonic() - t0
        ok = got == size and h.hexdigest() == want
        print(f"{'OK' if ok else 'MISMATCH'} {got} bytes in {dt:.2f}s")
        sys.exit(0 if ok else 1)
    data = blob(size)
    c = socket.create_connection((addr, port), timeout=60)
    c.sendall(data)
    c.shutdown(socket.SHUT_WR)
    c.recv(1)
    c.close()


main()
