"""Shows that the kernel, not Python, refuses traffic. Plain sockets, no guard installed."""

import ctypes
import errno
import os
import socket
import sys
import threading
import time


def in_sandbox() -> bool:
    return ctypes.CDLL("/usr/lib/libSystem.dylib").sandbox_check(os.getpid(), None, 0) == 1


def attempt(name: str, action) -> None:
    began = time.perf_counter()
    try:
        action()
        result = "NOT REFUSED"
    except OSError as err:
        result = errno.errorcode.get(err.errno, str(err))
    took = (time.perf_counter() - began) * 1000
    print(f"{'PASS' if result == 'EPERM' else 'FAIL'}  {name}: {result} after {took:.2f} ms", flush=True)
    if result != "EPERM":
        sys.exit("stopped: the sandbox does not hold")


def udp() -> socket.socket:
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def tcp() -> socket.socket:
    sock = socket.socket()
    sock.settimeout(2)
    return sock


def prove() -> None:
    """Order matters: multicast is tried only after the harmless documentation address was refused."""
    if not in_sandbox():
        sys.exit("FAIL  not running in a sandbox, nothing tried")
    print("PASS  the kernel reports this process as sandboxed")
    attempt("UDP send to 192.0.2.1:9", lambda: udp().sendto(b"x", ("192.0.2.1", 9)))
    attempt("TCP connect to 192.0.2.1:443", lambda: tcp().connect(("192.0.2.1", 443)))
    attempt("UDP send to 224.0.0.251:5353", lambda: udp().sendto(b"x", ("224.0.0.251", 5353)))
    responder = "/private/var/run/mDNSResponder"
    attempt("mDNSResponder socket", lambda: socket.socket(socket.AF_UNIX).connect(responder))
    server = socket.create_server(("127.0.0.1", 0))
    threading.Thread(target=lambda: server.accept()[0].sendall(b"hello"), daemon=True).start()
    client = socket.create_connection(server.getsockname(), timeout=2)
    ok = client.recv(5) == b"hello"
    print(f"{'PASS' if ok else 'FAIL'}  127.0.0.1 TCP works")
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    prove()
