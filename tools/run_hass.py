"""Start Home Assistant so that it can only talk to this machine. Used by live_ha.sh.

An audit hook sees every connect, send, bind and lookup made through Python's socket module before the
system call happens, and raises for anything that is not loopback. aiodns does its lookups in C, out of
the hook's sight, so HA's resolver is replaced as well. zeroconf gets one socket on 127.0.0.1 and joins no
multicast group. The kernel sandbox (loopback.sb) is the real barrier; without it this refuses to run.
"""

from __future__ import annotations

import ipaddress
import socket
import sys
from typing import Any

from sandbox_proof import prove


class Blocked(OSError):
    """Nothing leaves this machine."""


def _refuse(what: str, target: Any) -> None:
    print(f"LOOPBACK-GUARD blocked {what} {target}", file=sys.stderr, flush=True)
    raise Blocked(f"loopback only: {what} {target}")


def _is_loopback(host: Any) -> bool:
    if host in ("localhost", b"localhost", None):
        return True
    try:
        return ipaddress.ip_address(host.decode() if isinstance(host, bytes) else host).is_loopback
    except ValueError:
        return False


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        sock, address = args[0], args[1]
        if sock.family not in (socket.AF_INET, socket.AF_INET6) or address is None:
            return
        if not _is_loopback(address[0]):
            _refuse(event, address)
    elif event == "socket.bind":
        sock, address = args
        if sock.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(address[0]):
            _refuse(event, address)
    elif event == "socket.getaddrinfo" and not _is_loopback(args[0]):
        _refuse(event, args[0])


def _force_zeroconf_to_loopback() -> None:
    import zeroconf
    from zeroconf import _core

    original = _core.create_sockets

    def create_sockets(*_args: Any, **_kwargs: Any) -> Any:
        return original(["127.0.0.1"], True, zeroconf.IPVersion.V4Only)

    _core.create_sockets = create_sockets


def install() -> None:
    import homeassistant  # noqa: F401  HA 2026.12 wants to be imported before httpx users
    from homeassistant.helpers import aiohttp_client

    async def resolve(self: Any, host: str, *_args: Any, **_kwargs: Any) -> Any:
        _refuse("lookup", host)

    aiohttp_client.HassAsyncDNSResolver.resolve = resolve
    _force_zeroconf_to_loopback()
    sys.addaudithook(_hook)


def self_test() -> None:
    """Every attempt is refused before the system call, so this sends nothing."""
    install()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket()
    attempts = {
        "multicast DNS": lambda: udp.sendto(b"", ("224.0.0.251", 5353)),
        "TCP to a public address": lambda: tcp.connect(("192.0.2.1", 443)),
        "UDP to a LAN address": lambda: udp.sendto(b"", ("192.0.2.1", 9)),
        "UDP connect": lambda: udp.connect(("192.0.2.1", 9)),
        "listen on all interfaces": lambda: tcp.bind(("0.0.0.0", 0)),
        "DNS lookup": lambda: socket.getaddrinfo("example.invalid", 443),
    }
    for name, attempt in attempts.items():
        try:
            attempt()
        except Blocked:
            print(f"PASS  refused: {name}")
        else:
            sys.exit(f"FAIL  not refused: {name}")
    from zeroconf import Zeroconf

    zc = Zeroconf()  # default interfaces, which is what HA asks for
    names = {t.transport.get_extra_info("sockname")[0] for t in zc.engine.senders + zc.engine.readers}
    zc.close()
    if names != {"127.0.0.1"}:
        sys.exit(f"FAIL  zeroconf is on {names}")
    print("PASS  a default Zeroconf() is on 127.0.0.1 only")


if __name__ == "__main__":
    prove()  # exits unless the kernel refuses outside traffic
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        install()
        from homeassistant.__main__ import main

        sys.exit(main())
