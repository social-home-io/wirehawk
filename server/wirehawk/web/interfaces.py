"""The networks that this machine's interfaces are in, as a list that keeps itself up to date."""

from __future__ import annotations

import logging
import sys
import threading
import time
import weakref
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network
from typing import Final, NoReturn

from wirehawk._runtime.engine import on_fork_child

from ._netlink import Interfaces, Link, Watch, read_interfaces
from ._networks import FixedNetworks
from .auth import NetworkList, parse_networks

__all__ = ["InterfaceNetwork", "InterfaceNetworks"]

log = logging.getLogger("wirehawk.web")

#: Seconds between two looks for a change.
_LOOK: Final = 1.0
#: Seconds after which everything is read again without a sign of a change, in case one got lost.
_READ: Final = 600.0

#: How many interfaces a warning lists.
_LISTED: Final = 8

_ETHERNET: Final = 1  # ARPHRD_ETHER, also of Wi-Fi
#: The virtual interfaces that are on a real network. Others are tunnels, or end in this machine.
_KINDS: Final = frozenset({None, "bridge", "bond", "team", "vlan", "macvlan", "ipvlan"})
_PRIVATE_4: Final = tuple(IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_PRIVATE_6: Final = IPv6Network("fc00::/7")
_GLOBAL_6: Final = IPv6Network("2000::/3")
#: Never a network of one's own: "this" network, loopback, link-local, multicast and reserved.
_NEVER_4: Final = tuple(
    IPv4Network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
)
_LINK_LOCAL_4: Final = IPv4Network("169.254.0.0/16")
#: The shortest and longest prefixes that count: no route to half the internet, and no point-to-point link.
_PREFIXES: Final = {4: (8, 30), 6: (48, 126)}


@dataclass(frozen=True, slots=True, kw_only=True)
class InterfaceNetwork:
    """A network that :class:`InterfaceNetworks` found."""

    interface: str
    network: IPv4Network | IPv6Network

    def __str__(self) -> str:
        return f"{self.network} ({self.interface})"


@dataclass(frozen=True, slots=True, kw_only=True)
class Reason:
    """Why an interface has no network that counts."""

    interface: str
    text: str
    #: Of an interface that could be the one at home. Others come and go with each container.
    matters: bool = True

    def __str__(self) -> str:
        return f"{self.interface}: {self.text}"


def _is_private(network: IPv4Network | IPv6Network) -> bool:
    if isinstance(network, IPv4Network):
        return any(network.subnet_of(private) for private in _PRIVATE_4)
    return network.subnet_of(_PRIVATE_6)


def _is_public(network: IPv4Network | IPv6Network) -> bool:
    """Neither private nor one that is never one's own. With the shared addresses of providers (100.64.0.0/10)."""
    if isinstance(network, IPv4Network):
        return not _is_private(network) and not any(network.overlaps(never) for never in _NEVER_4)
    return network.subnet_of(_GLOBAL_6)


def _networks_of(link: Link, seen: Interfaces, public: bool) -> tuple[set[IPv4Network | IPv6Network], str]:
    """What counts of an interface that is looked at, and why nothing does."""
    own = [address.ip for address in seen.addresses if address.link == link.index]
    on_link: set[IPv4Network | IPv6Network] = set()
    for route in seen.routes:
        shortest, longest = _PREFIXES[route.network.version]
        if (
            not route.routed
            and route.links == (link.index,)
            and shortest <= route.network.prefixlen <= longest
            and any(ip in route.network for ip in own)
        ):
            on_link.add(route.network)
    found = {network for network in on_link if _is_private(network)}
    others = {network for network in on_link if _is_public(network)}
    if public:
        return found | others, "it has no network"
    # Global IPv6 addresses don't tell a home from a data centre. A private IPv4 network beside them does, mostly.
    if any(network.version == 4 for network in found) and not any(
        ip.version == 4 and ip not in _LINK_LOCAL_4 and not any(ip in private for private in _PRIVATE_4) for ip in own
    ):
        found |= {network for network in others if network.version == 6}
    return found, "its networks are public" if others else "it has no network"


def select(
    seen: Interfaces, names: frozenset[str] | None = None, public: bool = False
) -> tuple[tuple[InterfaceNetwork, ...], tuple[Reason, ...]]:
    """The networks that count, and for each interface without one the reason: first those that matter.

    Without ``names``: of the interfaces with a default route that are on a real network.
    """
    found: list[InterfaceNetwork] = []
    reasons: list[Reason] = []
    default = {index for route in seen.routes if route.network.prefixlen == 0 for index in route.links}
    for link in sorted(seen.links, key=lambda link: link.name):
        if names is not None:
            if link.name not in names:
                continue
        elif link.name == "lo":
            continue
        elif link.type != _ETHERNET or link.kind not in _KINDS:
            text = f"a virtual interface or tunnel ({link.kind or f'type {link.type}'})"
            reasons.append(Reason(interface=link.name, text=text, matters=link.index in default))
            continue
        elif link.index not in default:
            reasons.append(Reason(interface=link.name, text="it has no default route", matters=link.kind is None))
            continue
        networks, reason = _networks_of(link, seen, public)
        if not networks:
            reasons.append(Reason(interface=link.name, text=reason))
        ordered = sorted(networks, key=lambda n: (n.version, int(n.network_address), n.prefixlen))
        found += [InterfaceNetwork(interface=link.name, network=network) for network in ordered]
    if names is not None:
        missing = names - {link.name for link in seen.links}
        reasons += [Reason(interface=name, text="no such interface") for name in sorted(missing)]
    return tuple(found), tuple(sorted(reasons, key=lambda reason: not reason.matters))


#: All that exist, for a fork() child.
_lists: weakref.WeakSet[InterfaceNetworks] = weakref.WeakSet()


@on_fork_child
def _reset_after_fork() -> None:
    for networks in list(_lists):
        networks._after_fork()


class InterfaceNetworks(NetworkList):
    """The networks that this machine is in, and those you add: a :class:`NetworkList` that updates itself.

    For a server at home that shall know its home network: the provider's IPv6
    prefix is part of that and can change at any time. It goes wherever a
    ``NetworkList`` goes.

    >>> home = InterfaceNetworks(["127.0.0.0/8", "::1", "10.8.0.0/24"])  # this machine and the VPN, too
    >>> app = Application(plain_http=home)

    By itself it takes only networks that are directly on an interface with a
    default route, such as Ethernet or Wi-Fi, but no tunnel and no container
    network. IPv4 networks must be private; global IPv6 networks count
    beside a private IPv4 one. If that finds nothing, it logs a warning with
    the reasons, and the networks you added still count.

    **Not for a data centre:** there the neighbours are strangers.

    It reads the interfaces when it is made, and asks the kernel for changes
    when it is used, at most once a second. If reading fails, it logs an error
    and the last networks stay. Async and sync code on any thread may use
    it. Each worker process looks for itself. Only Linux tells what is
    needed: elsewhere it logs a warning and has the networks you added.
    """

    __slots__ = (
        "__weakref__",
        "_due",
        "_failed",
        "_fixed",
        "_found",
        "_lock",
        "_names",
        "_public",
        "_read_due",
        "_reasons",
        "_watch",
    )

    def __init__(
        self,
        networks: Collection[str | IPv4Network | IPv6Network] = (),
        *,
        interfaces: Collection[str] | None = None,
        public: bool = False,
    ) -> None:
        """``networks``: they always count, whatever the interfaces have.

        ``interfaces``: the names of those to look at, such as ``["eth0"]``, whatever their kind and routes;
        ``None``: chosen as above. ``public``: public networks of these ``interfaces`` count as well.
        """
        if isinstance(interfaces, (str, bytes)) or not (interfaces is None or isinstance(interfaces, Collection)):
            raise TypeError(f"interfaces must be a collection of names, got {type(interfaces).__name__}")
        for name in interfaces or ():
            if not isinstance(name, str):
                raise TypeError(f"interfaces: expected a string, got {type(name).__name__}")
            if not name:
                raise ValueError("interfaces: empty name")
        if interfaces is not None and not interfaces:
            raise ValueError("interfaces must not be empty; leave it out to have them chosen")
        if not isinstance(public, bool):
            raise TypeError(f"public must be a bool, got {type(public).__name__}")
        if public and interfaces is None:
            raise ValueError("public=True needs interfaces=[...]: name those whose public networks are yours")
        self._names = None if interfaces is None else frozenset(interfaces)
        self._public = public
        self._found: tuple[InterfaceNetwork, ...] = ()
        #: What the last warning said that matters; ``None``: there is nothing to warn about.
        self._reasons: tuple[Reason, ...] | None = None
        #: The last read failed, and that is logged.
        self._failed = False
        self._watch: Watch | None = None
        self._lock = threading.Lock()
        #: ``time.monotonic()`` of the next look, and of the next read without a sign of a change.
        self._due = self._read_due = float("-inf")
        super().__init__(networks)
        _lists.add(self)
        if sys.platform != "linux":
            self._due = float("inf")
            log.warning("InterfaceNetworks can't read the network interfaces of this system, only those of Linux")
        else:
            self._look()

    @property
    def networks(self) -> tuple[IPv4Network | IPv6Network, ...]:
        """The current networks: :attr:`fixed` and those that were :attr:`found`."""
        if time.monotonic() >= self._due:
            self._look()
        return self._networks

    @property
    def fixed(self) -> tuple[IPv4Network | IPv6Network, ...]:
        """Those that you gave it, IPv4-mapped ones as IPv4."""
        return self._fixed

    @property
    def found(self) -> tuple[InterfaceNetwork, ...]:
        """Those that the interfaces have now."""
        if time.monotonic() >= self._due:
            self._look()
        return self._found

    def replace(self, networks: Collection[str | IPv4Network | IPv6Network]) -> None:
        """Use ``networks`` instead of all :attr:`fixed` ones, from the next check on. Those of the interfaces stay.

        A check sees either the old ones or the new ones, never a mix. If one
        is invalid, the error is raised and the current ones stay.
        """
        fixed = parse_networks("networks", networks)
        with self._lock:
            self._fixed = fixed
            self._join()

    def refresh(self) -> None:
        """Read the interfaces now instead of within a second. ``OSError`` if that fails: the last networks stay.

        It takes about a millisecond. Does nothing on other systems than Linux.
        """
        if sys.platform == "linux":
            with self._lock:
                self._read()

    def _look(self) -> None:
        """Read the interfaces if they changed. Another thread that does so already is enough."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            now = time.monotonic()
            self._due = now + _LOOK
            if self._watch is not None and not self._watch.changed() and now < self._read_due:
                return
            self._read()
        except OSError as exc:
            self._drop_watch()
            if not self._failed:
                self._failed = True
                log.error("cannot read the network interfaces, keeping %s: %s", _listed(self._found), exc)
        finally:
            self._lock.release()

    def _read(self) -> None:
        """With the lock."""
        if self._watch is None:
            self._watch = Watch()  # before the read: what changes from here on is seen
        found, reasons = select(read_interfaces(), self._names, self._public)
        self._read_due = time.monotonic() + _READ
        if self._failed:
            self._failed = False
            log.info("the network interfaces can be read again")
        if found != self._found:
            before, now = set(self._found), set(found)
            self._found = found
            self._join()
            log.info("networks of the interfaces: added %s, removed %s", _listed(now - before), _listed(before - now))
        self._warn(reasons)

    def _warn(self, reasons: tuple[Reason, ...]) -> None:
        """If an interface that should have a network has none. Once, until something changes that matters."""
        if self._found and (self._names is None or not reasons):  # chosen ones needn't all have a network
            self._reasons = None
            return
        telling = tuple(reason for reason in reasons if reason.matters)
        if telling == self._reasons:
            return
        self._reasons = telling
        listed = "; ".join(map(str, reasons[:_LISTED])) or "there is no interface"
        if len(reasons) > _LISTED:
            listed += f"; and {len(reasons) - _LISTED} more"
        log.warning(
            "InterfaceNetworks found %s (%s). If one of them is in your network, pass interfaces=[...]; or add the "
            "networks themselves",
            "a network, but not on every interface" if self._found else "no network",
            listed,
        )

    def _join(self) -> None:
        """With the lock. One assignment: nobody sees a part of it."""
        self._networks = FixedNetworks(dict.fromkeys((*self._fixed, *(entry.network for entry in self._found))))

    def _drop_watch(self) -> None:
        watch, self._watch = self._watch, None
        if watch is not None:
            watch.close()

    def _after_fork(self) -> None:
        """In a ``fork()`` child: another thread may have held the lock, and what the parent's socket says is its."""
        self._lock = threading.Lock()
        self._drop_watch()
        if sys.platform == "linux":
            self._due = float("-inf")

    def __reduce__(self) -> NoReturn:
        """A copy would share the lock and the socket."""
        raise TypeError("InterfaceNetworks cannot be copied or pickled: pass the same object, or make another one")

    def __repr__(self) -> str:
        return f"InterfaceNetworks({[str(network) for network in self._fixed]}, found: {_listed(self._found)})"


def _listed(networks: Iterable[InterfaceNetwork]) -> str:
    return ", ".join(sorted(map(str, networks))) or "none"
