"""Whether an address is in a list of networks, with the answers remembered."""

from __future__ import annotations

from collections.abc import Iterable
from ipaddress import IPv4Network, IPv6Network

from ._forwarded import RawAddress, to_ip

__all__ = ["FixedNetworks"]

#: How many answers a list remembers. Then it starts over, so that many addresses can't fill the memory.
_ANSWERS = 1024


class FixedNetworks(tuple[IPv4Network | IPv6Network, ...]):
    """The networks of an option once they are checked, and what they have answered.

    The answers belong to the list and not to a cache for all: they are gone with it, also when a
    ``NetworkList`` is replaced.
    """

    _answers: dict[RawAddress, bool]

    def __new__(cls, networks: Iterable[IPv4Network | IPv6Network]) -> FixedNetworks:
        self = super().__new__(cls, networks)
        self._answers = {}
        return self

    def has(self, address: RawAddress) -> bool:
        """Whether a client is in one of the networks. Raw, as the hash of an address object is slow."""
        answer = self._answers.get(address)
        return self._ask(address) if answer is None else answer

    def _ask(self, address: RawAddress) -> bool:
        ip = to_ip(address)
        answer = False
        for network in self:  # any() is slower
            if ip in network:
                answer = True
                break
        if len(self._answers) >= _ANSWERS:
            self._answers.clear()
        self._answers[address] = answer
        return answer
