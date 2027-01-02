"""Automatic response compression driven by :class:`~wirehawk.web.config.CompressionConfig`."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache

from wirehawk import _core

from .config import CompressionConfig
from .response import CodedBody, Response

__all__ = ["ResponseCompressor"]


def accepted_codings(accept_encoding: str, codings: Iterable[str]) -> Iterator[str]:
    """Those of ``codings`` that the client accepts (q > 0), in their order."""
    accepted: dict[str, float] = {}
    for item in accept_encoding.split(","):
        name, _, params = item.strip().partition(";")
        q = 1.0
        params = params.strip()
        if params.startswith("q="):
            try:
                q = float(params[2:])
            except ValueError:
                q = 0.0
        accepted[name.strip().lower()] = q
    star = accepted.get("*", 0.0)
    return (coding for coding in codings if accepted.get(coding, star) > 0)


@lru_cache(maxsize=256)
def _first_accepted(accept_encoding: str, codings: tuple[str, ...]) -> str | None:
    return next(accepted_codings(accept_encoding, codings), None)


@dataclass(frozen=True, slots=True)
class ResponseCompressor:
    config: CompressionConfig

    def choose(self, accept_encoding: str) -> str | None:
        """Pick the server-preferred coding the client accepts (q > 0)."""
        # Clients send few different values. A long one is not worth its memory.
        first = _first_accepted if len(accept_encoding) <= 100 else _first_accepted.__wrapped__
        return first(accept_encoding, tuple(self.config.codings))

    def apply(self, response: Response, accept_encoding: str | None) -> CodedBody | None:
        """Compress ``response.body`` for one request when worthwhile; the coding and the body to send.

        The response stays as it is: requests may share it, and each client accepts other codings. It keeps
        the result for the next of them.
        """
        body, kept = response.body, response._compressed
        if kept is not None and kept[0] is not body:  # it was replaced: nobody needs the old one
            kept = response._compressed = None
        if not accept_encoding or len(body) < self.config.min_size or response.status in (204, 206, 304):
            return None
        h = response.headers
        if "content-encoding" in h:
            return None
        ctype = h.get("content-type", "")
        if not any(ctype.startswith(t) for t in self.config.content_types):
            return None
        coding = self.choose(accept_encoding)
        if coding is None:
            return None
        level = self.config.level
        if type(body) is not bytes:  # the application may change it in place
            return coding, _core.encode(coding, bytes(body), level)
        if kept is None:
            kept = response._compressed = body, {}
        data = kept[1].get((coding, level))
        if data is None:
            data = kept[1][coding, level] = _core.encode(coding, body, level)
        return coding, data
