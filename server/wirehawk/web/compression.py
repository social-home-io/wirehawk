"""Automatic response compression driven by :class:`~wirehawk.web.config.CompressionConfig`."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from wirehawk import _core

from .config import CompressionConfig
from .response import Response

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


@dataclass(frozen=True, slots=True)
class ResponseCompressor:
    config: CompressionConfig

    def choose(self, accept_encoding: str) -> str | None:
        """Pick the server-preferred coding the client accepts (q > 0)."""
        return next(accepted_codings(accept_encoding, self.config.codings), None)

    def apply(self, response: Response, accept_encoding: str | None) -> None:
        """Compress ``response.body`` in place when worthwhile."""
        if not accept_encoding or len(response.body) < self.config.min_size or response.status in (204, 206, 304):
            return
        h = response.headers
        if "content-encoding" in h:
            return
        ctype = h.get("content-type", "")
        if not any(ctype.startswith(t) for t in self.config.content_types):
            return
        coding = self.choose(accept_encoding)
        if coding is None:
            return
        response.body = _core.encode(coding, bytes(response.body), self.config.level)
        h["Content-Encoding"] = coding
        vary = ", ".join(h.get_all("vary"))
        h["Vary"] = f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"
