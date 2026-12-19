"""HTTP status codes."""

from __future__ import annotations

from http import HTTPStatus

__all__ = ["HTTPStatus", "reason_phrase"]


def reason_phrase(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return ""
