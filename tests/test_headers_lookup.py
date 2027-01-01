"""Lookups in ``Headers``: which fields they find, and that they lowercase no more names than they must."""

from __future__ import annotations

from typing import Any

import pytest
from wirehawk.http import Headers

FIELDS = [("Host", "a"), ("Set-Cookie", "x=1"), ("Accept", "b"), ("SET-COOKIE", "y=2"), ("X-Same-Len", "c")]


class Name(str):
    """A name that counts how often it is lowercased."""

    lowered = 0

    def lower(self) -> str:
        Name.lowered += 1
        return super().lower()


@pytest.mark.parametrize("key", ["set-cookie", "Set-Cookie", "SET-COOKIE", "sEt-cOOkie"])
def test_any_case_finds_the_first_value_and_all_in_order(key: str) -> None:
    h = Headers(FIELDS)
    assert h.get(key) == h[key] == "x=1"
    assert key in h
    assert h.get_all(key) == ["x=1", "y=2"]


@pytest.mark.parametrize("key", ["", "x", "x-same-lem", "set-cookie2", "set-cooki"])
def test_a_miss(key: str) -> None:
    h = Headers(FIELDS)
    assert h.get(key) is None
    assert h.get(key, "default") == "default"
    assert key not in h
    assert h.get_all(key) == []
    with pytest.raises(KeyError):
        h[key]
    with pytest.raises(KeyError):
        del h[key]
    assert h.multi_items() == FIELDS


def test_a_key_that_is_no_string_is_not_in_it() -> None:
    assert 1 not in Headers(FIELDS)


def test_setting_and_deleting_replace_every_field_of_the_name() -> None:
    h = Headers(FIELDS)
    h["set-COOKIE"] = "z=3"
    assert h.multi_items() == [("Host", "a"), ("Accept", "b"), ("X-Same-Len", "c"), ("set-COOKIE", "z=3")]
    del h["Set-Cookie"]
    assert h.multi_items() == [("Host", "a"), ("Accept", "b"), ("X-Same-Len", "c")]


def test_a_change_shows_at_the_next_lookup() -> None:
    h = Headers(FIELDS)
    assert h.get("authorization") is None
    h.add("Authorization", "first")
    h.raw().append(("AUTHORIZATION", "second"))
    assert h.get_all("authorization") == ["first", "second"]
    h["authorization"] = "third"
    assert h.get_all("Authorization") == ["third"]


@pytest.mark.parametrize("name", ["Größe", "Σ", "K", "İ"])
def test_a_name_that_is_not_ascii_is_found_as_it_was_given(name: str) -> None:
    # Not valid on the wire. "İ" is the one character that is longer in lower case.
    h = Headers([(name, "v")])
    assert h[name] == h.get(name) == "v"
    assert name in h
    assert h.get_all(name) == ["v"]
    h[name] = "w"
    assert h.multi_items() == [(name, "w")]
    del h[name]
    assert h.multi_items() == []


@pytest.mark.parametrize(
    "look",
    [
        lambda h: h.get("accept"),
        lambda h: h["accept"],
        lambda h: "accept" in h,
        lambda h: h.get_all("accept"),
        lambda h: h.__setitem__("accept", "new"),
        lambda h: h.__delitem__("accept"),
    ],
    ids=["get", "getitem", "contains", "get_all", "setitem", "delitem"],
)
def test_only_names_of_the_same_length_are_lowercased(look: Any) -> None:
    h = Headers._from_list([(Name(n), "v") for n in ("Host", "User-Agent", "Cookie", "Accept", "Referer")])
    Name.lowered = 0
    look(h)
    assert 1 <= Name.lowered <= 2  # Cookie and Accept
