"""Lookups in ``Headers``: which fields they find."""

from __future__ import annotations

import sys
from typing import Any

import pytest
from wirehawk.http import Headers

FIELDS = [("Host", "a"), ("Set-Cookie", "x=1"), ("Accept", "b"), ("SET-COOKIE", "y=2"), ("X-Same-Len", "c")]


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


#: Names whose lower case is special: the Kelvin sign is "k" in lower case, I with a dot becomes two
#: characters, and a sigma depends on where it is. Then sharp s, umlauts, lone surrogates and the
#: characters around the letters in ASCII.
NAMES = [
    *("", "k", "K", "\u212a", "x-\u212a", "X-k", "i", "\u0130", "i\u0307", "I\u0307", "\u0130x", "\u0130X", "i\u0307x"),
    *(
        "\u03a3",
        "\u03c3",
        "\u03c2",
        "a\u03a3",
        "a\u03c2",
        "a\u03c3",
        "A\u03a3b",
        "a\u03c3B",
        "a\u03c2b",
        "a\u03a3\u03a3",
    ),
    *(
        "\xdf",
        "\u1e9e",
        "SS",
        "Gr\xf6\xdfe",
        "GR\xd6SSE",
        "gr\xd6\xdfE",
        "\ud800",
        "x-\ud800",
        "X-\ud800",
        "\U00010400x",
    ),
    *("@", "`", "[", "{", "X-A", "x-a", "x-b", "x" * 300, "X" * 300, "x\0", "X\0", "x\0y", "\U00010428X"),
]


def test_names_are_the_same_if_their_lower_case_is() -> None:
    items = [(name, str(i)) for i, name in enumerate(NAMES)]
    for key in NAMES:
        h = Headers(items)
        same = [v for n, v in items if n.lower() == key.lower()]
        assert h.get_all(key) == same
        assert h[key] == h.get(key) == same[0]
        assert key in h
        rest = [(n, v) for n, v in items if n.lower() != key.lower()]
        h[key] = "new"
        assert h.multi_items() == [*rest, (key, "new")]
        del h[key]
        assert h.multi_items() == rest
        assert key not in h
        assert h.get(key) is None
        assert h.get_all(key) == []


def test_every_character_is_compared_as_str_lower_does() -> None:
    changing = [c for c in map(chr, range(sys.maxunicode + 1)) if c.lower() != c]
    assert len(changing) > 1000
    for c in changing:
        for a, b in ((c, c.lower()), (f"a{c}", f"A{c.lower()}"), (f"{c}a", f"{c.lower()}A")):
            h = Headers([(a, "v")])
            assert (b in h) == (a.lower() == b.lower()), (a, b)
        assert c in Headers([(c, "v")])


class Shouting(str):
    """A name that would be found as another one if a lookup called it."""

    def lower(self) -> str:
        return "host"


def test_a_subclass_of_str_is_its_text() -> None:
    h = Headers._from_list([(Shouting("Accept"), "a"), (Shouting("Größe"), "b")])
    assert "host" not in h
    assert h[Shouting("ACCEPT")] == "a"
    assert h["größe"] == "b"


def test_what_a_lookup_returns_is_the_caller_s() -> None:
    h = Headers(FIELDS)
    h.get_all("accept").append("z")
    assert h.get_all("accept") == ["b"]
    before = h.raw()
    with pytest.raises(KeyError):
        del h["authorization"]
    assert h.raw() is before
    other = h.copy()
    other["Accept"] = "changed"
    del other["Host"]
    assert h.multi_items() == FIELDS


def test_wrong_types_are_refused() -> None:
    h = Headers(FIELDS)
    wrong: Any = 1
    for look in (h.get, h.get_all, h.__getitem__, h.__delitem__):
        with pytest.raises(TypeError):
            look(wrong)
    with pytest.raises(TypeError):
        h[wrong] = "v"
    assert h.multi_items() == FIELDS
    for item in (1, ("a",), ("a", "b", "c"), (1, "b")):
        broken = Headers._from_list([item])  # type: ignore[list-item]
        for call in (broken.get, broken.get_all, broken.__delitem__):
            with pytest.raises(TypeError, match="pair"):
                call("host")
