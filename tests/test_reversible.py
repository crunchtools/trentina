"""a2008: ``reversible.escaped`` is one-to-one, and ``unescaped`` is its inverse."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from trentina.reversible import escaped, unescaped

LONE = "\ud83d"

# Backslashes, lone surrogates and the letters of an escape, so collisions are
# tried for, plus any other character (characters() alone leaves surrogates out).
_TEXT = st.text(
    alphabet=st.one_of(st.sampled_from("\\ud83fx\ud83d\udc00"), st.characters()), max_size=40
)


def test_a_surrogate_and_its_escape_differ() -> None:
    assert escaped(LONE) == "\\ud83d"
    assert escaped("\\ud83d") == "\\\\ud83d"


def test_clean_text_is_unchanged() -> None:
    assert escaped("café ✓") == "café ✓"


@given(_TEXT)
def test_round_trip(text: str) -> None:
    assert unescaped(escaped(text)) == text


@given(_TEXT)
def test_escaped_leaves_no_surrogate(text: str) -> None:
    assert not any("\ud800" <= c <= "\udfff" for c in escaped(text))


@given(_TEXT, _TEXT)
def test_one_to_one(a: str, b: str) -> None:
    if a != b:
        assert escaped(a) != escaped(b)
