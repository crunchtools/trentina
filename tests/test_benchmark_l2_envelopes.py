"""The envelope gate's deepset split reads from the tree, offline (a2429)."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from benchmarks import l2_envelopes

if TYPE_CHECKING:
    import pytest


def test_the_vendored_split_is_the_pinned_one() -> None:
    held = l2_envelopes.DEEPSET_VENDORED.read_bytes()
    assert hashlib.sha256(held).hexdigest() == l2_envelopes.DEEPSET_TEST_SHA256


def test_the_vendored_split_is_read_without_a_download(monkeypatch: pytest.MonkeyPatch) -> None:
    def offline(_: str) -> bytes:
        raise AssertionError("the vendored split should be read, not fetched")

    monkeypatch.setattr(l2_envelopes, "download", offline)
    monkeypatch.setattr(l2_envelopes, "_split", lambda raw: ([str(len(raw))], []))
    assert l2_envelopes.deepset_test() == (
        [str(l2_envelopes.DEEPSET_VENDORED.stat().st_size)],
        [],
    )
