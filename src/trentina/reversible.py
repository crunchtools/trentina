"""Text strict UTF-8 can store, written so the original can be read back (#968, a2008).

A ``str`` can hold a lone surrogate, which UTF-8 cannot encode, so sqlite3
refuses to bind it and the audit chain cannot hash it. Escaping the surrogate
alone is not enough: the six characters ``\\ud83d`` would then store exactly as
the surrogate does, and a caller could make one row read as another's. So each
backslash is doubled first, as JSON does, and every stored form has one
original.
"""

from __future__ import annotations

import re

# What escaped() writes for a backslash: a doubled one, or a surrogate's
# \udXXX (backslashreplace writes four lowercase hex digits).
_ESCAPE = re.compile(r"\\(\\|u[0-9a-f]{4})")


def escaped(text: str) -> str:
    """*text* with each backslash doubled, then each lone surrogate as ``\\udXXX``."""
    return text.replace("\\", "\\\\").encode("utf-8", "backslashreplace").decode("utf-8")


def unescaped(text: str) -> str:
    """The text ``escaped`` was given, from what it returned."""
    if "\\" not in text:  # most text: nothing was escaped, so skip the scan
        return text
    return _ESCAPE.sub(lambda m: "\\" if m[1] == "\\" else chr(int(m[1][1:], 16)), text)
