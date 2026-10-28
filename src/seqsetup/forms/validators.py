"""Shared Pydantic ``BeforeValidator`` builders for SeqSetup form models.

CLAUDE.md hard rules require:
  - Strings: strip + length-limit (CLAMP, not reject)
  - Numbers: clamp to valid range (CLAMP, not reject)

Pydantic's built-in constraints (``max_length``, ``ge``, ``le``,
``pattern``) all REJECT. These validators implement the reject-vs-clamp
semantics CLAUDE.md requires.

Per-form models pick which validator each field gets; switching a field
from clamp->reject is a deliberate semantic change documented in the
commit message that introduces it.
"""

from typing import Callable


def strip_and_truncate(max_len: int) -> Callable[[object], str]:
    """Strip whitespace and truncate to ``max_len`` chars. NEVER rejects.

    Replaces the existing ``sanitize_string(value, max_len)`` helper.
    Same semantics: empty input -> empty string; oversized input ->
    truncated to ``max_len``.
    """
    def _v(value: object) -> str:
        if value is None:
            return ""
        return str(value).strip()[:max_len]
    return _v


def clamp(lo: int, hi: int) -> Callable[[object], int]:
    """Clamp an int to [lo, hi]. NEVER rejects valid-int input.

    Non-int or unparseable input raises ``ValueError`` (Pydantic surfaces
    it as a 422). Use ``BeforeValidator`` so this runs before Pydantic's
    int coercion.
    """
    def _v(value: object) -> int:
        try:
            n = int(value)
        except (TypeError, ValueError) as e:
            raise ValueError(f"expected integer, got {value!r}") from e
        return max(lo, min(hi, n))
    return _v
