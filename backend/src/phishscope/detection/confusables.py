"""Reduce a string to a 'skeleton' so visually similar strings compare equal.

This is a small, hand-picked version of the idea behind Unicode's UTS #39
confusables table: paypal, pаypal (Cyrillic а), paypa1 and PAYPAL all reduce to
the same skeleton. We apply the same function to both sides of a comparison, so
it doesn't matter that the mapping is lossy (i, l and 1 all become "l").

The full Unicode table has thousands of entries. This subset covers the
characters phishing kits actually use; Appendix C of the tutorial shows how to
swap in the full table.
"""

import unicodedata

_CHAR_MAP: dict[str, str] = {
    # Cyrillic letters that render like Latin ones
    "а": "a",
    "в": "b",
    "е": "e",
    "ё": "e",
    "к": "k",
    "м": "m",
    "н": "h",
    "о": "o",
    "р": "p",
    "с": "c",
    "т": "t",
    "у": "y",
    "х": "x",
    "і": "l",
    "ј": "j",
    "ѕ": "s",
    "һ": "h",
    "ԁ": "d",
    "ԛ": "q",
    "ԝ": "w",
    "ӏ": "l",
    "ո": "n",
    "ս": "u",
    # Greek
    "α": "a",
    "ο": "o",
    "ρ": "p",
    "ν": "v",
    "τ": "t",
    "κ": "k",
    "ι": "l",
    "υ": "u",
    "ϲ": "c",
    "ε": "e",
    # Latin lookalikes that NFKD doesn't fold
    "ı": "l",
    "ɡ": "g",
    "ℓ": "l",
    "ł": "l",
    "ø": "o",
    "đ": "d",
    # ASCII tricks: the i/l/1 family all collapse to "l", o/0 to "o"
    "i": "l",
    "1": "l",
    "|": "l",
    "!": "l",
    "0": "o",
    "3": "e",
    "5": "s",
    "$": "s",
    "@": "a",
}
# Multi-character tricks, applied after the per-character map.
_SEQUENCES: tuple[tuple[str, str], ...] = (("rn", "m"), ("vv", "w"))


def skeleton(text: str) -> str:
    # NFKD splits "é" into "e" + a combining accent, and folds compatibility forms
    # such as fullwidth "ａ" into "a". Then we drop the combining marks.
    decomposed = unicodedata.normalize("NFKD", text.lower())
    stripped = "".join(c for c in decomposed if not unicodedata.combining(c))
    mapped = "".join(_CHAR_MAP.get(c, c) for c in stripped)
    for seq, replacement in _SEQUENCES:
        mapped = mapped.replace(seq, replacement)
    return mapped
