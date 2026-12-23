"""Phone numbers and social security numbers (NIR) as people type them in French text.

Shared by the answer rail (guardrails/output_rails.py) and the trace tags
(guardrails/trace_tags.py). Phones use the phonenumbers library, which Presidio already installs.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import phonenumbers
from presidio_analyzer import EntityRecognizer, RecognizerResult

SCORE = 0.85

# One character for one character, so positions in the clean text are positions in the original.
_ONE_TO_ONE = str.maketrans(
    {c: " " for c in "\t\u00a0\u2007\u2009\u202f"} | {c: "-" for c in "\u2010\u2011\u2012\u2013\u2014\u2212"}
    | {c: "'" for c in "\u2018\u2019\u02bc"}
)
_ESCAPED_BREAK = re.compile(r"\\[nrt]")
# spaCy takes minutes over 100,000 brackets in a row; no personal data hides in them.
_PUNCTUATION_RUN = re.compile(r"[^\w\s]{40,}")


def normalise(text: str) -> str:
    """Plain spaces, hyphens and apostrophes instead of their Unicode variants; same length as the input.

    A line break written as backslash-n (JSON quoted inside a sentence) counts as two spaces:
    otherwise the n sticks to the number or the name after it.
    """
    text = _PUNCTUATION_RUN.sub(lambda m: " " * len(m.group()), text.translate(_ONE_TO_ONE))
    return _ESCAPED_BREAK.sub("  ", text)


# Five pairs with the same separator throughout, so "01/02/2024 12" is not a phone. The library
# doesn't read slashes or underscores, and it can't split two numbers with only a space between
# them. Commas are left out on purpose: "06, 13, 30, 34, 83" is a list of departments.
_PAIRS = re.compile(
    r"(?<![\w/+])(?:0[1-9]|(?:\+|00)33 ?[1-9])(?P<sep>[ ._-]?| ?/ ?)\d{2}(?:(?P=sep)\d{2}){3}(?![\w/])"
)
_AMOUNT = re.compile(r" ?(?:€|%|EUR\b|(?:d['’])?euros?\b)", re.IGNORECASE)  # +20 000 000 €
_DATE = re.compile(r"\d{1,2}([./-])\d{1,2}\1\d{4}")


# A UUID or a hash: traces are full of them, and some hold ten digits in a row.
_HEX_ID = re.compile(r"[0-9a-f-]{16,}", re.IGNORECASE)


def _looks_like_phone(raw: str) -> bool:
    """The library also accepts article numbers and table rows. A French number starts with 0 and
    has 10 digits; any other must carry its country code."""
    if raw.lstrip("( ").startswith(("+", "00")):
        return True
    digits = re.sub(r"\D", "", raw)
    if _DATE.search(raw):
        return False
    if re.fullmatch(r"0 [1-58]\d\d \d{3} \d{3}", raw):  # a row of amounts: 0 100 200 300
        return False
    return (digits[0] == "0" and len(digits) == 10) or (digits[:2] == "33" and len(digits) == 11)


def find_phones(text: str) -> Iterator[tuple[int, int]]:
    clean = normalise(text)
    pairs = [m.span() for m in _PAIRS.finditer(clean)]
    ids = [m.span() for m in _HEX_ID.finditer(clean) if re.search(r"[a-fA-F]", m.group())]
    yield from pairs
    # POSSIBLE, not VALID: VALID rejects ranges newer than the library's tables.
    matcher = phonenumbers.PhoneNumberMatcher(
        clean, "FR", leniency=phonenumbers.Leniency.POSSIBLE, max_tries=len(clean) + 1
    )
    for m in matcher:
        if _AMOUNT.match(clean, m.end) or any(s <= m.start and m.end <= e for s, e in ids):
            continue
        # Over numbers side by side, the library returns one match across several of them.
        if _looks_like_phone(m.raw_string) and sum(m.start < e and s < m.end for s, e in pairs) < 2:
            yield m.start, m.end


# Sex, year, month, department (2A and 2B in Corsica), commune, order, then an optional two-digit
# key. The key is not checked: a mistyped number is still somebody's personal data.
_S = r" {0,2}[.-]? {0,2}"
_KEY = r"(?: {0,2}(?:[./|(-]|cl[ée] ?:?)? {0,2}\d{2})?"
_NIR = re.compile(
    rf"(?<!\w)[1-478]{_S}\d{{2}}{_S}(?:0[1-9]|1[0-2]){_S}(?:\d{{2}}|2[AB]){_S}\d{{3}}{_S}\d{{3}}{_KEY}(?!\w)",
    re.IGNORECASE,
)


def find_nirs(text: str) -> Iterator[tuple[int, int]]:
    for m in _NIR.finditer(normalise(text)):
        # "249  10  22  220  250" is a table row: nobody spaces the groups but glues sex to year,
        # unless the key is there to show it is a NIR.
        glued = re.match(r"\d{3}[ .-]", m.group())
        if glued and len(re.sub(r"[^\dAB]", "", m.group().upper())) < 15:
            continue
        yield m.span()


def without_overlaps(results: list[RecognizerResult]) -> list[RecognizerResult]:
    """Overlapping results become one: the type of the best, over everything they cover."""
    out: list[RecognizerResult] = []
    for r in sorted(results, key=lambda r: (r.start, r.end)):
        if out and r.start < out[-1].end:
            last = out[-1]
            best = max(last, r, key=lambda x: (x.score, x.end - x.start))
            out[-1] = RecognizerResult(best.entity_type, last.start, max(last.end, r.end), best.score)
        else:
            out.append(r)
    return out


class SpanRecognizer(EntityRecognizer):
    """A Presidio recognizer around a function that yields (start, end) positions."""

    def __init__(self, entity: str, find: Callable[[str], Iterator[tuple[int, int]]], language: str) -> None:
        self.find = find
        super().__init__(
            supported_entities=[entity], supported_language=language, name=f"{entity}_{language}_spans"
        )

    def load(self) -> None:
        """Nothing to load."""

    def analyze(self, text, entities, nlp_artifacts=None) -> list[RecognizerResult]:
        return [RecognizerResult(self.supported_entities[0], s, e, SCORE) for s, e in self.find(text)]
