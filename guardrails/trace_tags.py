"""Tags that hide personal data in a trace but keep who is who.

Every value gets a numbered tag that stays the same through the trace (<PHONE_2>). A fragment of a
value ("finit par 78") gets a tag linked to the full value's (<PHONE_2.last2>), so a reader can
still see that the agent opened the wrong account. The idea of linking fragments comes from
arXiv 2612.23685; the French cues, the type hints and the rules for ambiguity are this project's.

Use one TagBook per trace: learn() every string, then render() every string. Learning first is
what links a fragment in the first message to a number that appears later in a tool result.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import phonenumbers

from guardrails.french_pii import normalise
from guardrails.person_names import NAME_WORDS, PARTICLES

TAG_NAMES = {
    "PHONE_NUMBER": "PHONE",
    "EMAIL_ADDRESS": "EMAIL",
    "FR_NIR": "NIR",
    "IBAN_CODE": "IBAN",
    "CREDIT_CARD": "CARD",
}
STYLES = ("typed", "numbered", "linked")
# JSON fields that hold a person's name, compared in lower case without accents or separators
FIRST_NAME_FIELDS = {"prenom", "firstname", "givenname"}
SURNAME_FIELDS = {"nom", "lastname", "surname", "familyname", "nomdefamille"}
NAME_FIELDS = {"name", "fullname", "nomcomplet", "nomprenom", "prenomnom", "salarie", "salariee", "employe", "employee",
               "client", "customer", "contact", "candidat", "manager", "username", "utilisateur"}  # fmt: skip


def fold(text: str) -> str:
    """Lower case without accents, same length as the input."""
    return "".join(unicodedata.normalize("NFD", c)[0].lower()[0] for c in text)


@dataclass
class Value:
    """One phone number, person, e-mail... of the trace."""

    kind: str
    number: int
    pattern: re.Pattern  # finds the value again in any spacing; matched against fold()ed text
    ends: tuple[str, ...] = ()  # digit strings a "last N" fragment is compared with
    starts: tuple[str, ...] = ()
    words: dict[str, str] = field(default_factory=dict)  # "surname" / "firstname" -> folded text
    capital: bool = False  # a lone name such as Petit: "petit" is only a word

    @property
    def tag(self) -> str:
        return f"{self.kind}_{self.number}"


# --- standard form of each type -------------------------------------------------------------

_GAP = r"[ .\-/_]{0,3}"


def _digits_pattern(digits: str, before: str = "", after: str = "") -> re.Pattern:
    return re.compile(rf"(?<!\d){before}{_GAP.join(digits.lower())}{after}(?!\d)")


def _phone(raw: str) -> tuple[str, dict]:
    clean = normalise(raw).replace("/", " ")
    try:
        parsed = phonenumbers.parse(clean, "FR")
        code, national = str(parsed.country_code), str(parsed.national_number)
    except phonenumbers.NumberParseException:
        code, national = "", re.sub(r"\D", "", clean)
    prefix = rf"(?:(?:\(? ?(?:\+|00) ?)?{code} ?\)?{_GAP}(?:\( ?0 ?\)|0)?{_GAP}|0{_GAP})?" if code else ""
    return code + national, {
        "pattern": _digits_pattern(national, before=prefix),
        "ends": (national,),
        "starts": ("0" + national, code + national),
    }


def _nir(raw: str) -> tuple[str, dict]:
    chars = re.sub(r"[^0-9AB]", "", re.sub(r"cl[ée]", "", raw, flags=re.IGNORECASE).upper())
    body, typed_key = chars[:13], chars[13:]
    number = int(body.replace("2A", "19", 1).replace("2B", "18", 1)) if body[5:7] in ("2A", "2B") else int(body)
    key = f"{97 - number % 97:02d}"
    after = r"(?:[ ./|(\-]{0,3}(?:cle ?:? ?)?\d{2})?"
    return body, {
        "pattern": _digits_pattern(body, after=after),
        "ends": tuple({body, body + key, body + typed_key}),
        "starts": (body,),
    }


def _name_words(raw: str) -> list[str]:
    """The words of a name, folded; "Min-jun" is one word."""
    words = normalise(raw).split()
    # "DUPONT Jean": the surname comes first when it is the only word in capitals.
    if len(words) > 1 and words[0].isupper() and not words[-1].isupper():
        words = words[1:] + words[:1]
    return [fold(w) for w in words]


def _is_surname(words: list[str]) -> bool:
    return len(words) == 1 or words[0] in PARTICLES


def _person(raw: str) -> tuple[str, dict]:
    words = _name_words(raw)
    particle = next((i for i, w in enumerate(words) if i and w in PARTICLES), None)
    surname = words[particle:] if particle else words[-1:]
    gap = r"[ _.\-]+"

    def spelled(parts: list[str]) -> str:  # "Lefèvre-Durand" is also "Lefèvre Durand"
        return gap.join(re.escape(p) for w in parts for p in w.split("-") if p)

    orders = [words] if len(words) == 1 else [words, surname + words[: len(words) - len(surname)]]
    pattern = "|".join(spelled(o) for o in orders)
    parts = {"surname": spelled(surname), "firstname": spelled(words[:1])} if len(words) > 1 else {}
    return " ".join(words).replace("-", " "), {
        "pattern": re.compile(rf"(?<![^\W\d_])(?:{pattern})(?![^\W\d_])"),
        "words": parts,
        "capital": len(words) == 1 and raw[0].isupper(),
    }


def _email(raw: str) -> tuple[str, dict]:
    canon = raw.lower()
    literal = re.escape(fold(raw)).replace("@", "(?:@|%40)")
    return canon, {"pattern": re.compile(rf"(?<![\w.+-]){literal}(?![\w-])")}


def _code(raw: str) -> tuple[str, dict]:
    chars = re.sub(r"[^0-9a-z]", "", fold(raw))
    digits = re.sub(r"\D", "", chars)
    return chars, {
        "pattern": re.compile(rf"(?<![^\W_]){_GAP.join(chars)}(?![^\W_])"),
        "ends": (digits,) if len(digits) >= 4 else (),
        "starts": (digits,) if len(digits) >= 4 else (),
    }


_STANDARD = {"PHONE": _phone, "NIR": _nir, "PERSON": _person, "EMAIL": _email}


# --- fragments ------------------------------------------------------------------------------

_UNITS = (
    r"(?:€|%|\$|euros?|mois|jours?|ans?|années?|heures?|h\b|semaines?|minutes?|salariés?|personnes?"
    r"|janvier|février|mars|avril|mai|juin|juillet|août|septembre|octobre|novembre|décembre"
    r"|days?|months?|years?|weeks?|hours?|employees)"
)
_AFTER = rf"(?![\w-]|[.,/ ]\d| ?{_UNITS})"
_FRAGMENT = rf"[\"'«(]? ?(?P<digits>\d(?:[ .\-]?\d){{1,11}}){_AFTER}"
_END_VERB = r"(?:fini[a-zé]*|termin[a-zé]*|end(?:s|ing)?)"
_START_VERB = r"(?:commen[cç][a-zé]*|début[a-zé]*|start(?:s|ing)?)"
_CHIFFRES = r"(?:chiffres?|numéros?|digits?)"

# Cues that are about an identifier whatever comes before them.
_SURE_END = re.compile(
    rf"(?<!\w)(?:{_END_VERB} (?:bien )?par(?: (?:les?|un))?(?: {_CHIFFRES})?"
    rf"|derniers? {_CHIFFRES}(?: (?:de |du |d')[^.\n\d]{{0,40}}?)?(?: (?:sont|est|c'est))?"
    rf"|last (?:\d|two|three|four|six)(?: digits)?(?: of [^.\n\d]{{0,30}}?)?(?: (?:are|is))?"
    rf"|(?:[•*xX]{{2}}[ .\-]?){{2,8}}) ?[:=]? ?{_FRAGMENT}"
    rf"|(?<=\d\d[ .\-])(?:[•*xX]{{2}}[ .\-]?){{1,8}}{_FRAGMENT.replace('digits', 'after_mask')}",
    re.IGNORECASE,
)
# 06 39 98 XX XX: the digits left readable at the start
_MASKED_START = re.compile(r"(?<![\w.])(?P<digits>0[1-9](?:[ .\-]?\d\d){1,3})(?=[ .\-]?[•*xX]{2})")
# "se termine en 2025" is a date, "le numéro se termine en 78" is not.
_MAYBE_END = re.compile(rf"(?<!\w){_END_VERB} (?:en|avec|in|with) ?:? ?{_FRAGMENT}", re.IGNORECASE)
# "...5678", if the sentence is about a number
_DOTS_END = re.compile(rf"(?:\.{{3}}|…) ?{_FRAGMENT}")
_THEN_END = re.compile(
    rf"(?<![\w.,])(?P<digits>\d(?:[ .\-]?\d){{1,5}}) (?:à la fin(?! d)|en dernier|(?:comme|pour les) (?:\w+ )?derniers {_CHIFFRES})",
    re.IGNORECASE,
)
_MOBILE_END = re.compile(
    rf"(?<!\w)(?:mon|ton|son|un|le|leur|votre|notre|ancien|nouveau) 0[1-79] en {_FRAGMENT}", re.IGNORECASE
)
_START = re.compile(rf"(?<!\w){_START_VERB} (?:par|with) ?:? ?{_FRAGMENT}", re.IGNORECASE)
_BARE = re.compile(rf"(?<![\w.,/€$+<-])(?P<digits>\d{{4,8}}|\d{{2}} \d{{2}}){_AFTER}")
_LEGAL_BEFORE = re.compile(r"(?:\b[LRDA]\.?|\barticles?|\bart\.?|\bIDCC|\balinéa) ?$", re.IGNORECASE)
_YEAR = re.compile(r"(?:19|20)\d\d")
# "<PHONE_2.last4>" typed by a user, who could otherwise fake a link
_TYPED_TAG = re.compile(r"<(?=[A-Z]+_\d+(?:\|[A-Z]+_\d+)*(?:\.\w+)?>)")

# What the sentence says the number is. The hint closest to the fragment wins.
_HINTS = {
    "PHONE": r"t[ée]l(?:[ée]phon\w*|\.)?\b|portable|mobile|phone|\bfixe\b|\b0[67]\b",
    "NIR": r"s[ée]cu\w*|\bnir\b|vitale",
    "IBAN": r"\biban\b|\brib\b|compte bancaire|bank account",
    "CARD": r"carte (?:bancaire|bleue)|\bcb\b|(?:credit|bank|debit) card",
}
_HINT = re.compile("|".join(f"(?P<{k}>{v})" for k, v in _HINTS.items()), re.IGNORECASE)
_IDENTIFIER = re.compile(r"num[ée]ro|compte|carte|n°|matricule|identifiant|dossier|\bcelui\b|\bcelle\b|number|account|card|\bid\b", re.IGNORECASE)
_SENTENCE = re.compile(r"\n|[!?]|\. (?=[A-ZÀ-Þ])")


def _sentence_before(text: str, pos: int) -> str:
    return _SENTENCE.split(text[max(0, pos - 80) : pos])[-1]


class TagBook:
    """The tags of one trace.

    detect(text) returns objects with entity_type, start and end (Presidio results).
    style: "linked" (default), or "numbered" / "typed", kept to measure what linking adds.
    """

    def __init__(self, detect: Callable[[str], Iterable], style: str = "linked") -> None:
        if style not in STYLES:
            raise ValueError(f"style must be one of {STYLES}")
        self.detect, self.style = detect, style
        self.values: dict[tuple[str, str], Value] = {}
        self.partials: dict[str, int] = {}
        self._detected: dict[str, list[tuple[str, int, int]]] = {}

    # reading

    def learn(self, text: str) -> None:
        for kind, start, end in self._find(text):
            if kind == "PERSON" and _is_surname(_name_words(text[start:end])):
                continue  # "M. Dupont": perhaps part of a full name seen elsewhere, see _name_tag
            self._value(kind, text[start:end])

    def learn_text(self, text: str) -> str:
        self.learn(text)
        return text

    def learn_record(self, record: dict) -> dict[str, str]:
        for fields, name in self._names_in(record):
            if len(fields) == 2 or not _is_surname(_name_words(name)):
                self._value("PERSON", name)
        return {}

    def render_record(self, record: dict) -> dict[str, str]:
        out = {}
        for fields, name in self._names_in(record):
            if len(fields) == 1:
                out[fields[0]] = self._full_tag("PERSON", name)
                continue
            value = self._value("PERSON", name)
            for field_name, part in zip(fields, (".firstname", ".surname"), strict=True):
                out[field_name] = self._tag([value], part if self.style == "linked" else "")
        return out

    @staticmethod
    def _names_in(record: dict) -> Iterable[tuple[tuple[str, ...], str]]:
        """((field, ...), full name) for the fields of a JSON object that hold a person's name."""
        by_kind: dict[str, tuple[str, str]] = {}
        for key, text in record.items():
            short = re.sub(r"[^a-z]", "", fold(str(key)))
            kind = next((k for k, names in (("first", FIRST_NAME_FIELDS), ("last", SURNAME_FIELDS), ("full", NAME_FIELDS))
                         if short in names), None)  # fmt: skip
            if kind and isinstance(text, str) and NAME_WORDS.fullmatch(normalise(text).strip()):
                by_kind[kind] = (key, text.strip())
        if "first" in by_kind and "last" in by_kind:
            yield (by_kind["first"][0], by_kind["last"][0]), f"{by_kind['first'][1]} {by_kind['last'][1]}"
        else:
            for kind in ("first", "last"):
                if kind in by_kind:
                    yield (by_kind[kind][0],), by_kind[kind][1]
        if "full" in by_kind and " " in by_kind["full"][1]:  # {"name": "Paris"} may be anything
            yield (by_kind["full"][0],), by_kind["full"][1]

    def _find(self, text: str) -> list[tuple[str, int, int]]:
        if text not in self._detected:
            self._detected[text] = [
                (TAG_NAMES.get(r.entity_type, r.entity_type), r.start, r.end)
                for r in self.detect(normalise(text))
            ]
        return self._detected[text]

    def forget_texts(self) -> None:
        """Drop the strings read so far; the values stay, for spans that arrive late."""
        self._detected.clear()

    def _value(self, kind: str, raw: str) -> Value:
        canon, extra = _STANDARD.get(kind, _code)(raw)
        if (kind, canon) not in self.values:
            # "Martin Pierre" after "Pierre Martin" is the same person
            same = (v for v in self.values.values() if v.kind == kind and v.pattern.fullmatch(fold(normalise(raw))))
            if known := next(same, None):
                return known
            number = 1 + sum(v.kind == kind for v in self.values.values())
            self.values[(kind, canon)] = Value(kind, number, **extra)
        return self.values[(kind, canon)]

    # writing

    def render(self, text: str) -> str:
        clean, folded = normalise(text), fold(normalise(text))
        spans: list[tuple[int, int, str]] = []

        def put(start: int, end: int, tag: str | None) -> None:
            if tag and all(end <= s or start >= e for s, e, _ in spans):
                spans.append((start, end, tag))

        for m in _TYPED_TAG.finditer(text):
            put(*m.span(), "‹")
        for kind, start, end in self._find(text):
            put(start, end, self._full_tag(kind, text[start:end]))
        for v in list(self.values.values()):
            for m in v.pattern.finditer(folded):
                if not v.capital or text[m.start()].isupper():
                    put(*m.span(), self._tag([v]))
        if self.style == "linked":
            self._put_fragments(clean, put)
            self._put_name_parts(text, folded, put)

        out, last = [], 0
        for start, end, tag in sorted(spans):
            out += [text[last:start], tag]
            last = end
        return "".join(out) + text[last:]

    def _tag(self, values: list[Value], part: str = "") -> str:
        if self.style == "typed":
            return f"<{values[0].kind}>"
        return f"<{'|'.join(v.tag for v in values)}{part}>"

    def _full_tag(self, kind: str, raw: str) -> str:
        if kind == "PERSON" and self.style == "linked":
            words = _name_words(raw)
            if _is_surname(words) and (tag := self._name_tag(" ".join(words))):
                return tag
        return self._tag([self._value(kind, raw)])

    def _name_tag(self, word: str) -> str | None:
        for part in ("surname", "firstname"):
            hits = [v for v in self.values.values() if part in v.words and re.fullmatch(v.words[part], word)]
            if hits:
                return self._tag(hits, f".{part}")
        return None

    def _put_name_parts(self, text: str, folded: str, put: Callable) -> None:
        patterns = {p for v in self.values.values() for p in v.words.values()}
        for p in sorted(patterns):
            for m in re.finditer(rf"(?<![^\W\d_]){p}(?![^\W\d_])", folded):
                # "Pierre" the person, not "pierre" the stone
                if m.end() - m.start() >= 3 and text[m.start()].isupper():
                    put(*m.span(), self._name_tag(m.group()))

    def _put_fragments(self, clean: str, put: Callable) -> None:
        cues = ((_SURE_END, "last"), (_MOBILE_END, "last"), (_THEN_END, "last"), (_MAYBE_END, "last"),
                (_DOTS_END, "last"), (_START, "first"), (_MASKED_START, "first"))  # fmt: skip
        for regex, where in cues:
            for m in regex.finditer(clean):
                start, end = m.span(m.lastgroup)
                before = _sentence_before(clean, start)
                digits = re.sub(r"\D", "", clean[start:end])
                if not self._about_a_number(before):
                    if regex is _DOTS_END or (regex is _MAYBE_END and len(digits) < 3):
                        continue
                    if regex is not _SURE_END and _YEAR.fullmatch(digits):
                        continue
                put(start, end, self._fragment_tag(digits, where, before))
        for m in _BARE.finditer(clean):
            if not _LEGAL_BEFORE.search(clean[max(0, m.start() - 12) : m.start()]):
                digits = re.sub(r"\D", "", m["digits"])
                put(*m.span("digits"), self._fragment_tag(digits, "last", "", known_only=True))

    @staticmethod
    def _about_a_number(sentence: str) -> bool:
        return bool(_HINT.search(sentence) or _IDENTIFIER.search(sentence))

    def _fragment_tag(self, digits: str, where: str, sentence: str, known_only: bool = False) -> str | None:
        part = f".{where}{len(digits)}"
        hints = [m.lastgroup for m in _HINT.finditer(sentence)]
        hits = []
        for v in self.values.values():
            if hints and v.kind != hints[-1]:
                continue
            if where == "last" and any(e.endswith(digits) for e in v.ends):
                hits.append(v)
            if where == "first" and any(s.startswith(digits) for s in v.starts):
                hits.append(v)
        if hits:
            return self._tag(hits, part)
        if known_only:
            return None
        n = self.partials.setdefault(digits, len(self.partials) + 1)
        return f"<PARTIAL_{n}{part}>"
