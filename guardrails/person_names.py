"""Finding people's names, whatever language the name comes from.

A French model finds "Claire Fontaine" more often than "Linh Dang": it calls the second a
place or a company, or sees nothing. So the model is one source among four. The others are the
words around a name ("Mme", "je m'appelle", "dossier de"), the shape of the words themselves (two or
more capitalised words that are not in a French or English dictionary), and JSON field names
(guardrails/trace_tags.py). scripts/name_coverage_eval.py measures the result by group of names.
"""

from __future__ import annotations

import functools
import re
import unicodedata
from collections.abc import Callable, Iterator

from guardrails.french_pii import normalise

Ordinary = Callable[[str], bool]

# Every Latin letter, not only the French ones: Yılmaz, Wiśniewska, Jovanović, Nguyễn.
_LATIN = [chr(c) for c in (*range(0x41, 0x250), *range(0x1E00, 0x1F00))]
_UP = "".join(c for c in _LATIN if unicodedata.category(c) == "Lu")
_LOW = "".join(c for c in _LATIN if unicodedata.category(c) == "Ll")

_PART = rf"(?:[{_UP}]')?[{_UP}](?:[{_LOW}]+(?:[{_UP}][{_LOW}]+)?|[{_UP}]+)"  # Dupont, DUPONT, N'Guyen, McLean
_WORD = rf"{_PART}(?:-(?:{_PART}|[{_LOW}]{{2,}}))*"  # Lefèvre-Durand, Min-jun
PARTICLES = {"de", "du", "des", "la", "le", "van", "von", "der", "den", "da", "do", "dos", "di", "del", "ben", "el", "al",
             "bin"}  # fmt: skip
_PARTICLE = rf"(?:{'|'.join(sorted(PARTICLES))})"
_NAME = rf"{_WORD}(?:[ ]+(?:{_PARTICLE}[ ]+)*{_WORD}){{0,3}}"
NAME_WORDS = re.compile(_NAME)  # the whole of a "nom" or "name" field
_TITLE = r"(?:M|MM|Mr|Mrs|Ms|Mme|Mmes|Mlle|Dr|Pr)\b\.?|Monsieur|Madame|Mademoiselle|Maître|Docteur"

_IS_TITLE = re.compile(_TITLE)

# Words in a labour-law answer that spaCy's models tag as PERSON. Checked on names only and as
# whole words: Presidio's own allow_list searches inside every match, so "cour" let
# courrier@example.fr and "Jean Courtois" through, and the article-number rule let FR76... IBANs through.
_NOT_A_PERSON = re.compile(
    # elided French words: n’, l’article, d’indemnité, L’outil; but not N'Guyen or D'Angelo
    rf"^(?!(?-i:[A-Z]['’][{_UP}]))(?:l|d|n|qu|s|c|j)['’]"
    r"|\b(?:article|code|conseil|cour|tribunal|convention|accord|syntec|hcr|urssaf|cse|dreets"
    r"|préavis|indemnité|licenciement|démission|salarié|employeur|ancienneté|faute"
    r"|livre|titres?|chapitre|section|annexe"
    r"|drop|select|insert|delete|alter|table|index)\b"  # SQL in capitals looks like "SOPHIE BERNARD"
    r"|[\n\t]",  # a span over two lines is a heading or a table, not a name
    re.IGNORECASE,
)
_ARTICLES = {"Le", "La", "Les", "Un", "Une", "Des", "Du", "L'", "The", "En", "De", "Au", "Aux", "Par", "Dans"}


def _is_acronym(word: str) -> bool:
    return word.isupper() and len(word) < 4


def is_acronym_phrase(span: str, ordinary: Ordinary | None) -> bool:
    """ "DAN Mode": a short word in capitals, and otherwise only ordinary words."""
    words = span.split()
    others = [w for w in words if not _is_acronym(w)]
    return len(others) < len(words) and all(ordinary(w) for w in others) if ordinary else False


def plausible_person(span: str, ordinary: Ordinary | None = None) -> bool:
    """Shape check for a span the model calls a person: two or more capitalised words, no digits.

    The models flag sentence-initial words ("Cela"), elisions ("n’") and legal terms
    ("préavis", "l’article L1234-1"). A lone surname is missed unless something introduces it.
    """
    if any(ch.isdigit() for ch in span) or "@" in span or "*" in span or _NOT_A_PERSON.search(span):
        return False
    words = normalise(span).split()
    # "Le Directeur", but not "Le Thi Hoa"
    if words and words[0] in _ARTICLES and (len(words) < 3 or (ordinary and ordinary(words[1]))):
        return False
    # "de La Tour" has one name word and a half; "Hoa Le" and "Karim El Idrissi" have two or more
    name_words = [w for w in words if w not in PARTICLES]
    return len(name_words) >= 2 and all(re.fullmatch(_WORD, w) for w in name_words)


# --- words that introduce a name ------------------------------------------------------------------

_TITLED = re.compile(rf"(?<!\w)(?:{_TITLE})[ ]+((?:(?:de|du|des|van|von)[ ]+|d')?{_NAME})(?!\w)")
# "Je m'appelle" is followed by a name, even in lower case. Without such a cue, lower-case names are
# left alone: guessing them found 15 false names in 100 ordinary questions ("je travaille").
_NOT_NAMES = (
    r"(?:et|ou|mais|car|donc|je|j|on|pas|plus|toujours|encore|aussi|bien|comme|comment|dans|en|chez|depuis|pour|avec|sur"
    r"|à|au|qui|que|suis|ai|travaille|cadre|employée?|salariée?|ouvrier|ouvrière|monsieur|madame|m|mme|mlle)\b"
)
_LOWER_WORD = rf"(?!{_NOT_NAMES})(?:[{_LOW}]')?[{_LOW}]{{2,}}(?:-[{_LOW}]{{2,}})*"
_CALLED = re.compile(
    rf"(?<!\w)(?:[Jj]e m'appelle|[Mm]on (?:pré)?nom est|[Mm]y name is)[ ]+(?:(?:{_TITLE})[ ]+)?({_NAME})(?!\w)"
    rf"|(?<!\w)[Jj]e m'appelle[ ]+({_LOWER_WORD}(?:[ ]+{_LOWER_WORD})?)(?!\w)"
)


def find_introduced_names(text: str) -> Iterator[tuple[int, int]]:
    """The name after "M.", "Mme", "Monsieur" or "je m'appelle"; those words are not personal data."""
    clean = normalise(text)
    for m in _TITLED.finditer(clean):
        yield m.span(1)
    for m in _CALLED.finditer(clean):
        yield m.span(m.lastindex)


# --- names by the words they are made of ----------------------------------------------------------

_RUN = re.compile(rf"(?<![\w'-]){_WORD}(?:[ ]+(?:{_PARTICLE}[ ]+)*{_WORD}){{1,5}}(?![\w-])")
_TOKEN = re.compile(rf"{_WORD}|{_PARTICLE}")
# After these words two unusual capitalised words are a company or a street, not a person.
_COMPANY_BEFORE = re.compile(
    r"(?:chez|société|entreprise|groupe|cabinet|sarl|sas|agence|association|banque|magasin|mutuelle|restaurant|hôtel"
    r"|rue|avenue|place|boulevard|ville|commune|à|en)[ ]+(?:(?:la|le|les|l'|de|du|des)[ ]*)*$",
    re.IGNORECASE,
)
# After these, one unusual word is enough: "je suis Marie Dang", "dossier de Rose Diallo".
_PERSON_BEFORE = re.compile(
    r"(?:\b(?:je suis|moi c'est|ici|signé|contactez|contacter|appelez|appeler|rappelez|rappeler|joindre|prévenez|prévenir"
    r"|merci|bonjour|cordialement|collègue|salariée?|employée?|cliente?|candidate?|stagiaire|apprentie?|i am|this is|contact)"
    r"|\b(?:dossier|demande|contrat|compte|cas|poste|absence|départ|embauche|courrier|mail|message|fiche) (?:de|d'))[ ,:]*$",
    re.IGNORECASE,
)


def find_unusual_names(text: str, ordinary: Ordinary) -> Iterator[tuple[int, int]]:
    """Two or more capitalised words in a row that no dictionary knows; one is enough after a cue."""
    clean = normalise(text)
    for run in _RUN.finditer(clean):
        words = [(m.start() + run.start(), m.end() + run.start(), m.group()) for m in _TOKEN.finditer(run.group())]
        before = clean[max(0, run.start() - 40) : run.start()]
        if _NOT_A_PERSON.search(run.group()) or _COMPANY_BEFORE.search(before):
            continue
        cue = bool(_PERSON_BEFORE.search(before))
        while len(words) > 2 and ordinary(words[0][2]) and (words[0][2] != "Le" or ordinary(words[1][2])):
            cue |= bool(_PERSON_BEFORE.search(words[0][2]))  # "Contactez" is itself in the run
            words.pop(0)
        # "Sophie de La Tour": the particle ties ordinary words to an unusual one before it.
        tied = len(words) > 2 and words[1][2] in PARTICLES and not ordinary(words[0][2]) and len(words[0][2]) > 3
        cue |= tied
        groups: list[list[tuple[int, int, str]]] = [[]]
        for word in words:
            # "Le Thi Hoa"; "Le Directeur" was cut above, and "Le FAFIEC" is an institution
            surname = word[2] == "Le" and word is words[0] and not words[1][2].isupper()
            known = not surname and word[2] not in PARTICLES and (word[2] in _ARTICLES or ordinary(word[2]))
            if known and not cue:
                groups.append([])
            else:
                groups[-1].append(word)
        for group in groups:
            names = [w for *_, w in group if w not in PARTICLES]
            # "CPNE PSE" and "API Azure" hold acronyms; "DUPONT Jean" doesn't
            acronym = any(map(_is_acronym, names)) and not cue
            if len(names) >= 2 and not acronym and not all(w.isupper() for w in names) and not all(map(ordinary, names)):
                yield group[0][0], group[-1][1]


def load_dictionary(pipelines: dict) -> Ordinary | None:
    """Tells whether a word is ordinary French or English, from the word lists inside the spaCy models."""
    words: set[str] = set()
    forms = []
    for language, nlp in pipelines.items():
        if "lemmatizer" not in nlp.pipe_names:
            continue
        lookups = nlp.get_pipe("lemmatizer").lookups
        for table in ("lemma_index", "lemma_exc"):
            if table in lookups.tables:
                for entries in lookups.get_table(table).values():
                    # The English list has "wu" and "ngo": of its short words, only the common ones count.
                    words.update(w.lower() for w in entries if language == "fr" or len(w) > 3)
        words.update(nlp.Defaults.stop_words)
        if "lemma_lookup" in lookups.tables:  # French inflected forms
            forms.append(lookups.get_table("lemma_lookup"))
    if not words:
        return None

    def listed(word: str) -> bool:
        if len(word) < 2 or word in words or any(table.get(word) is not None for table in forms):
            return True
        # English plurals and -ing, -ed forms; short words are left alone, "Das" is a surname
        return len(word) > 5 and any(word.removesuffix(e) in words for e in ("s", "es", "ed", "d", "ing"))

    @functools.lru_cache(maxsize=50_000)
    def ordinary(word: str) -> bool:
        if _IS_TITLE.fullmatch(word):
            return True
        word = word.lower().replace("’", "'")
        return listed(word) or all(listed(p) for p in re.split(r"[-']", word) if p)

    return ordinary


# --- repairing what the model returns -------------------------------------------------------------

SHOUTED_NAME = re.compile(rf"(?<!\w)(?:{_WORD}[ ]+[{_UP}]{{3,}}|[{_UP}]{{3,}}[ ]+{_WORD})(?!\w)")
# Words NER glues to the front of a name: a title, a greeting, a role, or an order ("Contactez").
_LEADING = re.compile(
    rf"(?:{_TITLE}|Bonjour|Bonsoir|Merci|Cordialement|Cher|Chère|Client|Cliente|Salariée?|Employeur)[ ]+"
    rf"|[{_UP}][{_LOW}]+ez[ ]+(?={_WORD}[ ])"  # two words must be left: "Fernandez Luis" stays whole
)
_NEXT_WORD = re.compile(rf"(?:-{_WORD})+|[ ]+(?:{_PARTICLE}[ ]+)*{_WORD}(?!\w)")
_PREVIOUS_WORD = re.compile(rf"(?<!\w){_WORD}[ ]+(?:{_PARTICLE}[ ]+)*$")


def lower_shouted(text: str) -> str:
    """DUPONT -> Dupont, for words of three letters or more; same length as the input."""
    return re.sub(rf"(?<!\w)[{_UP}]{{3,}}(?!\w)", lambda m: m.group()[0] + m.group()[1:].lower(), text)


def person_span(text: str, start: int, end: int, ordinary: Ordinary | None = None) -> tuple[int, int]:
    """The model's span without leading words that aren't the name, and with the words it left out:
    it often stops at "Souleymane" in "Souleymane Mensah"."""
    ordinary = ordinary or (lambda word: True)
    # "Jean Dupont demain" is a person and a day: lower-case words at the edges aren't part of the name
    if inner := re.search(rf"[{_UP}](?:.*[ '-][{_UP}])?[^ ]*", text[start:end]):
        start, end = start + inner.start(), start + inner.end()
    while m := _LEADING.match(text, start, end):
        start = m.end()
    found = text[start:end].strip()
    if _IS_TITLE.fullmatch(found) or _is_acronym(found):
        return start, end  # "Madame" (see find_introduced_names), or "API" in "API Azure": don't add to it
    while m := _NEXT_WORD.match(text, end):
        if " " in text[start:end].strip() and ordinary(m.group().split()[-1]):
            break  # "Jean Dupont Directeur"
        end = m.end()
    if " " not in text[start:end].strip():
        m = _PREVIOUS_WORD.search(text, max(0, start - 60), start)
        first = m.group().split()[0] if m else ""
        if m and not _is_acronym(first) and not ordinary(first) and first not in _ARTICLES:
            start = m.start()
    return start, end
