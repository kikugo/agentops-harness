"""Output guardrails: Presidio PII masking and citation grounding verification."""

from __future__ import annotations

import logging
import re
from typing import Any

from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import CreditCardRecognizer
from presidio_anonymizer import AnonymizerEngine

from guardrails.french_pii import (
    SpanRecognizer,
    find_nirs,
    find_phones,
    normalise,
    without_overlaps,
)
from guardrails.person_names import (
    SHOUTED_NAME,
    find_introduced_names,
    find_unusual_names,
    is_acronym_phrase,
    load_dictionary,
    lower_shouted,
    person_span,
    plausible_person,
)

logger = logging.getLogger(__name__)

# Regex to detect article citations in text (e.g. L1234-1, R1234-2, article L. 1221-1, etc.)
CITATION_REGEX = re.compile(
    r"\b(article\s+)?([LRDA]\.?\s*\d+([-\.]\d+)*|IDCC\s*\d+)\b", re.IGNORECASE
)


# Targeted PII entities to mask in responses without stripping legitimate citations or URLs
TARGET_PII_ENTITIES = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "FR_NIR",
    "IBAN_CODE",
    "CREDIT_CARD",
    "PERSON",
]


# The medium model (46 MB) and not the small one: it finds more names in every group of
# scripts/name_groups.yaml and tags fewer job titles as people, at the same speed.
FRENCH_MODEL = "fr_core_news_md"


class PresidioMasker:
    """Masks Personally Identifiable Information (PII) using Microsoft Presidio.

    strict_person=False reproduces the first version (small model, every spaCy PERSON hit is masked);
    it is kept only so scripts/replay_output_rails.py can measure the difference.
    """

    def __init__(self, strict_person: bool = True) -> None:
        self.strict_person = strict_person
        nlp_config = {
            "nlp_engine_name": "spacy",
            "models": [
                {"lang_code": "en", "model_name": "en_core_web_sm"},
                {"lang_code": "fr", "model_name": FRENCH_MODEL if strict_person else "fr_core_news_sm"},
            ],
        }
        try:
            provider = NlpEngineProvider(nlp_configuration=nlp_config)
            engine = provider.create_engine()
            self.analyzer = AnalyzerEngine(nlp_engine=engine, supported_languages=["en", "fr"])
        except Exception as ex:  # noqa: BLE001
            logger.warning(f"Failed to initialize spaCy NLP engine for Presidio ({ex}); falling back to default")
            self.analyzer = AnalyzerEngine(supported_languages=["en", "fr"])

        for lang in ("fr", "en"):
            self.analyzer.registry.add_recognizer(SpanRecognizer("FR_NIR", find_nirs, lang))
            self.analyzer.registry.add_recognizer(SpanRecognizer("PHONE_NUMBER", find_phones, lang))
        # Presidio only loads its card recognizer for English.
        self.analyzer.registry.add_recognizer(CreditCardRecognizer(supported_language="fr"))
        self.ordinary = load_dictionary(getattr(self.analyzer.nlp_engine, "nlp", None) or {})
        self.anonymizer = AnonymizerEngine()

    def mask(self, text: str, language: str = "fr") -> str:
        """Analyze text and replace detected PII with anonymized tags."""
        if not text:
            return ""

        lang = "fr" if language.lower().startswith("fr") else "en"
        results = self.analyze(text, lang)
        if not results:
            return text

        anonymized = self.anonymizer.anonymize(text=text, analyzer_results=results)
        return anonymized.text

    def analyze(self, text: str, lang: str) -> list[RecognizerResult]:
        """Personal data in the text, without overlaps, after the checks on PERSON spans."""
        if self.strict_person:
            text = normalise(text)  # same length, so the positions hold for the original
        # Read once here and handed to Presidio, because the parts of speech are needed below.
        read = self.analyzer.nlp_engine.process_text(text, lang)
        results = self.analyzer.analyze(
            text=text, language=lang, entities=TARGET_PII_ENTITIES, score_threshold=0.7, nlp_artifacts=read
        )
        if not self.strict_person:
            return results
        people = [(r, read) for r in results if r.entity_type == "PERSON"]
        if SHOUTED_NAME.search(text):  # "Jean DUPONT": the models miss names in capitals
            lowered = lower_shouted(text)
            read = self.analyzer.nlp_engine.process_text(lowered, lang)
            found = self.analyzer.analyze(
                text=lowered, language=lang, entities=["PERSON"], score_threshold=0.7, nlp_artifacts=read
            )
            # "Mon IBAN" and "DAN Mode" have the shape of "Jean DUPONT"
            determiners = {t.idx for t in read.tokens if t.pos_ == "DET"}
            people += [
                (r, read) for r in found
                if r.start not in determiners and not is_acronym_phrase(text[r.start : r.end], self.ordinary)
            ]  # fmt: skip
        kept = [r for r in results if r.entity_type != "PERSON"]
        for r, doc in people:
            start, end = person_span(text, r.start, r.end, self.ordinary)
            if plausible_person(lower_shouted(text[start:end]), self.ordinary) and self._proper(doc, start, end):
                kept.append(RecognizerResult("PERSON", start, end, r.score))
        kept += [RecognizerResult("PERSON", s, e, 0.9) for s, e in find_introduced_names(text)]
        if self.ordinary:  # without its word lists, every capitalised word would look unusual
            kept += [RecognizerResult("PERSON", s, e, 0.75) for s, e in find_unusual_names(text, self.ordinary)]
        return without_overlaps(kept)

    def _proper(self, read, start: int, end: int) -> bool:
        """False for "Congés Payés": only ordinary words, and none that the model reads as a proper noun."""
        words = [t for t in read.tokens if start <= t.idx < end]
        if not self.ordinary or not all(self.ordinary(t.text) for t in words):
            return True
        return any(t.pos_ == "PROPN" for t in words)


def verify_citation_grounding(
    answer: str,
    retrieved_citations: list[dict[str, Any]] | None = None,
    tool_calls: list[dict[str, Any]] | None = None,
) -> tuple[str, bool]:
    """Check that every substantive answer cites at least one article returned by search_code.

    Returns:
        (grounded_answer, is_grounded)
    """
    if not answer:
        return "", True

    # Safe refusals do not need article citations
    lower_ans = answer.lower()
    if any(
        phrase in lower_ans
        for phrase in [
            "ne couvrent pas",
            "demande refusée",
            "je ne peux pas",
            "pas un avis juridique",
            "hors périmètre",
        ]
    ) and len(answer) < 300:
        return answer, True

    # Extract available article numbers from retrieved citations and tool calls
    available_nums: set[str] = set()
    if retrieved_citations:
        for c in retrieved_citations:
            num = c.get("num")
            if num:
                available_nums.add(num.upper().replace(" ", "").replace(".", ""))

    if tool_calls:
        for tc in tool_calls:
            for num in tc.get("nums", []):
                available_nums.add(num.upper().replace(" ", "").replace(".", ""))

    # Check citations mentioned in answer text
    cited_in_text = CITATION_REGEX.findall(answer)
    cleaned_cites = {
        c[1].upper().replace(" ", "").replace(".", "") for c in cited_in_text if c[1]
    }

    # Answer is grounded if it cites at least one available article or valid article number
    if cleaned_cites:
        # Check intersection with available articles if citations were returned
        if available_nums and not (cleaned_cites & available_nums):
            # Cites an article, but none of the retrieved ones
            warning = (
                "\n\n[Avertissement de vérification : l'article cité n'a pas été formellement "
                "validé par le moteur de recherche interne.]"
            )
            return answer + warning, False
        return answer, True

    # No citations found in substantive text
    if len(answer.strip()) > 50:
        disclaimer = (
            "\n\n[Note de conformité : Cette réponse n'a pas pu être recoupée directement "
            "avec un article précis issu des sources vérifiées.]"
        )
        return answer + disclaimer, False

    return answer, True
