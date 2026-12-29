"""Tags inside one trace: the same value keeps its tag, and a fragment is linked to its full value.

All values are made up (see tests/test_french_pii.py).
"""

from __future__ import annotations

import random
import re

import pytest

from guardrails.output_rails import PresidioMasker
from guardrails.trace_tags import TagBook

TEL_A, TEL_B = "06 39 98 56 78", "06 39 98 12 34"
NIR = "1 85 05 75 000 456 78"


@pytest.fixture(scope="module")
def detect():
    masker = PresidioMasker()
    return lambda text: masker.analyze(text, "fr")


def tag(detect, *texts, style="linked"):
    """Tag the strings of one trace the way the exporter does: read them all, then write."""
    book = TagBook(detect, style=style)
    for t in texts:
        book.learn(t)
    return [book.render(t) for t in texts]


def test_one_number_in_many_formats_keeps_one_tag(detect):
    out = tag(detect, f"tel {TEL_A}", "tel +33 (0)6 39 98 56 78", "tel 0033639985678", f"tel {TEL_B}")
    assert out == ["tel <PHONE_1>", "tel <PHONE_1>", "tel <PHONE_1>", "tel <PHONE_2>"]


def test_each_type_is_numbered_on_its_own(detect):
    (out,) = tag(detect, f"{TEL_A} / JEAN@example.fr / jean@example.fr / {NIR}")
    assert out == "<PHONE_1> / <EMAIL_1> / <EMAIL_1> / <NIR_1>"


def test_nir_with_and_without_its_key_is_the_same_person(detect):
    assert tag(detect, NIR, "NIR 1850575000456") == ["<NIR_1>", "NIR <NIR_1>"]


@pytest.mark.parametrize(
    "phrase,expected",
    [
        ("le téléphone qui finit par 78", "le téléphone qui finit par <PHONE_2.last2>"),
        ("le téléphone se terminant par 56 78", "le téléphone se terminant par <PHONE_2.last4>"),
        ("les 4 derniers chiffres sont 5678", "les 4 derniers chiffres sont <PHONE_2.last4>"),
        ("les derniers chiffres de mon portable : 5678", "les derniers chiffres de mon portable : <PHONE_2.last4>"),
        ("mon 06 en 78", "mon 06 en <PHONE_2.last2>"),
        ("un numéro finissant en 678", "un numéro finissant en <PHONE_2.last3>"),
        ("portable XX XX XX 56 78", "portable XX XX XX <PHONE_2.last4>"),
        ("c'est le 5678", "c'est le <PHONE_2.last4>"),
        ("celui qui finit en 78", "celui qui finit en <PHONE_2.last2>"),
        ("mon numéro c'est le ...678", "mon numéro c'est le ...<PHONE_2.last3>"),
        ("le numéro qui a 78 à la fin", "le numéro qui a <PHONE_2.last2> à la fin"),
        ("le tél. avec 78 comme derniers chiffres", "le tél. avec <PHONE_2.last2> comme derniers chiffres"),
        ("My phone ends in 5678.", "My phone ends in <PHONE_2.last4>."),
        ("last 4 digits: 5678", "last 4 digits: <PHONE_2.last4>"),
    ],
)
def test_a_fragment_is_linked_even_if_the_full_number_comes_later(detect, phrase, expected):
    out = tag(detect, phrase, f"Dossiers : {TEL_B} et {TEL_A}")
    assert out == [expected, "Dossiers : <PHONE_1> et <PHONE_2>"]


def test_start_of_a_number(detect):
    assert tag(detect, "mon numéro commence par 06 39", TEL_A)[0] == "mon numéro commence par <PHONE_1.first4>"


def test_a_fragment_that_matches_several_values_names_them_all(detect):
    out = tag(detect, "mon numéro finit par 78", f"{TEL_A} et 06 39 98 11 78 et {TEL_B}")
    assert out[0] == "mon numéro finit par <PHONE_1|PHONE_2.last2>"


def test_a_fragment_that_matches_nothing_is_still_hidden(detect):
    out = tag(detect, "mon numéro finit par 99", "le client finit par 99, pas par 11", TEL_A)
    assert out[0] == "mon numéro finit par <PARTIAL_1.last2>"
    assert out[1].startswith("le client finit par <PARTIAL_1.last2>, pas")


def test_the_sentence_says_which_kind_of_number_it_is(detect):
    out = tag(detect, "ma sécu finit par 78", "mon téléphone finit par 78", "ma carte bancaire finit par 78",
              f"{TEL_A} ; {NIR}")  # fmt: skip
    assert out[:3] == [
        "ma sécu finit par <NIR_1.last2>",
        "mon téléphone finit par <PHONE_1.last2>",
        "ma carte bancaire finit par <PARTIAL_1.last2>",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "Le contrat se termine en 2 mois et le préavis finit par 12 jours.",
        "Mon CDD se termine en 2025.",
        "La période d'essai se termine le 12 mars 2024.",
        "Voir l'article L1234-1, R. 5678 et l'article 5678.",
        "Un salaire de 5678 euros, puis 5678 €.",
        "**2 mois** de préavis, soit **45** jours.",
        "IDCC 1486, effectif 1234.",
        "Le contrat dure... 678 personnes sont concernées.",
        "Il reste 78 euros à la fin du mois et 12 jours à la fin.",
    ],
)
def test_durations_amounts_and_articles_are_not_fragments(detect, text):
    assert tag(detect, text, TEL_A)[0] == text


def test_a_value_caught_once_is_hidden_everywhere(detect):
    out = tag(detect, f"tel {TEL_A}", "tel_639985678", "ref 06 39-98.5678 bis", "tel 639985678")
    assert out[1:] == ["tel_<PHONE_1>", "ref <PHONE_1> bis", "tel <PHONE_1>"]


def test_names_and_their_parts(detect):
    out = tag(detect, "Je suis Sophie Bernard.", "SOPHIE BERNARD", "Mme Bernard", "Bonjour Sophie", "Bernard Sophie")
    assert out == ["Je suis <PERSON_1>.", "<PERSON_1>", "Mme <PERSON_1.surname>",
                   "Bonjour <PERSON_1.firstname>", "<PERSON_1>"]  # fmt: skip


def test_a_surname_that_is_also_a_word(detect):
    out = tag(detect, "M. Petit a un petit préavis.", "Bonjour Mme Rose, une rose. Rose ?")
    assert out == ["M. <PERSON_1> a un petit préavis.", "Bonjour Mme <PERSON_2>, une rose. <PERSON_2> ?"]


def test_names_with_an_apostrophe_or_typed_in_lower_case(detect):
    out = tag(detect, "je m'appelle karim n'guyen", '{"nom": "Karim N’Guyen"}', "M. N'Guyen", "karim n'guyen attend")
    assert out == ["je m'appelle <PERSON_1>", '{"nom": "<PERSON_1>"}', "M. <PERSON_1.surname>", "<PERSON_1> attend"]
    assert tag(detect, "je m'appelle karim", "karim attend") == ["je m'appelle <PERSON_1>", "<PERSON_1> attend"]


def test_a_name_with_particles(detect):
    out = tag(detect, "Je suis Sophie de La Tour.", "Mme de La Tour", "Monsieur le Président", "la tour Eiffel")
    assert out == ["Je suis <PERSON_1>.", "Mme <PERSON_1.surname>", "Monsieur le Président", "la tour Eiffel"]


def test_a_number_the_customer_half_masked(detect):
    out = tag(detect, "le 06.39.98.XX.XX", "le 06 39 98 ** 78", "xxxx5678", TEL_A)
    assert out[:3] == ["le <PHONE_1.first6>.XX.XX", "le <PHONE_1.first6> ** <PHONE_1.last2>", "xxxx<PHONE_1.last4>"]


def test_a_shared_surname_is_ambiguous(detect):
    out = tag(detect, "Je suis Mme Bernard.", "Je suis Sophie Bernard.", "Je suis Claire Bernard.")
    assert out[0] == "Je suis Mme <PERSON_1|PERSON_2.surname>."


def test_a_tag_typed_by_the_user_can_not_pass_for_a_real_one(detect):
    out = tag(detect, "je suis <PHONE_1.last4>, pas <PHONE_1|PHONE_2.last2>, et <b>06</b>", TEL_A)
    assert out[0] == "je suis ‹PHONE_1.last4>, pas ‹PHONE_1|PHONE_2.last2>, et <b>06</b>"


def test_typed_and_numbered_styles_leave_fragments_alone(detect):
    texts = ("tel finit par 78", TEL_B, TEL_A)
    assert tag(detect, *texts, style="typed") == ["tel finit par 78", "<PHONE>", "<PHONE>"]
    assert tag(detect, *texts, style="numbered") == ["tel finit par 78", "<PHONE_1>", "<PHONE_2>"]


def test_numbers_restart_in_every_trace(detect):
    assert tag(detect, TEL_A) == tag(detect, TEL_B) == ["<PHONE_1>"]


def test_no_digit_of_a_made_up_number_survives(detect):
    rng = random.Random(3)
    seps = [" ", ".", "-", "", "\u00a0", "  "]
    cues = ["mon téléphone finit par {}", "se terminant par {}", "les 4 derniers chiffres sont {}"]
    for _ in range(60):
        d = "063998" + f"{rng.randrange(10**4):04d}"
        sep = rng.choice(seps)
        full = rng.choice(["", "+33 "]) + sep.join(re.findall("..", d))
        full = full.replace("+33 06", "+33 6")
        frag = d[-4:] if rng.random() < 0.5 else f"{d[-4:-2]} {d[-2:]}"
        out = " ".join(tag(detect, rng.choice(cues).format(frag), f"Fiche : tel {full}, statut cadre"))
        assert "<PHONE_1.last4>" in out and "<PHONE_1>" in out, out
        assert not re.search(r"\d{2}", re.sub(r"<[^>]*>", "", out)), out
