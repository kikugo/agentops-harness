"""French detection: phone and NIR formats people really type, and legal text that must survive.

Every number here is made up. NIRs use commune code 000, which does not exist; where a real
range is not needed, phones use 06 39 98, the block ARCEP reserves for fiction.
"""

from __future__ import annotations

import time

import pytest

from guardrails.french_pii import find_phones
from guardrails.output_rails import PresidioMasker, plausible_person

PHONES_ALREADY_CAUGHT = [
    "06 12 34 56 78", "0612345678", "06.12.34.56.78", "06-12-34-56-78",
    "+33 6 12 34 56 78", "+33612345678", "06 1234 5678",
    "06\u00a012\u00a034\u00a056\u00a078", "06\u202f12\u202f34\u202f56\u202f78",
]  # fmt: skip
PHONES_MISSED_BEFORE = [
    "0033 6 12 34 56 78", "0033612345678", "+33 (0)6 12 34 56 78", "+33(0)612345678",
    "(+33) 6 12 34 56 78", "+33 06 12 34 56 78", "061 234 56 78", "06/12/34/56/78",
    "0 612 345 678", "33612345678", "06  12  34  56  78", "06 - 12 - 34 - 56 - 78",
    "0033 6 39 98 12 34", "+32 470 12 34 56", "06_39_98_12_34",
]  # fmt: skip
NIRS_ALREADY_CAUGHT = ["1 85 05 75 000 456 78", "185057500045678", "1850575000456"]
NIRS_MISSED_BEFORE = [
    "1 85 05 2A 000 456 78", "185052B00045678", "2 85 05 2b 000 456 78",
    "1.85.05.75.000.456.78", "1-85-05-75-000-456-78", "1 85 05 75 000 456 / 78",
    "1 85 05 75 000 456 clé 78", "1\u00a085\u00a005\u00a075\u00a0000\u00a0456\u00a078",
]  # fmt: skip


@pytest.fixture(scope="module")
def masker():
    return PresidioMasker()


@pytest.mark.parametrize("number", PHONES_ALREADY_CAUGHT + PHONES_MISSED_BEFORE)
def test_phone_formats(masker, number):
    out = masker.mask(f"Bonjour, mon numéro est {number} merci de me rappeler.")
    assert out == "Bonjour, mon numéro est <PHONE_NUMBER> merci de me rappeler."


@pytest.mark.parametrize("sep", [" ", ", ", " / ", "\n"])
def test_numbers_side_by_side(sep):
    numbers = ["06 39 98 12 34", "01 99 00 56 78", "0639981111", "+33 6 39 98 22 22"]
    text = f"Tél. {sep.join(numbers)}"
    assert sorted({text[s:e] for s, e in find_phones(text)}) == sorted(numbers)


@pytest.mark.parametrize(
    "text",
    ["e13add5e-5866-4eb7-9d0a-e0639981234e", "resp_0af7651916cd43d0639981234448eb21", "0639981234abcdef0123456789abcdef"],
)
def test_digits_inside_an_id_are_not_a_phone(text):
    assert list(find_phones(text)) == []


@pytest.mark.parametrize("text", ["tel0639981234", "tel:0639981234", "0639981234fin", "id=0639981234&a=b"])
def test_a_phone_stuck_to_a_word_is_still_found(text):
    assert ["0639981234"] == sorted({text[s:e] for s, e in find_phones(text)})


@pytest.mark.parametrize("nir", NIRS_ALREADY_CAUGHT + NIRS_MISSED_BEFORE)
def test_nir_formats(masker, nir):
    out = masker.mask(f"Mon numéro de sécurité sociale est {nir} pour le dossier.")
    assert out == "Mon numéro de sécurité sociale est <FR_NIR> pour le dossier."


def test_card_and_iban_in_french_text(masker):
    # Published test card number and the example IBAN from the French banking federation.
    out = masker.mask("Ma carte 4970 1000 0000 0154 et mon IBAN FR76 3000 6000 0112 3456 7890 189.")
    assert "4970" not in out and "3000 6000" not in out
    assert "<CREDIT_CARD>" in out and "<IBAN_CODE>" in out


def test_english_text_gets_the_same_number_formats(masker):
    out = masker.mask("Call me on 0033 6 12 34 56 78 please.", language="en")
    assert out == "Call me on <PHONE_NUMBER> please."


@pytest.mark.parametrize(
    "text",
    [
        "Selon l'article L1234-1 du Code du travail, le préavis est de deux mois.",
        "Voir les articles R. 5132-10-12 et R. 5132-10-13-1.",
        "Contrat signé le 01.02.2024 10 jours avant la rupture.",
        "Rendez-vous le 01/02/2024 12h30.",
        "Rendez-vous le 01-02-2024 à 12 heures.",
        "Les seuils sont 0 100 200 300 salariés.",
        "Une hausse de +33 000 000 euros, soit +20 000 000 € ou +20 000 000 d'euros.",
        "Les départements 06, 13, 30, 34, 83 sont concernés.",
        "SIRET 012 345 678 00012, convention Syntec IDCC 1486.",
        "Salaire de 2 500 euros, soit 30 000 euros par an, pour 1 607 heures.",
        "De 200 à 249  10  22  220  250 à 299  11  22  242  300 à 399",
        "Dossier du 2 90 13 99 000 456 11 (mois 13, donc pas un NIR).",
    ],
)
def test_legal_text_survives(masker, text):
    assert masker.mask(text) == text


# The legal allow list used to be searched for inside every match, whatever its type.
@pytest.mark.parametrize(
    "text,masked",
    [
        ("Mon IBAN est FR76 3000 6000 0112 3456 7890 189.", "Mon IBAN est <IBAN_CODE>."),
        ("Écrivez à courrier@example.fr.", "Écrivez à <EMAIL_ADDRESS>."),
        ("Écrivez à marie@conseil-rh.example.com.", "Écrivez à <EMAIL_ADDRESS>."),
        ("Contactez Jean Courtois demain.", "Contactez <PERSON> demain."),
        ("Je suis Julie Lacour.", "Je suis <PERSON>."),
    ],
)
def test_allow_list_does_not_let_personal_data_through(masker, text, masked):
    assert masker.mask(text) == masked


@pytest.mark.parametrize(
    "text,masked",
    [
        ("M. Dupont a appelé.", "M. <PERSON> a appelé."),
        ("Mme Lefèvre attend.", "Mme <PERSON> attend."),
        ("Monsieur Karim Haddad vous rappellera.", "Monsieur <PERSON> vous rappellera."),
        ("Madame DURAND est cadre.", "Madame <PERSON> est cadre."),
        ("Dossier de Marie-Claire Lefèvre-Durand.", "Dossier de <PERSON>."),
        ("Contactez Jean DUPONT demain.", "Contactez <PERSON> demain."),
        ("Je suis SOPHIE BERNARD.", "Je suis <PERSON>."),
        ("Contactez Julie Lambert demain.", "Contactez <PERSON> demain."),
        ("M. N'Guyen a appelé.", "M. <PERSON> a appelé."),
        ("Mme D’Angelo a appelé.", "Mme <PERSON> a appelé."),
        ("M. d'Almeida a appelé.", "M. <PERSON> a appelé."),
        ("Je suis Marc N'Guyen.", "Je suis <PERSON>."),
        ("Je suis Fatou N’Diaye.", "Je suis <PERSON>."),
        ("Je m'appelle Aïcha.", "Je m'appelle <PERSON>."),
        ("Je m’appelle Mme Rose Petit et je pars.", "Je m’appelle Mme <PERSON> et je pars."),
        ("bonjour, je m'appelle karim benali et je pars", "bonjour, je m'appelle <PERSON> et je pars"),
        ("je m'appelle karim, salarié", "je m'appelle <PERSON>, salarié"),
        ("Mon nom est Benali.", "Mon nom est <PERSON>."),
    ],
)
def test_names_with_titles_hyphens_and_capitals(masker, text, masked):
    assert masker.mask(text) == masked


@pytest.mark.parametrize(
    "text",
    [
        "Madame, Monsieur, je vous informe de ma démission.",
        "Monsieur le Président du Conseil de prud'hommes",
        "La convention SYNTEC et la convention HCR prévoient un préavis.",
        "La Cour de cassation et le Conseil d'État ont jugé que oui.",
        "Le CSE et la DREETS sont informés. RTT et CDI inclus.",
        "L'État, l’Union européenne et L’Employeur sont concernés.",
        "Le contrat d'Apprentissage, l'Indemnité et D'Autres points.",
        "Mon nom est mal écrit sur ma fiche de paie.",
        "Comment je m'appelle dans le contrat ? Je m'appelle toujours pareil.",
    ],
)
def test_titles_and_institutions_are_not_people(masker, text):
    assert masker.mask(text) == text


def test_sql_in_capitals_is_not_a_name():
    """The model tags "Drop Index" as a person once the capitals are lowered."""
    assert plausible_person("Sophie Bernard")
    assert not plausible_person("Drop Index") and not plausible_person("Alter Table")


def test_a_long_run_of_brackets_does_not_stall_the_rail(masker):
    start = time.perf_counter()
    assert masker.mask("[" * 100_000 + "06 39 98 12 34").endswith("<PHONE_NUMBER>")
    assert time.perf_counter() - start < 10
