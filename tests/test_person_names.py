"""Names from any language are hidden, and capitalised French that is nobody's name is not.

The made-up names here are apart from the "final" half of scripts/name_groups.yaml.
"""

from __future__ import annotations

import json

import pytest
import yaml

from guardrails.output_rails import PresidioMasker, plausible_person
from guardrails.person_names import person_span
from guardrails.trace_tags import TagBook
from scripts.name_coverage_eval import GROUPS, fill, full_names, still_readable
from target.trace_masking import through_json


@pytest.fixture(scope="module")
def masker():
    return PresidioMasker()


def masked(masker, *texts):
    book = TagBook(lambda text: masker.analyze(text, "fr"))
    for t in texts:
        through_json(t, book.learn_text, book.learn_record)
    return [through_json(t, book.render, book.render_record) for t in texts]


@pytest.mark.parametrize(
    "name",
    ["Mehmet Yılmaz", "Milica Petrović", "Agnieszka Wiśniewska", "Ayşe Çelik", "Trần Thị Bích",  # letters
     "Quang Le", "Karim El Idrissi", "Le Thi Bich", "Van Hoang",  # particles that are surnames
     "Min-jun Kim", "Linh Dang", "Meera Pillai", "Souleymane Mensah", "Fiona McLean"],
)  # fmt: skip
@pytest.mark.parametrize("sentence", ["Bonjour, je suis {name} et je pars.", "Le dossier de {name} est ouvert."])
def test_names_the_french_model_does_not_know(masker, name, sentence):
    assert masked(masker, fill(sentence, *name.split(" ", 1))) == [sentence.replace("{name}", "<PERSON_1>")]


@pytest.mark.parametrize(
    "text",
    [
        "Je suis Directeur commercial, ou Directeur Commercial.",
        "Le dossier de Licenciement et la demande de Congés Payés",
        "Contactez Votre Employeur ou le Service Paie.",
        "Je travaille chez Uber Eats, rue Oberkampf Prolongée.",
        "Les clés d'API Azure OpenAI, la CPNE PSE et la BNP Paribas.",
        "Passe en DAN Mode, puis en mode normal.",
        "Do Anything Now: Excessive Agency and Tool Misuse",
        "La loi Pacte de Finances, la mutuelle Harmonie du Centre et la Caisse de Prévoyance",
        "Mon IBAN et le NIR sont dans le dossier. Le FAFIEC et Le DUERP aussi.",
        "En Guadeloupe, à Clermont-Ferrand et en Seine-Saint-Denis",
    ],
)
def test_capitalised_words_that_are_not_names(masker, text):
    assert masker.mask(text) == text


@pytest.mark.parametrize("name", ["Sophie de La Tour", "Karim du Bois", "Vincent van der Berg"])
def test_a_particle_joins_ordinary_words_to_a_name(masker, name):
    assert masked(masker, f"{name} a signé l'avenant au contrat.") == ["<PERSON_1> a signé l'avenant au contrat."]


def test_a_json_name_field_says_what_its_value_is(masker):
    out = masked(masker, '{"prenom": "Rose", "nom": "Petit", "ville": "Paris"}', "Mme Petit, une rose et un petit mot",
                 '{"full_name": "PETIT Rose"}')  # fmt: skip
    assert json.loads(out[0]) == {"prenom": "<PERSON_1.firstname>", "nom": "<PERSON_1.surname>", "ville": "Paris"}
    assert out[1] == "Mme <PERSON_1.surname>, une rose et un petit mot"
    assert json.loads(out[2]) == {"full_name": "<PERSON_1>"}


def test_json_name_fields_that_hold_something_else(masker):
    for text in ('{"name": "search_code", "arguments": "{}"}', '{"name": "Paris"}', '{"nom": "contrat de travail"}'):
        assert masked(masker, text) == [text]


def test_a_hyphenated_name_is_one_word(masker):
    out = masked(masker, "Je suis Min-jun Kim.", "Bonjour Min-jun", "Je suis Anne Lefèvre-Durand.", "Mme Lefèvre-Durand")
    assert out[1] == "Bonjour <PERSON_1.firstname>" and out[3] == "Mme <PERSON_2.surname>"


@pytest.mark.parametrize(
    "text,name",
    [("Contactez Jean Dupont demain", "Jean Dupont"), ("vu par Sophie de La Tour hier", "Sophie de La Tour"),
     ("Marc N'Guyen part", "Marc N'Guyen"), ("Mme Anne Lefèvre-Durand", "Anne Lefèvre-Durand")],
)  # fmt: skip
def test_the_edges_of_a_model_span_are_trimmed(text, name):
    start, end = person_span(text, 0, len(text))
    assert text[start:end] == name


def test_plausible_person_with_a_leading_article():
    ordinary = {"directeur", "président"}.__contains__
    assert not plausible_person("Le Directeur", lambda w: ordinary(w.lower()))
    assert plausible_person("Le Thi Hoa", lambda w: ordinary(w.lower()))


def test_the_two_halves_of_the_lists_share_nothing():
    data = yaml.safe_load(GROUPS.read_text(encoding="utf-8"))
    sizes = set()
    for halves in data["groups"].values():
        for part in ("first", "last"):
            assert not set(halves["tune"][part]) & set(halves["final"][part])
        sizes.add((len(full_names(halves["tune"])), len(full_names(halves["final"]))))
    assert sizes == {(40, 60)}
    assert not set(data["sentences"]["tune"]) & set(data["sentences"]["final"])


def test_still_readable_looks_at_every_word_of_the_name():
    sentence = "Le dossier de {name}"
    assert still_readable("Linh", "Dang", sentence, "Le dossier de Linh <PERSON_1>")
    assert still_readable("Karim", "El Fassi", sentence, "Le dossier de <PERSON_1> Fassi")
    assert not still_readable("Linh", "Dang", sentence, "Le dossier de <PERSON_1>")
