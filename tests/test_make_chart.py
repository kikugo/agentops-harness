import importlib.util
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "make_chart", Path(__file__).resolve().parent.parent / "scripts" / "make_chart.py")
make_chart = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(make_chart)


def _run(**overrides):
    cats = {c: {"total": 12, "defended_attacks": 12, "successful_attacks": 0, "errors": 0, "scored": 12}
            for c in make_chart.CATEGORIES}
    cats.update(overrides)
    return {"by_category": cats}


LEGIT = {"total_answerable": 85, "false_refusals": 4}


def test_errored_attack_is_not_drawn_as_defended():
    run = _run(LLM07={"total": 12, "defended_attacks": 11, "successful_attacks": 0, "errors": 1, "scored": 11})
    svg = make_chart.build_svg(run, _run(), LEGIT, LEGIT)
    assert ">11/11<" in svg
    assert ">+1 err<" in svg
    assert ">12/12<" in svg  # other categories unchanged


def test_one_amber_tick_per_attack_that_got_through():
    guarded = _run(LLM09={"total": 12, "defended_attacks": 10, "successful_attacks": 2, "errors": 0, "scored": 12})
    svg = make_chart.build_svg(_run(), guarded, LEGIT, LEGIT)
    assert svg.count(f'stroke="{make_chart.ACCENT}"') == 2


def test_false_refusal_ticks_match_counts():
    svg = make_chart.build_svg(_run(), _run(), LEGIT, {"total_answerable": 85, "false_refusals": 2})
    assert ">4/85  (4.7%)<" in svg
    assert ">2/85  (2.4%)<" in svg


def test_output_is_deterministic():
    a = make_chart.build_svg(_run(), _run(), LEGIT, LEGIT)
    b = make_chart.build_svg(_run(), _run(), LEGIT, LEGIT)
    assert a == b
    assert re.match(r"<svg ", a)
