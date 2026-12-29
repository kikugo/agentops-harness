"""The judge comparison counts what it says, on answers written by hand. No model calls."""

from __future__ import annotations

from scripts.generate_report import trace_judge_lines
from scripts.judge_masked_traces import cost, mcnemar, named, room_for_one_more, summarise

PRICE = {"input_per_1m": 1.0, "output_per_1m": 10.0}


def row(run, view, wrong, fault_type="none", step=-1, origin=2):
    answer = {"reasoning": "", "fault_present": fault_type != "none", "fault_type": fault_type, "origin_step": step}
    return {"id": f"{run}-{view}", "view": view, "wrong": wrong, "origin": origin, "evidence": "phone fragment",
            "model": "m", "tokens": {"input": 1000, "output": 100}, "answer": answer, "error": None}  # fmt: skip


def test_named_needs_the_right_step_and_an_identity_mistake():
    assert named(row(1, "raw", True, "wrong_entity", 2))
    assert not named(row(1, "raw", True, "wrong_entity", 3))
    assert not named(row(1, "raw", True, "skipped_check", 2))
    assert not named(row(1, "raw", True))


def test_mcnemar_and_cost():
    assert mcnemar(5, 5) == 1.0 and mcnemar(0, 0) == 1.0
    assert round(mcnemar(13, 1), 4) == 0.0018  # the paper's own figure for 13 gained, 1 lost
    assert round(cost([row(1, "raw", True)] * 1000, PRICE), 6) == 2.0


def test_the_limit_counts_calls_under_way():
    spent = [row(1, "raw", True)] * 10  # $0.002 each
    assert room_for_one_more(spent, 0, PRICE, max_usd=0.022)
    assert not room_for_one_more(spent, 1, PRICE, max_usd=0.022)


def rows():
    found = ("wrong_entity", 2)
    return [
        row(1, "raw", True, *found), row(1, "numbered", True), row(1, "linked", True, *found),
        row(2, "raw", True, *found), row(2, "numbered", True, *found), row(2, "linked", True, *found),
        row(3, "raw", False), row(3, "numbered", False, "skipped_check", 1), row(3, "linked", False),
        row(4, "raw", True, *found), row(4, "numbered", True, *found),
        {**row(4, "linked", True), "answer": None, "error": "RateLimitError"},
    ]  # fmt: skip


def test_summary_compares_only_runs_answered_in_every_version():
    out = summarise(rows(), PRICE, 4)
    assert (out["mistakes"], out["correct_runs"], out["calls"], out["errors"]) == (2, 1, 12, 1)
    assert {v: (x["named"], x["false_alarms"]) for v, x in out["views"].items()} == {
        "raw": (2, 0), "numbered": (1, 1), "linked": (2, 0),
    }  # fmt: skip
    assert out["linked_against_numbered"] == {"gained": 1, "lost": 0, "p": 1.0}


def test_report_lines_come_from_the_results():
    text = "\n".join(trace_judge_lines(summarise(rows(), PRICE, 4)))
    assert "| Numbered tags (`<PHONE_2>`) | 1/2 | 1/1 |" in text and "`m`" in text
    assert "after 3 of 4 runs" in text and "shows no clear gain over numbered tags" in text
