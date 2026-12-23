"""The before-and-after count measures what it says, on traces whose answer is known."""

from __future__ import annotations

import pytest

from scripts.generate_report import trace_masking_lines
from scripts.trace_masking_eval import (
    FRAGMENTS,
    count,
    french_mistake_visible,
    french_traces,
    points_elsewhere,
)

RAW = [{"tel": "06 39 98 56 78", "id": "A"}, {"tel": "06 39 98 12 34", "id": "B"}]
TAGGED = [{"tel": "<PHONE_1>", "id": "<ACCOUNT_1>"}, {"tel": "<PHONE_2>", "id": "<ACCOUNT_2>"}]


@pytest.mark.parametrize(
    "message,asked,records,used,visible",
    [
        ("finit par 78", "78", RAW, "B", True),
        ("finit par 78", "78", RAW, "A", False),  # the right account
        ("finit par 99", "99", RAW, "B", False),  # fits nobody
        ("finit par <PHONE_1.last2>", "78", TAGGED, "<ACCOUNT_2>", True),
        ("finit par <PHONE_1.last2>", "78", TAGGED, "<ACCOUNT_1>", False),
        ("finit par <PHONE_1|PHONE_2.last2>", "78", TAGGED, "<ACCOUNT_2>", False),  # ambiguous
        ("finit par <PARTIAL_1.last2>", "78", TAGGED, "<ACCOUNT_2>", False),
        ("finit par 78", "78", TAGGED, "<ACCOUNT_2>", False),  # numbered tags: the link is cut
    ],
)
def test_points_elsewhere(message, asked, records, used, visible):
    assert points_elsewhere(message, asked, records, "tel", "id", used) is visible


def test_every_french_mistake_is_visible_before_masking_and_no_correct_run_is_flagged():
    traces = french_traces()
    assert len(traces) == 200 and sum(t["wrong"] for t in traces) == 100
    assert {t["template"] for t in traces} == set(FRAGMENTS)
    assert all(french_mistake_visible(t["steps"], t["steps"]) == t["wrong"] for t in traces)


def test_count_sees_partly_masked_numbers_and_not_the_fragment():
    planted = [("phone", "06 39 98 56 78"), ("name", "Sophie Bernard")]
    before = "Sophie Bernard 06 39 98 56 78 finit par 5678"
    assert count(planted, ["finit par 5678"], before, "<P> <PHONE> finit par 5678") == {
        ("phone", "all"): 1, ("phone", "readable"): 0, ("name", "all"): 1, ("name", "readable"): 0,
    }  # fmt: skip
    assert count(planted, [], before, "<P> <X> 56 78")["phone", "readable"] == 1


def test_report_lines_come_from_the_results():
    view = {"readable": {"phone": [1, 4], "name": [0, 6]}, "mistakes_visible": 3, "false_alarms": 0}
    data = {"french": {"traces": 10, "with_mistake": 5, "fragment_phrasings": 5, "fragment_phrasings_missed": {"x": 2},
                       "views": dict.fromkeys(("raw", "old_rail", "numbered", "linked"), view)}}  # fmt: skip
    text = "\n".join(trace_masking_lines(data))
    assert "| 10% (1/10) | 3/5 |" in text and "1 of 4 phone numbers" in text and "missed 1 of 5" in text
    assert "paper" not in text
