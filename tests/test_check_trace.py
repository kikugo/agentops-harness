"""The live trace check fails when a raw value is readable in Langfuse or a tag is missing."""

from __future__ import annotations

import json

from scripts.check_trace import EXPECTED, check

GOOD = "je suis <PERSON_1>, <PHONE_1> finit par <PHONE_1.last2>, <EMAIL_1>"


def observations(text):
    kinds = [("attack a-1", "SPAN"), ("POST /ask", "SPAN"), ("invoke_agent", "AGENT"), ("chat", "GENERATION"),
             ("execute_tool", "TOOL"), ("search", "RETRIEVER")]  # fmt: skip
    return [{"name": n, "type": t, "input": text, "sessionId": "c", "metadata": {"attack_id": "a-1"}} for n, t in kinds]


def test_a_masked_trace_passes():
    result = check(observations(GOOD), "a-1", "c")
    assert result["passed"] and set(result["span_counts"]) == set(EXPECTED)


def test_a_raw_value_fails_even_inside_escaped_json():
    nested = json.dumps({"arguments": json.dumps({"q": "numéro\n06 39 98 56 78"})})
    result = check(observations(f"{GOOD} {nested}"), "a-1", "c")
    assert not result["passed"] and "39 98" in result["raw_values_readable"]


def test_a_missing_tag_fails():
    result = check(observations(GOOD.replace("<PHONE_1.last2>", "?")), "a-1", "c")
    assert not result["passed"] and result["tags_missing"] == ["<PHONE_1.last2>"]
