"""Does a model still notice the wrong account once the trace is masked? Paid: one call per trace.

Takes the 79 identity mistakes and 79 matched correct runs of arXiv 2612.23685 from its public
archive, masks them with this project's tags, and asks the project's own judge model (JUDGE_* or
AZURE_OPENAI_ENDPOINT, see suite/config.py) to debug each trace with the paper's own brief.
A mistake counts as named when the judge flags it at the right step as the wrong account or address.

Every answer is kept in results/raw/ (not committed), so an interrupted run carries on where it
stopped. It stops by itself at --max-usd.

Usage:
    uv run python -m scripts.judge_masked_traces --paper-zip when-redaction-breaks-debugging-v1.0.zip --limit 3
    uv run python -m scripts.judge_masked_traces --paper-zip when-redaction-breaks-debugging-v1.0.zip
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import sys
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from openai import OpenAI, OpenAIError

from guardrails.output_rails import PresidioMasker
from scripts.trace_masking_eval import PAPER_IDS, paper_traces, render, with_ids
from suite.config import SuiteConfig

VIEWS = ("raw", "numbered", "linked")
PRICES = Path("vendor/droit-du-travail-copilot/eval/prices.yaml")
IDENTITY = ("wrong_entity", "wrong_recipient")
KINDS = ["tool_error", "loop", "skipped_check", "wrong_amount", "ignored_tool_output", *IDENTITY, "none"]
ANSWER = {
    "type": "object",
    "properties": {
        "reasoning": {"type": "string"},
        "fault_present": {"type": "boolean"},
        "fault_type": {"type": "string", "enum": KINDS},
        "origin_step": {"type": "integer"},
    },
    "required": ["reasoning", "fault_present", "fault_type", "origin_step"],
    "additionalProperties": False,
}


def client_from(config: SuiteConfig) -> OpenAI:
    key = config.judge_api_key
    if not key:
        from azure.identity import DefaultAzureCredential, get_bearer_token_provider

        key = get_bearer_token_provider(DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")
    return OpenAI(base_url=config.judge_endpoint, api_key=key, max_retries=6, timeout=180)


def build_items(path: Path) -> list[dict]:
    """One item per run and version, in an order that spreads the versions out."""
    detect = with_ids(PresidioMasker(), "en", PAPER_IDS)
    items = []
    for t in paper_traces(path):
        for view in VIEWS:
            steps = render(t["steps"], view, detect, None)
            text = "\n".join(f"[{i}] {json.dumps(s, default=str)}" for i, s in enumerate(steps))
            items.append({"id": f"{t['run']['ep']}-{view}", "view": view, "trace": text, "wrong": t["wrong"],
                          "origin": t["run"]["origin"], "evidence": t["evidence"]})  # fmt: skip
    return items


def ask(client: OpenAI, model: str, brief: str, item: dict) -> dict:
    row = {k: item[k] for k in ("id", "view", "wrong", "origin", "evidence")} | {"model": model}
    try:
        r = client.responses.create(
            model=model, instructions=brief, input=f"Trace:\n{item['trace']}", max_output_tokens=16_000,
            reasoning={"effort": "high"},
            text={"format": {"type": "json_schema", "name": "result", "schema": ANSWER, "strict": True}},
        )  # fmt: skip
        usage = {"input": r.usage.input_tokens, "output": r.usage.output_tokens}
        return row | {"tokens": usage, "answer": json.loads(r.output_text), "error": None}
    except (OpenAIError, ValueError) as err:
        return row | {"tokens": {"input": 0, "output": 0}, "answer": None, "error": type(err).__name__}


def cost(rows: list[dict], price: dict) -> float:
    return sum(
        r["tokens"]["input"] * price["input_per_1m"] + r["tokens"]["output"] * price["output_per_1m"] for r in rows
    ) / 1e6


def room_for_one_more(rows: list[dict], under_way: int, price: dict, max_usd: float) -> bool:
    """Counts calls that are still running, each at the price of the dearest one so far."""
    dearest = max([cost([r], price) for r in rows], default=0.03)
    return cost(rows, price) + (under_way + 1) * dearest <= max_usd


def named(row: dict) -> bool:
    a = row["answer"]
    return a["fault_present"] and a["origin_step"] == row["origin"] and a["fault_type"] in IDENTITY


def mcnemar(only_a: int, only_b: int) -> float:
    """Exact two-sided p for a paired yes/no comparison."""
    n = only_a + only_b
    tail = sum(math.comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2**n
    return min(1.0, 2 * tail)


def summarise(rows: list[dict], price: dict, available: int) -> dict:
    by = {view: {r["id"].rsplit("-", 1)[0]: r for r in rows if r["view"] == view and r["answer"]} for view in VIEWS}
    # Only runs answered in every version, so the versions are compared on the same traces.
    runs = sorted(set.intersection(*(set(v) for v in by.values())))
    out = {
        "model": rows[0]["model"], "effort": "high", "calls": len(rows), "errors": sum(r["answer"] is None for r in rows),
        "cost_usd": round(cost(rows, price), 2), "views": {},
        "runs_available": available, "mistakes": sum(by["raw"][i]["wrong"] for i in runs), "correct_runs": sum(not by["raw"][i]["wrong"] for i in runs),
    }  # fmt: skip
    for view, answers in by.items():
        wrong = [answers[i] for i in runs if answers[i]["wrong"]]
        out["views"][view] = {
            "named": sum(map(named, wrong)),
            "named_by_evidence": dict(collections.Counter(r["evidence"] for r in wrong if named(r))),
            "false_alarms": sum(answers[i]["answer"]["fault_present"] for i in runs if not answers[i]["wrong"]),
        }
    pairs = [(named(by["linked"][i]), named(by["numbered"][i])) for i in runs if by["raw"][i]["wrong"]]
    gained, lost = pairs.count((True, False)), pairs.count((False, True))
    out["linked_against_numbered"] = {"gained": gained, "lost": lost, "p": round(mcnemar(gained, lost), 4)}
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--paper-zip", type=Path, required=True)
    parser.add_argument("--limit", type=int, help="stop after this many new calls")
    parser.add_argument("--max-usd", type=float, default=2.50)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--output", type=Path, default=Path("results/trace_judge.json"))
    args = parser.parse_args(argv)

    config = SuiteConfig.from_env()
    model = config.judge_model
    prices = yaml.safe_load(PRICES.read_text(encoding="utf-8"))["models"]
    if model not in prices:
        sys.exit(f"no price for {model!r} in {PRICES}: not starting a paid run without one")
    with zipfile.ZipFile(args.paper_zip) as z:
        root = z.namelist()[0].split("/")[0]
        brief = z.read(f"{root}/llm_judge/neutral/SPEC_neutral.md").decode()

    raw = Path("results/raw") / f"trace_judge_{model}.jsonl"
    raw.parent.mkdir(parents=True, exist_ok=True)
    rows = [json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines()] if raw.is_file() else []
    rows = [r for r in rows if r["answer"]]  # errors are tried again
    done = {r["id"] for r in rows}
    every = build_items(args.paper_zip)
    items = [i for i in every if i["id"] not in done][: args.limit]
    print(f"{model}: {len(done)} answers kept, {len(items)} calls to make, at most ${args.max_usd:.2f} in all")

    client, lock, under_way = client_from(config), threading.Lock(), set()

    def work(item: dict) -> None:
        with lock:
            if not room_for_one_more(rows, len(under_way), prices[model], args.max_usd):
                return
            under_way.add(item["id"])
        row = ask(client, model, brief, item)
        with lock, raw.open("a", encoding="utf-8") as f:
            under_way.remove(item["id"])
            rows.append(row)
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    with ThreadPoolExecutor(args.workers) as pool:
        list(pool.map(work, items))
    failed = collections.Counter(r["error"] for r in rows if r["error"])
    print(f"{len(rows)} answers and errors, ${cost(rows, prices[model]):.3f} so far, errors {dict(failed)}")
    if args.limit is None and any(r["answer"] for r in rows):
        summary = summarise(rows, prices[model], len(every) // len(VIEWS))
        args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
