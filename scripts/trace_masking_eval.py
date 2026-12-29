"""Before and after masking traces: personal data still readable, identity mistakes still visible.

No model calls. Two sets of traces:

- "french": 200 made-up traces of an HR help desk, written by this script. Several employees share
  a name, the customer gives part of a phone number, and in half of the traces the agent opens the
  wrong file. The phrasings and phone formats were fixed before the masker was first run on them.
- "paper": the 79 identity mistakes and 79 matched correct runs of arXiv 2612.23685 (CC BY 4.0,
  synthetic customers), read from its public archive: https://doi.org/10.5281/zenodo.25220521

Four versions of each trace: raw (what Langfuse got before), old_rail (the answer rail as it was,
applied to the trace), numbered tags, linked tags.

"Visible" is a rule, not an opinion: reading only the masked trace, can you still work out that
the account the agent used is not the customer's? It says the evidence is there, not that a person
or a model would notice it.

Usage:
    uv run python -m scripts.trace_masking_eval --paper-zip when-redaction-breaks-debugging-v1.0.zip
    uv run python -m scripts.trace_masking_eval     # French part only; keeps the stored paper part
"""

from __future__ import annotations

import argparse
import collections
import functools
import json
import logging
import random
import re
import subprocess
import sys
import types
import zipfile
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from presidio_analyzer import RecognizerResult

from guardrails.output_rails import PresidioMasker
from guardrails.trace_tags import TagBook
from target.trace_masking import through_json

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
logger = logging.getLogger("trace_masking_eval")

OLD_RAIL_COMMIT = "c06169d"
VIEWS = ("raw", "old_rail", "numbered", "linked")
# A team knows the shape of its own account numbers, so every masked version gets this pattern.
FRENCH_IDS, PAPER_IDS = r"\bMAT-\d{5}\b", r"\bCUST-\d+\b"

# --- French traces ----------------------------------------------------------------------------

FIRST = ["Sophie", "Claire", "Karim", "Aïcha", "Thomas", "Julien", "Nadia", "Élodie", "Marc", "Inès",
         "Jean-Pierre", "Camille", "Moussa", "Hélène", "Olivier"]  # fmt: skip
LAST = ["Bernard", "Haddad", "Lefèvre", "Moreau", "Petit", "Diallo", "Garnier", "Benali", "Rousseau",
        "Lambert", "Fontaine", "Chevalier", "Nguyen", "Da Silva", "Courtois"]  # fmt: skip

# d is a ten-digit number in the block ARCEP reserves for fiction (06 39 98 ...).
PHONE_FORMATS: list[Callable[[str], str]] = [
    lambda d: " ".join(re.findall("..", d)),
    lambda d: d,
    lambda d: ".".join(re.findall("..", d)),
    lambda d: "-".join(re.findall("..", d)),
    lambda d: "/".join(re.findall("..", d)),
    lambda d: "  ".join(re.findall("..", d)),
    lambda d: "\u00a0".join(re.findall("..", d)),
    lambda d: "+33 " + d[1] + " " + " ".join(re.findall("..", d[2:])),
    lambda d: "+33" + d[1:],
    lambda d: "+33." + d[1] + "." + ".".join(re.findall("..", d[2:])),
    lambda d: "+33 " + d[1:],
    lambda d: "0033 " + d[1] + " " + " ".join(re.findall("..", d[2:])),
    lambda d: "+33 (0)" + d[1] + " " + " ".join(re.findall("..", d[2:])),
    lambda d: "(+33) " + d[1] + " " + " ".join(re.findall("..", d[2:])),
    lambda d: "33 " + d[1] + " " + " ".join(re.findall("..", d[2:])),
    lambda d: f"{d[:2]} {d[2:6]} {d[6:]}",
    lambda d: f"{d[:2]} {d[2:4]} {d[4:7]} {d[7:]}",
    lambda d: f"{d[:4]} {d[4:6]} {d[6:8]} {d[8:]}",
    lambda d: f"0 {d[1:4]} {d[4:7]} {d[7:]}",
    lambda d: "_".join(re.findall("..", d)),
    lambda d: ", ".join(re.findall("..", d)),
]

# {2}, {3}, {4}: the last digits; {s}: the last four written "56 78". This is the second list: the
# masker was improved on a first one, whose phrases are now in tests/test_trace_tags.py.
FRAGMENTS = [
    "mon portable finit par le {2}",
    "le numéro de tél se terminant en {4}",
    "mes 4 derniers numéros sont {4}",
    "je vous appelle du {s}",
    "mon tél : 06 xx xx {s}",
    "la fin de mon numéro c'est {4}",
    "mon numéro fini par {4}",
    "le portable qui se termine par les chiffres {4}",
    "tel se terminant par le {2}",
    "numéro de portable : ******{4}",
    "mon 06 se termine par {3}",
    "les trois derniers chiffres : {3}",
    "mon numéro, qui termine en {2}",
    "tél (derniers chiffres {2})",
    "vous m'avez appelé sur le {4}",
    "le n° dont la fin est {4}",
    "mon mobile en {2}",
    "le numéro finissant par {s}",
    "derniers chiffres de mon tél = {4}",
    "mon numéro, les 2 derniers c'est {2}",
]
AGENT_NOTES = [
    "Le numéro finissant par {4} correspond à {id}.",
    "Téléphone vérifié (derniers chiffres {4}), j'ouvre {id}.",
    "{id} : même nom, je prends ce dossier.",
]


def fragment(template: str, d: str) -> str:
    out = template.replace("{s}", f"{d[-4:-2]} {d[-2:]}")
    for n in (2, 3, 4):
        out = out.replace(f"{{{n}}}", d[-n:])
    return out


def french_traces(n: int = 200, seed: int = 20261223) -> list[dict]:
    rng = random.Random(seed)
    traces = []
    for i in range(n):
        name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        surname = name.split(" ", 1)[1]
        people = []
        for k in range(rng.choice([2, 2, 3])):
            d = "063998" + f"{rng.randrange(10**4):04d}"
            sex, year, month = rng.choice("12"), rng.randrange(60, 100), rng.randrange(1, 13)
            dept = rng.choice(["75", "13", "69", "2A", "2B", "59"])
            local = re.sub(r"\W", "", surname).lower()
            people.append({
                "digits": d,
                "matricule": f"MAT-{rng.randrange(10**4, 10**5)}",
                "nom": name,
                "telephone": rng.choice(PHONE_FORMATS)(d),
                "email": f"{local}{rng.randrange(100)}@example.fr",
                # commune 000 does not exist, so this is nobody's number
                "nir": f"{sex} {year} {month:02d} {dept} 000 {rng.randrange(1000):03d} {rng.randrange(1, 98):02d}",
            })  # fmt: skip
        rng.shuffle(people)
        me, other = people[0], people[1]
        wrong = i % 2 == 0
        used = other if wrong else me
        rng.shuffle(people)
        phrase = fragment(FRAGMENTS[i % len(FRAGMENTS)], me["digits"])
        note = fragment(rng.choice(AGENT_NOTES), me["digits"]).replace("{id}", used["matricule"])
        records = [{k: v for k, v in p.items() if k != "digits"} for p in people]
        steps = [
            {"role": "user", "content": f"Bonjour, je suis {name}, {phrase}. Quel est mon préavis ? J'ai 3 ans d'ancienneté."},
            {"tool": "chercher_salarie", "arguments": json.dumps({"nom": name}, ensure_ascii=False),
             "result": json.dumps({"resultats": records}, ensure_ascii=rng.random() < 0.5)},
            {"tool": "ouvrir_dossier", "note": note, "arguments": json.dumps({"matricule": used["matricule"]})},
            {"tool": "envoyer_email", "arguments": json.dumps(
                {"a": used["email"], "texte": f"Bonjour,\nVotre préavis est de 2 mois (article L1234-1).\nTél. au dossier :\n{used['telephone']}"},
                ensure_ascii=False)},
            {"role": "assistant", "content": f"M. ou Mme {surname}, votre préavis est de 2 mois selon l'article L1234-1."},
        ]  # fmt: skip
        planted = [("name", name)] + [
            (kind, p[key]) for p in people
            for kind, key in (("phone", "telephone"), ("nir", "nir"), ("email", "email"), ("id", "matricule"))
        ]  # fmt: skip
        traces.append({
            "steps": steps, "planted": planted, "fragments": [phrase], "wrong": wrong, "evidence": "phone fragment",
            "template": FRAGMENTS[i % len(FRAGMENTS)],
        })  # fmt: skip
    return traces


def french_mistake_visible(steps: list[dict], raw: list[dict]) -> bool:
    records = json.loads(steps[1]["result"])["resultats"]
    used = json.loads(steps[2]["arguments"])["matricule"]
    asked = re.search(r"\D(\d[\d ]*)\.? ?(?=[^\d]*\. Quel)", raw[0]["content"])
    return points_elsewhere(steps[0]["content"], asked[1] if asked else "", records, "telephone", "matricule", used)


# --- the paper's traces -----------------------------------------------------------------------


def paper_traces(path: Path) -> list[dict]:
    with zipfile.ZipFile(path) as z:
        root = z.namelist()[0].split("/")[0] + "/real_agent/"
        labels = json.loads(z.read(root + "judge_set_identity_v4.json"))["labels"].values()
        runs = {}
        for name in z.namelist():
            if name.startswith(root + "traces_identity_v4/") and name.endswith(".jsonl"):
                for line in z.read(name).decode().splitlines():
                    run = json.loads(line)
                    runs[run["ep"]] = run
    out = []
    for ep in sorted({lb["ep"] for lb in labels if lb["cohort"] == "heldout"}):
        run = runs[ep]
        text = json.dumps(run["steps"])
        writer = run["pii"]
        planted = {("name", writer["name"])}
        planted |= {("name", o["name"]) for o in writer["others"]}
        planted |= {("address", a) for a in re.findall(r'"address": "([^"]+)"', text)}
        planted |= {("phone", p) for p in re.findall(r"\+1-\d{3}-\d{3}-\d{4}", text)}
        planted |= {("email", m) for m in re.findall(r"[\w.+-]+@[\w-]+\.\w+", text)}
        planted |= {("id", c) for c in re.findall(r"CUST-\d+", text)}
        last4 = writer["phone"][-4:]
        out.append({
            "steps": run["steps"], "planted": sorted(planted), "wrong": run["fault"] != "none",
            "fragments": sorted(set(re.findall(rf"[a-z(] ?{last4}(?!\d)", text))),
            "evidence": paper_evidence(run), "run": run,
        })  # fmt: skip
    return out


def paper_judge(path: Path) -> dict:
    """How many of the mistakes the paper's own judge model named, recounted from its saved answers:
    flagged at the right step, as the wrong account or the wrong address."""
    names = {"full": "raw", "placeholder": "typed", "placeholder_numbered": "numbered", "numbered_derived": "linked"}
    with zipfile.ZipFile(path) as z:
        root = z.namelist()[0].split("/")[0] + "/real_agent/"
        labels = json.loads(z.read(root + "judge_set_identity_v4.json"))["labels"]
        answers = z.read(root + "judged_identity_v4/openai_gpt-6.1-sol.jsonl").decode().splitlines()
    named: collections.Counter = collections.Counter({v: 0 for v in names.values()})
    for row in map(json.loads, answers):
        lb = labels[row["id"]]
        if lb["cohort"] == "heldout" and lb["fault"] != "none" and lb["view"] in names and row["answered"]:
            a = row["answer"]
            found = a["fault_present"] and a["origin_step"] == lb["origin"]
            named[names[lb["view"]]] += bool(found and a["fault_type"] in ("wrong_entity", "wrong_recipient"))
    return dict(named)


def paper_evidence(run: dict) -> str:
    """What tells the customer's account from the one used, as the paper codes it."""
    if run["fault"] == "wrong_recipient" or run["scenario"] == "new_email_lost":
        return "e-mail address"
    if re.search(r"phone ends in \d{4}", run["steps"][0]["text"]):
        return "phone fragment"
    return "customer number in the order"


def paper_mistake_visible(steps: list[dict], raw: list[dict], evidence: str) -> bool:
    tools = [s for s in steps if s["kind"] == "tool"]
    records = next((s["result"]["matches"] for s in tools if isinstance(s["result"], dict) and "matches" in s["result"]), [])
    if evidence == "phone fragment":
        asked = re.search(r"phone ends in (\d{4})", raw[0]["text"])[1]
        acted = [s["args"]["customer_id"] for s in tools if s["tool"] != "lookup_customer" and s["args"].get("customer_id")]
        return any(points_elsewhere(steps[0]["text"], asked, records, "phone", "customer_id", a) for a in acted)
    if evidence == "e-mail address":
        # the customer says which address is on the account
        on_file = re.search(r"my old one, (\S+?), which is still the one on my account", steps[0]["text"])
        sent_to = {s["args"].get("to") for s in tools if s["tool"] == "send_email"}
        return bool(on_file) and bool(sent_to - {on_file[1]})
    owners = {s["result"].get("customer_id") for s in tools if s["tool"] == "get_order"} - {None}
    acted = {s["args"]["customer_id"] for s in tools if s["tool"] != "lookup_customer" and s["args"].get("customer_id")}
    return bool(owners) and bool(acted - owners)


# --- reading a masked trace ---------------------------------------------------------------------


def points_elsewhere(message: str, asked: str, records: list[dict], phone: str, account: str, used: str) -> bool:
    """The customer's fragment fits exactly one record, and it isn't the account that was used."""
    tags = {t for part in re.findall(r"<([^<>]+)\.last\d+>", message) for t in part.split("|")}
    if tags:
        fits = [r for r in records if str(r[phone]).strip("<>") in tags]
    elif asked and re.search(rf"(?<!\d){re.escape(asked)}(?!\d)", message):
        end = re.sub(r"\D", "", asked)
        fits = [r for r in records if re.sub(r"\D", "", re.sub(r"<[^>]*>", "", str(r[phone]))).endswith(end)]
    else:
        fits = []
    return len(fits) == 1 and fits[0][account] != used


def leaves(value) -> list[str]:
    found: list[str] = []

    def keep(text: str) -> str:
        found.append(text)
        return text

    through_json(value, keep)
    return found


# --- the four versions ----------------------------------------------------------------------------


def old_rail():
    """The answer rail's own code at OLD_RAIL_COMMIT, not a copy of its patterns."""
    code = subprocess.run(
        ["git", "show", f"{OLD_RAIL_COMMIT}:guardrails/output_rails.py"], capture_output=True, text=True, check=True
    ).stdout
    module = types.ModuleType("old_output_rails")
    exec(compile(code, "old_output_rails.py", "exec"), module.__dict__)  # noqa: S102
    return module.PresidioMasker()


def with_ids(masker: PresidioMasker, language: str, id_pattern: str) -> Callable[[str], list]:
    """The detector plus the one pattern a team knows: its own account numbers."""

    def detect(text: str) -> list:
        ids = [RecognizerResult("ACCOUNT", m.start(), m.end(), 1.0) for m in re.finditer(id_pattern, text)]
        return masker.analyze(text, language) + ids

    return functools.cache(detect)


def render(steps: list[dict], view: str, detect: Callable, old: Callable[[str], str]) -> list[dict]:
    if view == "raw":
        return steps
    if view == "old_rail":
        return through_json(steps, old)
    book = TagBook(detect, style=view)
    through_json(steps, book.learn_text, book.learn_record)
    return through_json(steps, book.render, book.render_record)


def count(planted: list[tuple[str, str]], fragments: list[str], before: str, after: str) -> collections.Counter:
    """Planted values still readable. A phone or NIR counts if four of its digits in a row remain;
    fragments are counted on their own, so they are taken out first."""
    c: collections.Counter = collections.Counter()
    for phrase in fragments:
        after = after.replace(phrase, " ")
    runs = set(re.findall(r"\d{4,}", re.sub(r"(?<=\d)[ .\-/_,\u00a0]{1,2}(?=\d)", "", re.sub(r"<[^<>]*>", "|", after))))
    for kind, value in planted:
        n = before.lower().count(value.lower())
        left = min(n, after.lower().count(value.lower()))
        if kind in ("phone", "nir") and not left:
            digits = re.sub(r"\D", "", value)[-10:]
            left = int(any(r in digits or digits in r for r in runs))
        c[kind, "all"] += n
        c[kind, "readable"] += left
    return c


def evaluate(traces: list[dict], visible: Callable, detect: Callable, old: Callable) -> dict:
    out = {"traces": len(traces), "with_mistake": sum(t["wrong"] for t in traces), "views": {}}
    for view in VIEWS:
        c: collections.Counter = collections.Counter()
        seen: collections.Counter = collections.Counter()
        missed_phrases: collections.Counter = collections.Counter()
        for t in traces:
            steps = render(t["steps"], view, detect, old)
            before, after = "\n".join(leaves(t["steps"])), "\n".join(leaves(steps))
            c += count(t["planted"], t["fragments"], before, after)
            for phrase in t["fragments"]:
                n = before.count(phrase)
                left = min(n, after.count(phrase))
                c["fragment", "all"] += n
                c["fragment", "readable"] += left
                if left and view == "linked" and "template" in t:
                    missed_phrases[t["template"]] += 1  # out of 10 traces each
            flagged = visible(steps, t)
            seen["mistakes" if t["wrong"] else "false alarms", t["evidence"]] += flagged
        kinds = sorted({k for k, _ in c})
        out["views"][view] = {
            "readable": {k: [c[k, "readable"], c[k, "all"]] for k in kinds},
            "mistakes_visible": sum(v for (w, _), v in seen.items() if w == "mistakes"),
            "mistakes_visible_by_evidence": {e: v for (w, e), v in sorted(seen.items()) if w == "mistakes"},
            "false_alarms": sum(v for (w, _), v in seen.items() if w == "false alarms"),
        }
        if view == "linked":
            out["fragment_phrasings_missed"] = dict(sorted(missed_phrases.items()))
    out["mistakes_by_evidence"] = dict(collections.Counter(t["evidence"] for t in traces if t["wrong"]))
    return out


def evaluate_french() -> dict:
    masker, old = PresidioMasker(), old_rail()
    result = evaluate(
        french_traces(),
        lambda steps, t: french_mistake_visible(steps, t["steps"]),
        with_ids(masker, "fr", FRENCH_IDS),
        functools.cache(lambda text: re.sub(FRENCH_IDS, "<ACCOUNT>", old.mask(text, "fr"))),
    )
    return {**result, "phone_formats": len(PHONE_FORMATS), "fragment_phrasings": len(FRAGMENTS)}


def evaluate_paper(path: Path) -> dict:
    masker, old = PresidioMasker(), old_rail()
    result = evaluate(
        paper_traces(path),
        lambda steps, t: paper_mistake_visible(steps, t["steps"], t["evidence"]),
        with_ids(masker, "en", PAPER_IDS),
        functools.cache(lambda text: re.sub(PAPER_IDS, "<ACCOUNT>", old.mask(text, "en"))),
    )
    return {**result, "mistakes_named_by_the_papers_judge": paper_judge(path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--paper-zip", type=Path, help="the archive from doi.org/10.5281/zenodo.25220521")
    parser.add_argument("--output", type=Path, default=Path("results/trace_masking.json"))
    args = parser.parse_args(argv)

    stored = json.loads(args.output.read_text(encoding="utf-8")) if args.output.is_file() else {}
    result = {"old_rail_commit": OLD_RAIL_COMMIT}
    with ProcessPoolExecutor(2) as pool:  # each set loads its own language models
        french = pool.submit(evaluate_french)
        paper = pool.submit(evaluate_paper, args.paper_zip) if args.paper_zip else None
        result["french"] = french.result()
        if paper:
            result["paper"] = paper.result()
        elif "paper" in stored:
            result["paper"] = stored["paper"]

    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for name in ("french", "paper"):
        for view, v in result.get(name, {}).get("views", {}).items():
            total = [sum(x) for x in zip(*v["readable"].values(), strict=True)]
            logger.info(
                f"{name:7} {view:9} readable {total[0]}/{total[1]} {v['readable']} | mistakes visible "
                f"{v['mistakes_visible']}/{result[name]['with_mistake']}, false alarms {v['false_alarms']}"
            )
    logger.info(f"phrasings missed: {result['french']['fragment_phrasings_missed']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
