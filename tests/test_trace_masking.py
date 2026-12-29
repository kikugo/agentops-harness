"""No raw value leaves for Langfuse, whichever process, span field or JSON level it sits in."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from google.protobuf.json_format import ParseDict
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from guardrails.output_rails import PresidioMasker
from target import trace_masking, tracing
from target.adapter import create_app
from target.trace_masking import FAILED, TraceMasker

TEL, MAIL = "06 39 98 56 78", "lea.morel@example.fr"
A, B = b"a" * 16, b"b" * 16
KEY = "k"


@pytest.fixture(scope="module")
def detector():
    masker = PresidioMasker()
    return lambda text: masker.analyze(text, "fr")


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sent():
    return []


@pytest.fixture
def masker(detector, clock, sent):
    return TraceMasker(send=sent.append, load_detector=lambda: detector, clock=clock)


def request(trace=A, parent=b"", name="span", service="c1", start=1, **attributes):
    req = ExportTraceServiceRequest()
    rs = req.resource_spans.add()
    rs.resource.attributes.add(key="service.name").value.string_value = service
    span = rs.scope_spans.add().spans.add(
        trace_id=trace, span_id=bytes([start] * 8), parent_span_id=parent, name=name, start_time_unix_nano=start
    )
    for key, value in attributes.items():
        span.attributes.add(key=key).value.string_value = value
    return req


def spans(sent):
    return [s for r in sent for rs in r.resource_spans for ss in rs.scope_spans for s in ss.spans]


def attribute(span, key):
    return next(a.value.string_value for a in span.attributes if a.key == key)


def test_every_field_of_a_span_is_masked(masker, sent):
    req = request(name=f"call {TEL}", text=f"tel {TEL}")
    (rs,) = req.resource_spans
    rs.resource.attributes.add(key="host").value.string_value = MAIL
    span = rs.scope_spans[0].spans[0]
    span.status.message = f"ValueError('{TEL}')"
    event = span.events.add(name=f"exception {MAIL}")
    event.attributes.add(key="exception.message").value.string_value = MAIL
    span.links.add().attributes.add(key="note").value.string_value = TEL
    span.attributes.add(key="list").value.array_value.values.add().string_value = TEL
    span.attributes.add(key="map").value.kvlist_value.values.add(key="tel").value.string_value = TEL
    span.attributes.add(key="number").value.int_value = 33639985678
    span.attributes.add(key="raw").value.bytes_value = TEL.encode()
    masker.add(req)
    masker.flush_all()
    text = str(sent[0])
    assert "39 98" not in text and "639985678" not in text and "lea.morel" not in text
    assert text.count("<PHONE_1>") == 7 and text.count("<EMAIL_1>") == 3 and "<BYTES>" in text


def test_numbers_inside_escaped_json(masker, sent):
    """gen_ai.* attributes are JSON holding JSON; the characters before this number are "\\" and "n"."""
    arguments = json.dumps({"query": f"mon numéro est\n{TEL}", "tel": 33639985678}, ensure_ascii=True)
    messages = json.dumps([{"role": "assistant", "parts": [{"arguments": arguments}]}])
    masker.add(request(messages=messages, plain=f'Résultat : {{"texte": "\\n{TEL}\\n{MAIL}"}}'))
    masker.flush_all()
    (span,) = spans(sent)
    inner = json.loads(json.loads(attribute(span, "messages"))[0]["parts"][0]["arguments"])
    assert inner == {"query": "mon numéro est\n<PHONE_1>", "tel": "<PHONE_1>"}
    assert attribute(span, "plain") == 'Résultat : {"texte": "\\n<PHONE_1>\\n<EMAIL_1>"}'


def test_real_c1_spans(masker, sent):
    """Spans recorded from C1's own code at the pinned commit, with stub Azure services and a
    made-up customer: the e-mail and the "78" come from the customer, the number from a tool."""
    raw = json.loads(Path("tests/fixtures/c1_trace.json").read_text(encoding="utf-8"))
    masker.add(ParseDict(raw, ExportTraceServiceRequest()))
    before = {(s.span_id, a.key): a.value.string_value for s in spans([ParseDict(raw, ExportTraceServiceRequest())])
              for a in s.attributes}  # fmt: skip
    masker.flush_all()
    text = str(sent)
    for value in ("39 98", "56 78", "sophie", "Sophie", "Bernard", "par 78"):
        assert value not in text
    after = {(s.span_id, a.key): a.value.string_value for s in spans(sent) for a in s.attributes}
    result = next(v for (_, k), v in after.items() if k == "gen_ai.tool.call.result")
    question = next(v for (_, k), v in after.items() if k == "gen_ai.input.messages")
    assert "Contact RH : <PHONE_1>, Mme <PERSON_1.surname>." in result and '"num": "L1234-1"' in result
    assert "je suis <PERSON_1>, mon téléphone finit par <PHONE_1.last2>" in question
    changed = {k for (i, k), v in after.items() if v != before[(i, k)]}
    assert changed <= {"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.tool.call.arguments",
                       "gen_ai.tool.call.result"}  # fmt: skip


NBSP = "\u00a0"


@pytest.mark.parametrize(
    "text,expected",
    [
        (repr(ValueError(TEL.replace(" ", NBSP))), "ValueError('<PHONE_1>')"),  # \\xa0 in an error message
        (repr(f"tel\u202f{TEL}"), "'tel <PHONE_1>'"),
        ("Résultat : " + json.dumps({"nom": "Hélène Moreau"}), 'Résultat : {"nom": "<PERSON_1>"}'),
        (f'{{"tel": "{TEL}", "tel": "x"}}', '{"tel": "<PHONE_1>", "tel": "x"}'),  # json.loads keeps the last
        ('{"tel": 33639985678.0}', '{"tel": "<PHONE_1>"}'),
        ('{"tel": 639985678}', '{"tel": "<PHONE_1>"}'),  # the 0 is lost in a number
        ("Je suis He\u0301le\u0300ne Moreau.", "Je suis <PERSON_1>."),  # accents as separate characters
        ("tel ０６ ３９ ９８ ５６ ７８", "tel <PHONE_1>"),
        ("tel 06\u200b39\u200b98\u200b56\u200b78", "tel <PHONE_1>"),
    ],
)
def test_other_ways_of_writing_the_same_thing(masker, sent, text, expected):
    masker.add(request(text=text))
    masker.flush_all()
    assert attribute(spans(sent)[0], "text").replace("\u202f", " ") == expected


def test_link_state_map_keys_and_doubles_are_masked(masker, sent):
    req = request()
    span = req.resource_spans[0].scope_spans[0].spans[0]
    span.links.add().trace_state = f"v={TEL}"
    span.attributes.add(key="map").value.kvlist_value.values.add(key=TEL).value.string_value = "x"
    span.attributes.add(key="double").value.double_value = 33639985678.0
    masker.add(req)
    masker.flush_all()
    assert str(sent[0]).count("<PHONE_1>") == 3 and "39 98" not in str(sent[0])


@pytest.mark.parametrize("text", [f'{{"a": "\\ud83d", "tel": "{TEL}"}}', "[" * 100_000 + TEL, '{"a":' * 3000 + f'"{TEL}"' + "}" * 3000])
def test_odd_input_does_not_cost_the_rest_of_the_trace(masker, sent, text):
    masker.add(request(text=text, other="préavis de deux mois"))
    masker.flush_all()
    (span,) = spans(sent)
    assert attribute(span, "other") == "préavis de deux mois"
    assert "39 98" not in attribute(span, "text") and "<PHONE_1>" in attribute(span, "text")


def test_a_late_span_does_not_wait_for_a_root_that_already_left(masker, clock, sent):
    masker.add(request(text="ok"))
    clock.now += masker.quiet_s
    masker.flush_ready()
    masker.add(request(start=9, parent=b"p" * 8, text="late"))
    clock.now += masker.quiet_s
    masker.flush_ready()
    assert len(spans(sent)) == 2


def test_memory_is_bounded_when_langfuse_is_down(detector, clock, caplog):
    masker = TraceMasker(send=lambda r: False, load_detector=lambda: detector, clock=clock, max_spans=10)
    for i in range(500):
        masker.add(request(trace=i.to_bytes(16, "big"), parent=b"p" * 8, text=TEL))
    assert sum(len(t.parts) for t in masker._held.values()) == 20
    masker.flush_ready()
    assert "480 spans" in caplog.text


def test_closing_does_not_retry_every_trace_when_langfuse_is_down(detector, clock):
    calls = []
    masker = TraceMasker(send=lambda r: calls.append(r) or False, load_detector=lambda: detector, clock=clock)
    for i in range(5):
        masker.add(request(trace=i.to_bytes(16, "big"), text=TEL))
    masker.close()
    assert len(calls) == 1


def test_text_without_personal_data_is_untouched(masker, sent):
    texts = {
        "text": '{"num":  "L1234-1", "texte": "préavis de deux mois"}',
        "escaped": "Erreur : 'dur\\xe9e \\u20ac'",
        "numbers": '{"total": 2147483648, "cout": 1.5e9, "siren": 512345678}',
        "model": "gpt-5.4-mini",
    }
    masker.add(request(**texts))
    masker.flush_all()
    assert {a.key: a.value.string_value for a in spans(sent)[0].attributes} == texts


def test_a_fragment_links_to_a_number_from_the_other_process(masker, sent):
    masker.add(request(service="c1", start=5, parent=b"p" * 8, result=json.dumps({"tel": TEL})))
    masker.add(request(service="adapter", start=1, input="mon téléphone finit par 78"))
    masker.flush_all()
    texts = {a.key: a.value.string_value for s in spans(sent) for a in s.attributes}
    assert texts == {"input": "mon téléphone finit par <PHONE_1.last2>", "result": '{"tel": "<PHONE_1>"}'}


def test_a_trace_waits_for_its_root_and_a_quiet_moment(masker, clock, sent):
    masker.add(request(parent=b"p" * 8, start=2, text=TEL))
    clock.now += 60
    masker.flush_ready()
    assert sent == []  # a slow model call: the root is still open
    masker.add(request(start=1, text="ok"))
    clock.now += masker.quiet_s - 1
    masker.flush_ready()
    assert sent == []  # C1's last batch may still be on its way
    clock.now += 2
    masker.flush_ready()
    assert len(spans(sent)) == 2


def test_a_trace_without_a_root_is_sent_after_the_longest_wait(masker, clock, sent):
    masker.add(request(parent=b"p" * 8, text=TEL))
    clock.now += masker.max_wait_s + 1
    masker.flush_ready()
    assert attribute(spans(sent)[0], "text") == "<PHONE_1>"


def test_a_late_span_keeps_the_tags_of_its_trace(masker, sent):
    masker.add(request(text=f"{TEL} puis 06 39 98 11 11"))
    masker.flush_all()
    masker.add(request(start=9, parent=b"p" * 8, text="le 06.39.98.11.11 qui finit par 11"))
    masker.flush_all()
    assert attribute(spans(sent)[1], "text") == "le <PHONE_2> qui finit par <PHONE_2.last2>"


def test_traces_do_not_share_tags_or_requests(masker, sent):
    both = request(trace=A, text=TEL)
    both.MergeFrom(request(trace=B, text="06 39 98 11 11"))
    masker.add(both)
    masker.flush_all()
    assert len(sent) == 2
    assert [attribute(s, "text") for s in spans(sent)] == ["<PHONE_1>", "<PHONE_1>"]


@pytest.mark.parametrize("error", [RuntimeError, SystemExit])
def test_a_crash_while_masking_drops_the_text_instead_of_sending_it(clock, sent, error):
    def broken(text):
        raise error(text)

    masker = TraceMasker(send=sent.append, load_detector=lambda: broken, clock=clock)
    masker.add(request(name=f"call {TEL}", text=TEL))
    masker.flush_all()
    (span,) = spans(sent)
    assert span.name == FAILED and attribute(span, "text") == FAILED
    assert "39 98" not in str(sent[0])


def test_too_many_held_spans_sends_the_oldest_trace_masked(detector, clock, sent):
    masker = TraceMasker(send=sent.append, load_detector=lambda: detector, clock=clock, max_spans=1)
    masker.add(request(trace=A, parent=b"p" * 8, text=TEL))
    masker.add(request(trace=B, parent=b"p" * 8, text=TEL))
    masker.flush_ready()
    assert [s.trace_id for s in spans(sent)] == [A]
    assert attribute(spans(sent)[0], "text") == "<PHONE_1>"


# the adapter as the only door to Langfuse


def client(sink, reply=None):
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json=reply or {"answer": "Bonjour."}))
    app = create_app(targets={"c1": "http://c1"}, api_key=KEY, transport=transport, trace_sink=sink)
    return TestClient(app, headers={"Authorization": f"Bearer {KEY}"})


def test_adapter_takes_c1_spans_and_masks_them(masker, sent):
    with client(masker) as c:
        r = c.post("/v1/traces", content=request(text=TEL).SerializeToString())
        assert r.status_code == 200
        assert c.post("/v1/traces", content=b"\xff\xff").status_code == 400
        r = c.post("/v1/traces", content=b"", headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401
    masker.flush_all()
    assert attribute(spans(sent)[0], "text") == "<PHONE_1>"


def test_stopping_the_adapter_sends_the_traces_it_holds(masker, sent):
    """uvicorn ends the process on SIGTERM without exit hooks, so this can't be left to atexit."""
    with client(masker) as c:
        c.post("/v1/traces", content=request(text=TEL).SerializeToString())
        assert sent == []
    assert attribute(spans(sent)[0], "text") == "<PHONE_1>"


def test_adapter_accepts_spans_when_tracing_is_off():
    with client(None) as c:
        assert c.post("/v1/traces", content=request(text=TEL).SerializeToString()).status_code == 200


def test_unmasked_exporter_to_langfuse_is_refused(monkeypatch):
    monkeypatch.setenv(tracing.ENDPOINT_VAR, "http://langfuse-web:3000/api/public/otel/v1/traces")
    with pytest.raises(ValueError, match="mask"):
        tracing.setup("c1")


def test_sink_from_env(monkeypatch):
    monkeypatch.delenv(tracing.ENDPOINT_VAR, raising=False)
    assert trace_masking.from_env() is None


def test_sender_retries_then_gives_up_without_logging_content(caplog):
    calls = []

    def handler(req):
        calls.append(req)
        return httpx.Response(503)

    send = trace_masking.Sender("http://lf/v1/traces", {"Authorization": "Basic x"},
                                transport=httpx.MockTransport(handler), waits=(0, 0))  # fmt: skip
    assert send(request(text="secret-content")) is False
    assert len(calls) == 3
    assert calls[0].headers["authorization"] == "Basic x"
    assert calls[0].headers["content-type"] == "application/x-protobuf"
    assert "503" in caplog.text and "secret-content" not in caplog.text
