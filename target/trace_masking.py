"""The only door to Langfuse: spans from the adapter and from C1 are held here, tagged, then sent.

C1 can't mask its own spans (it is a pinned submodule without Presidio), and two processes can't
agree on which number is <PHONE_2>. So C1 exports to the adapter (POST /v1/traces) and the
adapter tags whole traces. See guardrails/trace_tags.py for the tags.

A trace waits in memory until its root span has ended and nothing new came for quiet_s: C1 sends
its spans every 5 seconds, and a fragment can only be linked once the full value has been seen.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

import httpx
from google.protobuf.message import DecodeError
from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.util.re import parse_env_headers

from guardrails.trace_tags import TagBook
from target import tracing

logger = logging.getLogger("trace_masking")
FAILED = "<DROPPED: masking failed>"
LONG_NUMBER = 10**8  # smaller numbers can't be a phone number, a NIR or a card


# --- every string of a span -----------------------------------------------------------------

_ESCAPED = re.compile(r"\\+(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def _unescape(m: re.Match) -> str:
    code = int(m[1] or m[2], 16)
    return m[0] if code < 0x20 or 0xD800 <= code <= 0xDFFF else chr(code)


def readable(text: str) -> str:
    """The text as a person reads it, so that it can be searched: "06\\xa039" in an error message is
    "06 39", accents are part of their letter, digits are 0 to 9 and invisible characters are gone."""
    text = _INVISIBLE.sub("", _ESCAPED.sub(_unescape, text))
    text = unicodedata.normalize("NFC", text)
    return re.sub(r"\d", lambda m: str(unicodedata.decimal(m[0])), text)


def _visit_text(text: str, visit: Callable[[str], str]) -> str:
    clean = readable(text)
    masked = visit(clean)
    return text if masked == clean else masked


def _visit_number(value: float, visit: Callable[[str], str]) -> float | str:
    """33639985678 is a phone number, and so is 639985678: a number can't start with 0."""
    if not (abs(value) >= LONG_NUMBER and value == value // 1):
        return value  # also inf and nan
    digits = str(int(value))
    for text in (digits, "0" + digits) if re.fullmatch(r"[67]\d{8}", digits) else (digits,):
        if (masked := visit(text)) != text:
            return masked
    return value


def _no_repeated_keys(pairs: list[tuple]) -> dict:
    if len({k for k, _ in pairs}) < len(pairs):
        raise ValueError("repeated key")  # json.loads would silently hide all but the last value
    return dict(pairs)


def through_json(value, visit: Callable[[str], str], record: Callable[[dict], dict[str, str]] | None = None):
    """Apply visit to the text of a value; JSON inside strings is opened, at any depth.

    record(object) may return its own text for some fields of a JSON object: "nom" says that the
    value is a name, which the value alone may not.

    Without this, "\\n06 39..." in a JSON string hides the number behind the letter n.
    """
    if isinstance(value, str):
        if value.lstrip()[:1] in ("{", "[", '"'):
            try:
                parsed = json.loads(value, object_pairs_hook=_no_repeated_keys)
                masked = through_json(parsed, visit, record)
                return value if masked == parsed else json.dumps(masked, ensure_ascii=False)
            except (ValueError, RecursionError):
                pass  # not JSON, or not JSON that can be opened: read it as text
        return _visit_text(value, visit)
    if isinstance(value, dict):
        done = record(value) if record else {}
        return {_visit_text(k, visit): done[k] if k in done else through_json(v, visit, record) for k, v in value.items()}
    if isinstance(value, list):
        return [through_json(v, visit, record) for v in value]
    if isinstance(value, int | float) and not isinstance(value, bool):
        return _visit_number(value, visit)
    return value


def _encodable(text: str) -> str:
    """Half an emoji (a lone surrogate) can't be sent, and must not cost the whole trace."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _visit_value(value, visit, record=None) -> None:
    """One OTLP AnyValue, in place."""
    kind = value.WhichOneof("value")
    if kind == "string_value":
        value.string_value = _encodable(through_json(value.string_value, visit, record))
    elif kind in ("int_value", "double_value"):
        masked = _visit_number(getattr(value, kind), visit)
        if isinstance(masked, str):
            value.string_value = masked
    elif kind == "array_value":
        for v in value.array_value.values:
            _visit_value(v, visit, record)
    elif kind == "kvlist_value":
        for kv in value.kvlist_value.values:
            kv.key = _visit_text(kv.key, visit)
            _visit_value(kv.value, visit, record)
    elif kind == "bytes_value":
        value.string_value = "<BYTES>"  # can't be read, so can't be checked


def visit_strings(resource_spans, visit: Callable[[str], str], record: Callable | None = None) -> None:
    """Every string of a ResourceSpans, in place. No list of sensitive attributes: all of them."""
    owners = [resource_spans.resource]
    for scope_spans in resource_spans.scope_spans:
        owners.append(scope_spans.scope)
        for span in scope_spans.spans:
            span.name = _visit_text(span.name, visit)
            span.trace_state = _visit_text(span.trace_state, visit)
            span.status.message = _encodable(through_json(span.status.message, visit, record))
            for event in span.events:
                event.name = _visit_text(event.name, visit)
            for link in span.links:
                link.trace_state = _visit_text(link.trace_state, visit)
            owners += [span, *span.events, *span.links]
    for owner in owners:
        for attribute in owner.attributes:
            attribute.key = _visit_text(attribute.key, visit)
            _visit_value(attribute.value, visit, record)


# --- holding traces -------------------------------------------------------------------------


@dataclass
class HeldTrace:
    first_seen: float
    last_seen: float
    ended: bool = False
    parts: list = field(default_factory=list)  # one ResourceSpans per span


class TraceMasker:
    def __init__(
        self,
        send: Callable[[ExportTraceServiceRequest], bool | None],  # False when Langfuse didn't take it
        load_detector: Callable[[], Callable],
        quiet_s: float = 8.0,
        max_wait_s: float = 180.0,  # above the adapter's 120 s timeout on C1
        keep_tags_s: float = 600.0,
        max_spans: int = 20_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.send, self.load_detector, self.clock = send, load_detector, clock
        self.quiet_s, self.max_wait_s, self.keep_tags_s, self.max_spans = quiet_s, max_wait_s, keep_tags_s, max_spans
        self._detect: Callable | None = None
        self._held: dict[bytes, HeldTrace] = {}
        self._held_spans = self._refused_spans = 0
        self._books: dict[bytes, tuple[TagBook, float]] = {}
        self._lock = threading.Lock()  # _held
        self._work = threading.Lock()  # masking and sending, one trace at a time
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def add(self, request: ExportTraceServiceRequest) -> None:
        request.DiscardUnknownFields()  # nothing goes out that visit_strings doesn't know about
        now = self.clock()
        with self._lock:
            for rs in request.resource_spans:
                for ss in rs.scope_spans:
                    for span in ss.spans:
                        # Past max_spans old traces leave early; if Langfuse is down they can't, and
                        # memory must not grow without end.
                        if self._held_spans >= 2 * self.max_spans:
                            self._refused_spans += 1
                            continue
                        self._held_spans += 1
                        part = type(rs)(resource=rs.resource, schema_url=rs.schema_url)
                        scope = part.scope_spans.add(scope=ss.scope, schema_url=ss.schema_url)
                        scope.spans.add().CopyFrom(span)
                        held = self._held.setdefault(span.trace_id, HeldTrace(now, now))
                        held.last_seen = now
                        # The adapter's own span closes last, even when a caller sent a traceparent.
                        # Late spans of a trace that already left don't wait for a root either.
                        held.ended |= (
                            not span.parent_span_id or ss.scope.name == "adapter" or span.trace_id in self._books
                        )
                        held.parts.append(part)

    def flush_ready(self) -> None:
        now = self.clock()
        with self._lock:
            ready = [
                trace_id
                for trace_id, t in self._held.items()
                if (t.ended and now - t.last_seen >= self.quiet_s) or now - t.last_seen >= self.max_wait_s
            ]
            left = sum(len(t.parts) for i, t in self._held.items() if i not in ready)
            for trace_id, t in sorted(self._held.items(), key=lambda kv: kv[1].first_seen):
                if left <= self.max_spans:
                    break
                if trace_id not in ready:
                    ready.append(trace_id)
                    left -= len(t.parts)
            refused, self._refused_spans = self._refused_spans, 0
        if refused:
            logger.warning("too many spans waiting, %d spans were dropped", refused)
        self._flush(ready)
        with self._work:
            self._books = {i: (b, until) for i, (b, until) in self._books.items() if until > now}

    def flush_all(self, stop_on_failure: bool = False) -> None:
        with self._lock:
            ready = list(self._held)
        self._flush(ready, stop_on_failure)

    def _flush(self, trace_ids: list[bytes], stop_on_failure: bool = False) -> None:
        for trace_id in trace_ids:
            with self._work:
                with self._lock:
                    held = self._held.pop(trace_id, None)
                    self._held_spans -= len(held.parts) if held else 0
                if held and self.send(self._mask(trace_id, held.parts)) is False and stop_on_failure:
                    return

    def _mask(self, trace_id: bytes, parts: list) -> ExportTraceServiceRequest:
        parts.sort(key=lambda p: p.scope_spans[0].spans[0].start_time_unix_nano)  # so the first is 1
        try:
            self._load()
            book = self._books[trace_id][0] if trace_id in self._books else TagBook(self._detect)
            for part in parts:
                visit_strings(part, book.learn_text, book.learn_record)
            for part in parts:
                visit_strings(part, book.render, book.render_record)
            book.forget_texts()
            self._books[trace_id] = (book, self.clock() + self.keep_tags_s)
        except (Exception, SystemExit) as ex:  # noqa: BLE001 - raw text must not go out, whatever failed
            # (spaCy calls sys.exit when it can't download a missing model)
            # The exception's message may quote the text, so only its type is logged.
            logger.error("masking failed for trace %s (%s); its text was dropped", trace_id.hex(), type(ex).__name__)
            for part in parts:
                _drop_text(part)
        return ExportTraceServiceRequest(resource_spans=parts)

    def _load(self) -> None:
        if self._detect is None:
            self._detect = self.load_detector()

    # background thread

    def start(self) -> TraceMasker:
        self._thread = threading.Thread(target=self._run, name="trace-masking", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            with self._work:
                self._load()  # now, so that stopping soon after a request doesn't have to wait for it
        except (Exception, SystemExit) as ex:  # noqa: BLE001 - tried again with the first trace
            logger.error("loading the language models failed (%s)", type(ex).__name__)
        while not self._stop.wait(1.0):
            try:
                self.flush_ready()
            except Exception as ex:  # noqa: BLE001 - one bad trace must not stop the others
                logger.error("sending traces failed (%s)", type(ex).__name__)

    def close(self) -> None:
        self._stop.set()
        self.flush_all(stop_on_failure=True)  # don't hold up the shutdown when Langfuse is down


def _drop_text(part) -> None:
    """Replace every string without reading it (used when reading it is what failed)."""

    def drop(value) -> None:
        value.string_value = FAILED

    owners = [part.resource, *(ss.scope for ss in part.scope_spans)]
    for ss in part.scope_spans:
        for span in ss.spans:
            span.name, span.trace_state, span.status.message = FAILED, "", FAILED
            for event in span.events:
                event.name = FAILED
            for link in span.links:
                link.trace_state = ""
            owners += [span, *span.events, *span.links]
    for owner in owners:
        for attribute in owner.attributes:
            drop(attribute.value)


# --- in and out -----------------------------------------------------------------------------


class MaskingExporter(SpanExporter):
    """The adapter's own spans take the same road as C1's."""

    def __init__(self, masker: TraceMasker) -> None:
        self.masker = masker

    def export(self, spans) -> SpanExportResult:
        self.masker.add(encode_spans(spans))
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        self.masker.close()


class Sender:
    """POSTs masked traces to Langfuse's OTLP endpoint."""

    def __init__(
        self,
        endpoint: str,
        headers: Mapping[str, str],
        transport: httpx.BaseTransport | None = None,
        waits: tuple[float, ...] = (1, 4),
    ) -> None:
        self.endpoint, self.waits = endpoint, waits
        self.http = httpx.Client(
            headers={**headers, "Content-Type": "application/x-protobuf"}, transport=transport, timeout=10
        )

    def __call__(self, request: ExportTraceServiceRequest) -> bool:
        body, problem = request.SerializeToString(), ""
        for wait in (*self.waits, None):
            try:
                resp = self.http.post(self.endpoint, content=body)
                if resp.is_success:
                    return True
                problem = str(resp.status_code)
                if resp.status_code < 500 and resp.status_code != 429:
                    break
            except httpx.HTTPError as err:
                problem = type(err).__name__
            if wait is not None:
                time.sleep(wait)
        logger.warning("Langfuse did not take a trace (%s); it is lost", problem)
        return False


def parse(body: bytes) -> ExportTraceServiceRequest | None:
    try:
        return ExportTraceServiceRequest.FromString(body)
    except DecodeError:
        return None


def _load_detector() -> Callable:
    from guardrails.output_rails import PresidioMasker

    masker = PresidioMasker()  # not shared with the answer rail: spaCy pipelines aren't thread-safe
    return lambda text: masker.analyze(text, "fr")


def from_env() -> TraceMasker | None:
    """The running masker, or None when tracing is off (no endpoint set)."""
    endpoint = os.environ.get(tracing.ENDPOINT_VAR)
    if not endpoint:
        return None
    headers = parse_env_headers(os.environ.get(tracing.HEADERS_VAR, ""), liberal=True)
    return TraceMasker(Sender(endpoint, headers), _load_detector).start()
