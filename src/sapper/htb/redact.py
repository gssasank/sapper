"""One redaction function for every sink: the HTB token, flag values and signed download URLs.

A ``Redactor`` holds the secrets; ``redact(text)`` replaces each (and its JSON-escaped and URL-encoded forms) by
``[redacted]``. ``install(redactor)`` makes logging and uncaught-exception output go through every installed redactor:
a ``RedactFilter`` on the root logger and the MCP SDK's loggers (``mcp``, ``httpx2`` and the session logger, which
``mcp/client/session.py`` names ``client``), a log-record factory (a filter on a parent logger does not see records of
its child loggers, such as ``mcp.client.streamable_http``, so the factory redacts every record when it is made), and
``sys.excepthook`` / ``threading.excepthook`` printing redacted tracebacks. Log records also lose every URL query
string (a signed link can be logged by the SDK before Sapper has seen it), and the ``mcp`` and ``client`` loggers are
held at INFO or above: their DEBUG lines carry whole messages.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
import traceback
import urllib.parse
import weakref

CAP = 300
MASK = "[redacted]"
MIN_SECRET = 4  # shorter strings would mangle ordinary text; flags and tokens are longer
SDK_LOGGERS = ("mcp", "httpx2", "client")
_URL_QUERY = re.compile(r"(https?://[^\s?#\"'<>]+)\?[^\s\"'<>]*")

_active: weakref.WeakSet[Redactor] = weakref.WeakSet()
_installed = threading.Lock()
_factory_installed = False


def cap(text: str, limit: int = CAP) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class Redactor:
    def __init__(self, secrets=()):
        self._lock = threading.Lock()
        self._forms: list[str] = []
        for secret in secrets:
            self.add(secret)

    def __repr__(self) -> str:
        return f"<Redactor {len(self._forms)} forms>"

    def add(self, secret) -> None:
        """Remember a secret (str); its JSON-escaped and URL-encoded spellings are covered too."""
        if secret is None:
            return
        secret = str(secret)
        forms = {secret, secret.strip()}
        if "?" in secret and "://" in secret:  # a signed URL: its query (the signature) alone is secret too
            forms.add(urllib.parse.urlsplit(secret).query)
        for form in list(forms):
            forms.add(json.dumps(form)[1:-1])
            forms.add(urllib.parse.quote(form, safe=""))
            forms.add(urllib.parse.quote_plus(form, safe=""))
        with self._lock:
            known = set(self._forms)
            self._forms.extend(f for f in forms if len(f) >= MIN_SECRET and f not in known)
            self._forms.sort(key=len, reverse=True)  # longest first, so a form inside another is not left half done

    def redact(self, text) -> str:
        text = "" if text is None else str(text)
        with self._lock:
            forms = list(self._forms)
        for form in forms:
            if form in text:
                text = text.replace(form, MASK)
        return text

    def capped(self, text, limit: int = CAP) -> str:
        """Redacted, then cut to ``limit`` characters (redacting first, so a cut never leaves half a secret)."""
        return cap(self.redact(text), limit)

    def redact_obj(self, obj):
        """The same structure with every string (keys included) redacted."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, dict):
            return {self.redact(k) if isinstance(k, str) else k: self.redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.redact_obj(v) for v in obj]
        return obj


def redact_all(text) -> str:
    """``text`` through every installed redactor."""
    text = "" if text is None else str(text)
    for redactor in list(_active):
        text = redactor.redact(text)
    return text


def strip_queries(text: str) -> str:
    """``text`` with the query string of every http(s) URL replaced by ``[redacted]`` (signatures live there)."""
    return _URL_QUERY.sub(lambda m: m.group(1) + "?" + MASK, text)


def strip_url_queries(obj):
    """The same structure with ``strip_queries`` applied to every string (keys included)."""
    if isinstance(obj, str):
        return strip_queries(obj)
    if isinstance(obj, dict):
        return {strip_url_queries(k) if isinstance(k, str) else k: strip_url_queries(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [strip_url_queries(v) for v in obj]
    return obj


def _log_text(text) -> str:
    return strip_queries(redact_all(text))


def _clean_record(record: logging.LogRecord) -> None:
    if getattr(record, "_sapper_redacted", False):
        return
    try:
        message = record.getMessage()
    except Exception:  # a bad format string: keep its parts as text
        message = f"{record.msg} {record.args}"
    cleaned = _log_text(message)
    if cleaned != message:  # untouched records keep their arguments (some formatters unpack them)
        record.msg, record.args = cleaned, ()
    if record.exc_info:
        record.exc_text = _log_text("".join(traceback.format_exception(*record.exc_info)).rstrip("\n"))
        record.exc_info = None  # no handler may format the raw exception again
    elif record.exc_text:
        record.exc_text = _log_text(record.exc_text)
    if record.stack_info:
        record.stack_info = _log_text(record.stack_info)
    record._sapper_redacted = True


class RedactFilter(logging.Filter):
    """Redacts a record in place (message, arguments, traceback) and lets it through."""

    def filter(self, record: logging.LogRecord) -> bool:
        _clean_record(record)
        return True


FILTER = RedactFilter()


def _excepthook(exc_type, exc, tb) -> None:
    sys.stderr.write(redact_all("".join(traceback.format_exception(exc_type, exc, tb))))


def _thread_excepthook(args) -> None:
    if args.exc_type is SystemExit:
        return
    name = args.thread.name if args.thread is not None else "?"
    sys.stderr.write(f"Exception in thread {name}:\n")
    _excepthook(args.exc_type, args.exc_value, args.exc_traceback)


def install(redactor: Redactor) -> None:
    """Route logs and uncaught exceptions through ``redactor`` (and every other installed one)."""
    global _factory_installed
    _active.add(redactor)
    with _installed:
        names = ["", *SDK_LOGGERS]
        names += [n for n in list(logging.root.manager.loggerDict) if n.split(".")[0] in SDK_LOGGERS]
        for name in names:
            logger = logging.getLogger(name)
            if FILTER not in logger.filters:
                logger.addFilter(FILTER)
        for name in ("mcp", "client"):
            logger = logging.getLogger(name)
            if logger.level < logging.INFO:
                logger.setLevel(logging.INFO)
        if not _factory_installed:
            previous = logging.getLogRecordFactory()

            def factory(*args, **kwargs):
                record = previous(*args, **kwargs)
                _clean_record(record)
                return record

            logging.setLogRecordFactory(factory)
            _factory_installed = True
        sys.excepthook = _excepthook
        threading.excepthook = _thread_excepthook
