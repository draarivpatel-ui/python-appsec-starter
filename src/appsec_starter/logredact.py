"""One-line structured logging helpers with log-injection and secret redaction."""

from __future__ import annotations

import json
import math
import re
import unicodedata
from typing import Iterable, Mapping, Tuple

# The lookbehind gives each run of address characters one start, so matching stays linear.
# The "+" after the group takes addresses that are glued together.
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)+")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}\b")
# After a name: an optional (escaped) closing quote, as in JSON or a Python dict, then ":" or "=".
_SEPARATOR = r"\\*[\"']?\s*[:=]\s*"
_COOKIE_RE = re.compile(r"(?i)(?:set-)?cookie" + _SEPARATOR + r"[^\s;]+(?:;\s*[^\s;]+)*")
# A quoted value as a whole. The first form is a quote that is itself escaped, as in JSON inside JSON.
_QUOTED = r"""(?:\\+"[^"]*"?|"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?)"""
# RFC 9110 section 11.4: credentials are a scheme, then one token or a list of name=value pairs.
_AUTH_PARAM = r"[^\s,;\"'=]+[ \t]*=[ \t]*(?:" + _QUOTED + r"|[^\s,]*)"
_AUTHORIZATION_RE = re.compile(
    r"(?is)(authorization)" + _SEPARATOR + r"\[?\\*[\"']?[a-z][\w.~+-]*[ \t]+"
    r"(?:" + _AUTH_PARAM + r"(?:[ \t]*,[ \t]*" + _AUTH_PARAM + r")*|[^\s,;]+)"
)
_KEY_VALUE_SECRET_RE = re.compile(
    r"(?is)(passw(?:or)?d\d?|passphrase|secret|token|(?:api|access|private|secret)[_-]?key|sess(?:ion)?[_-]?id"
    r"|authorization)\b" + _SEPARATOR + r"(?:[bu]?" + _QUOTED + r"[^\s,;}\])\"']*|[^\s,;]+)"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(authorization|cookie|password|passwd|passphrase|secret|token|(?:api|access|private)[_-]?key|sess(?:ion|id))"
)


def _escape_controls(text: str) -> str:
    output = []
    for ch in text:
        codepoint = ord(ch)
        if ch == "\n":
            output.append("\\n")
        elif ch == "\r":
            output.append("\\r")
        elif ch == "\t":
            output.append("\\t")
        elif codepoint < 0x20 or 0x7F <= codepoint < 0xA0:
            output.append("\\x{:02x}".format(codepoint))
        elif unicodedata.category(ch) in {"Cf", "Cs", "Zl", "Zp"}:
            output.append(("\\u{:04x}" if codepoint <= 0xFFFF else "\\U{:08x}").format(codepoint))
        else:
            output.append(ch)
    return "".join(output)


def _secret_values(secrets: Iterable[str]) -> Tuple[str, ...]:
    """Usable secrets, longest first so that no secret is cut by a shorter one inside it."""

    values = (secrets,) if isinstance(secrets, str) else tuple(secrets)
    return tuple(sorted((s for s in values if isinstance(s, str) and len(s) >= 8), key=len, reverse=True))


def _replace_secrets(text: str, secrets: Iterable[str]) -> str:
    for secret in _secret_values(secrets):
        text = text.replace(secret, "<redacted-secret>")
    return text


def redact_log_text(text: str, secrets: Iterable[str] = (), max_length: int = 2048) -> str:
    """Redact common secrets and force text onto one terminal-safe line."""

    if not isinstance(text, str):
        text = str(text)
    if max_length < 64 or max_length > 65536:
        raise ValueError("max_length is outside the supported range")
    redacted = _replace_secrets(text, secrets)
    redacted = _EMAIL_RE.sub("<redacted-email>", redacted)
    redacted = _BEARER_RE.sub("<redacted-bearer>", redacted)
    redacted = _COOKIE_RE.sub("<redacted-cookie>", redacted)
    redacted = _AUTHORIZATION_RE.sub(lambda match: match.group(1) + "=<redacted>", redacted)
    redacted = _KEY_VALUE_SECRET_RE.sub(lambda match: match.group(1) + "=<redacted>", redacted)
    escaped = _escape_controls(redacted)
    if len(escaped) > max_length:
        escaped = escaped[:max_length - 15] + "<truncated>"
    return escaped


def redact_log_value(value, secrets: Iterable[str] = (), depth: int = 0):
    """Recursively redact a small JSON-compatible logging value."""

    if depth > 8:
        return "<max-depth>"
    secrets = _secret_values(secrets)
    if isinstance(value, str):
        return redact_log_text(value, secrets=secrets)
    if isinstance(value, Mapping):
        output = {}
        for key, child in value.items():
            key_text = _escape_controls(_replace_secrets(str(key), secrets))
            if _SENSITIVE_KEY_RE.search(key_text):
                output[key_text] = "<redacted>"
            else:
                output[key_text] = redact_log_value(child, secrets=secrets, depth=depth + 1)
        return output
    if isinstance(value, (list, tuple)):
        return [redact_log_value(child, secrets=secrets, depth=depth + 1) for child in list(value)[:100]]
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)  # NaN and Infinity are not JSON
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_log_text(str(value), secrets=secrets)


def safe_log_json(event: str, fields: Mapping[str, object] = None, secrets: Iterable[str] = ()) -> str:
    """Return one canonical JSON log line with no embedded newline."""

    if not isinstance(event, str) or not event or len(event) > 128:
        raise ValueError("event name is invalid")
    secrets = _secret_values(secrets)
    payload = redact_log_value(dict(fields), secrets=secrets) if fields else {}
    payload["event"] = redact_log_text(event, secrets=secrets, max_length=128)
    line = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return line.replace("\n", "\\n").replace("\r", "\\r")
