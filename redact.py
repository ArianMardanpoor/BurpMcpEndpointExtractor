"""Secret redaction for history data destined for disk.

Two layers
----------
1. ``redact_text`` works on raw HTTP text (request/response blobs): it masks
   the *values* of anything that looks like a credential while keeping header
   names and structure, so the output stays diffable and reviewable.
2. ``redact_headers`` / ``redact_query_values`` work on already-parsed
   structures: they replace sensitive values with ``[REDACTED]#n``
   placeholders and return the mapping ``{placeholder: original}`` so
   ``raw_cache/`` can store the originals in one clearly-named place.

What counts as sensitive:
* header/cookie/parameter *names* matching auth-like words
  (authorization, cookies named session/token/auth/sid/jwt/secret...)
* ``Authorization`` / ``Cookie`` / ``Set-Cookie`` headers of any shape
* OAuth-ish parameters (code, state, access_token, id_token, client_secret...)
* JWTs (three base64url segments starting ``eyJ``)
* long high-entropy strings (>= 24 chars base64 / >= 32 hex) in auth-related
  fields

Only *names* are ever persisted in the main outputs; raw values survive
solely in ``raw_cache/`` which the CLI marks with a warning plus a generated
``.gitignore``.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

# --- name patterns -----------------------------------------------------------

# Header / parameter / cookie names that indicate a secret by themselves.
SECRET_NAME_RE = re.compile(
    r"(?i)(?:^|[^a-z])("
    r"authorization|"
    r"session|sess|"
    r"token|"
    r"passwd|password|pwd|"
    r"secret|"
    r"api[-_]?key|apikey|"
    r"private[-_]?key|"
    r"client[-_]?secret|"
    r"access[-_]?token|refresh[-_]?token|id[-_]?token|"
    r"bearer|"
    r"jwt|"
    r"signature|"
    r"csrf|xsrf|"
    r"otp|one[-_]?time[-_]?code|mfa|"
    r"credentials?|"
    r"sid\b|jsessionid|phpsessid|"
    r"pass[-_]?phrase"
    r")(?:[^a-z]|$)"
)

# Parameter names that are sensitive specifically as auth/OAuth flow values.
OAUTH_PARAM_RE = re.compile(
    r"(?i)^(code|state|access_token|refresh_token|id_token|client_secret|"
    r"token|assertion|session_state|nonce|password|passwd|secret|"
    r"authorization[^a-z].*|auth[^a-z].*)$"
)

# Header names whose whole value must always be masked.
WHOLE_HEADER_RE = re.compile(r"(?i)^(authorization|proxy-authorization|cookie|set-cookie)$")

# --- value patterns (checked against the *value*) -----------------------------

# JWT: two/three base64url segments, first starts with eyJ.
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")

# Long run of base64/hex - only flagged inside auth-related fields (see below).
LONG_B64HEX_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}")
LONG_HEX_RE = re.compile(r"(?i)\b[0-9a-f]{32,}\b")

AUTHY_FIELD_RE = re.compile(
    r"(?i)(auth|token|session|secret|credential|jwt|bearer|password|sig|key)"
)

# Names that make a value sensitive with no further checks.
STRONG_NAME_RE = re.compile(
    r"(?i)(authorization|bearer|jwt|password|passwd|client_secret|"
    r"access_token|refresh_token|id_token|api[_-]?key|private[_-]?key|secret)"
)


def _value_is_sensitive(value: str) -> bool:
    """A secret *name* is not always enough: short numeric values such as
    ``state=1`` are noise. Treat the value as sensitive when it is non-trivial
    (len >= 8), high-entropy-looking, or the name is a strong indicator."""
    if len(value) >= 8:
        return True
    if LONG_B64HEX_RE.fullmatch(value.strip()) or LONG_HEX_RE.search(value):
        return True
    return False


def looks_like_secret_value(name: str, value: str) -> bool:
    """True when this name/value pair should be masked regardless of caller.

    Used for parsed headers/params/cookies where we know both parts.
    """
    if not value:
        return False
    if JWT_RE.search(value):
        return True
    lname = name.lower().strip()
    if WHOLE_HEADER_RE.match(lname):
        return True  # cookie / authorization style headers: mask whole value
    if OAUTH_PARAM_RE.match(lname):
        return True
    if STRONG_NAME_RE.search(name):
        return True
    if SECRET_NAME_RE.search(name) and _value_is_sensitive(value):
        return True
    return False


# --- text-level redaction (raw HTTP blobs) ------------------------------------

#: Sensitive header names whose values get masked in raw text form.
_TEXT_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-session-token",
    "x-csrf-token",
    "x-csrf",
    "x-xsrf-token",
    "api-key",
    "x-secret",
    "x-access-token",
}

#: Headers whose values may embed tokens (Location, Referer) - token-level only.
_TOKEN_ONLY_HEADERS = {"location", "referer"}

#: ``METHOD target HTTP/x.y`` request line.
_REQUEST_LINE_RE = re.compile(r"^([A-Za-z]+)[ \t]+(\S+)(?:[ \t]+(HTTP/[12](?:\.\d)?))?$")


def redact_text(text: str) -> str:
    """Redact a raw HTTP request/response string.

    * masks values of sensitive headers (keeps header names and, for Cookie
      headers, keeps cookie *names* with masked values)
    * masks form fields and JSON string values whose *keys* look auth-like
    * masks auth-like query parameter values in request lines
    * masks bare JWTs and long hex blobs anywhere (URLs, bodies, headers)
    """
    if not text:
        return text
    lines: list[str] = []
    in_body = not _looks_like_start_line(text.splitlines()[0] if text.splitlines() else "")
    for line in text.splitlines(keepends=True):
        if not in_body:
            if not line.strip():
                in_body = True
                lines.append(line)
                continue
            if _is_body_line(line, lines):
                # header block ended without a blank line (truncated or
                # body-only blob): everything from here on is body
                in_body = True
                lines.append(_redact_body_line(line))
                continue
            lines.append(_redact_header_or_request_line(line))
        else:
            lines.append(_redact_body_line(line))
    return "".join(lines)


def _looks_like_start_line(first: str) -> bool:
    """True when the first line is a request line, status line or header.

    Body-only blobs (e.g. a urlencoded form passed to redact_text by the
    report writer) start with none of those - treat them as body from line 1.
    """
    s = (first or "").strip()
    if not s:
        return False
    if _REQUEST_LINE_RE.match(s):
        return True
    if re.match(r"^HTTP/[12](?:\.\d)?[ \t]+\d{3}", s):
        return True
    if re.match(r"^[A-Za-z0-9-]+[ \t]*:", s):
        return True
    return False


def _is_body_line(line: str, seen: list[str]) -> bool:
    """True when a line inside the header block is actually body content.

    A header line is ``Name: value``; a request/status line starts with a
    method or ``HTTP/``. Anything else (e.g. ``username=admin&...`` or JSON)
    after at least one valid header line means the blank line was lost -
    Burp's 5,000-char truncation can cut exactly there.
    """
    if not seen:
        return False  # first line is always the request/status line
    s = line.strip()
    if not s:
        return True
    if re.match(r"^[A-Za-z0-9-]+[ \t]*:", s):
        return False
    if s.startswith(("HTTP/", "{", "[", "<")):
        return True
    # urlencoded form or continuation garbage: not a header
    return not _REQUEST_LINE_RE.match(s) and not re.match(r"^HTTP/", s)


def _line_eol(line: str) -> str:
    return line[len(line.rstrip("\r\n")):]


def _redact_header_or_request_line(line: str) -> str:
    eol = _line_eol(line)
    body = line[: len(line) - len(eol)]

    m = _REQUEST_LINE_RE.match(body)
    if m:  # request line: METHOD target HTTP/x.y - mask secret query values
        target = redact_url_query(m.group(2))
        sep = " " if m.group(3) else ""
        return f"{m.group(1)} {target}{sep}{m.group(3) or ''}{eol}".rstrip() + (eol or "\n")

    if re.match(r"^HTTP/[12](?:\.\d)?[ \t]+\d{3}", body):
        return line  # status line, nothing sensitive

    m = re.match(r"^([A-Za-z0-9-]+)[ \t]*:[ \t]*(.*)$", body)
    if m:
        name, value = m.group(1), m.group(2)
        lname = name.lower()
        if lname in _TOKEN_ONLY_HEADERS:
            return f"{name}: {_mask_authish_tokens(value)}{eol}"
        if _header_is_sensitive(lname):
            if lname in ("cookie", "set-cookie"):
                new_value = _mask_cookie_values(value)
            else:
                new_value = REDACTED
            return f"{name}: {new_value}{eol}"
        if SECRET_NAME_RE.search(name) and AUTHY_FIELD_RE.search(name):
            return f"{name}: {REDACTED}{eol}"
        return line
    return line


def _header_is_sensitive(lname: str) -> bool:
    if lname in _TEXT_HEADER_NAMES:
        return True
    if WHOLE_HEADER_RE.match(lname):
        return True
    return False


def _mask_cookie_headers_value(value: str) -> str:
    """Keep cookie *names*, mask their values (names are the useful signal)."""
    parts = value.split(";")
    out: list[str] = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            cname, _cval = part.split("=", 1)
            out.append(f"{cname.strip()}={REDACTED}")
        else:
            out.append(f"{part}={REDACTED}")  # bare session-id cookie
    return "; ".join(out) if out else REDACTED


# alias used by redact_text call site (kept for readability)
_mask_cookie_values = _mask_cookie_headers_value


def _redact_body_line(line: str) -> str:
    # form fields: name=value&name2=value2
    def form_repl(m: re.Match) -> str:
        key, val = m.group("key"), m.group("val")
        if OAUTH_PARAM_RE.match(key.lower()) or SECRET_NAME_RE.search(key):
            if _value_is_sensitive(val) or STRONG_NAME_RE.search(key):
                return f"{key}={REDACTED}"
        return m.group(0)

    line = re.sub(r"(?P<key>[A-Za-z0-9_.%-]+)=(?P<val>[^&\s]+)", form_repl, line)

    # JSON string values for auth-ish keys: "key": "value"
    def json_repl(m: re.Match) -> str:
        key = m.group("key")
        val = m.group("val")
        if SECRET_NAME_RE.search(key) or OAUTH_PARAM_RE.match(key.lower().strip('"')):
            if _value_is_sensitive(val.strip('"')) or STRONG_NAME_RE.search(key):
                return f'{key}{m.group("pre")}"{REDACTED}"'
        return m.group(0)

    line = re.sub(
        r'(?P<key>"(?:[^"\\]|\\.)*")(?P<pre>\s*:\s*)(?P<val>"(?:[^"\\]|\\.)*")',
        json_repl,
        line,
    )

    line = _mask_authish_tokens(line)
    return line


def _mask_authish_tokens(segment: str) -> str:
    """Mask bare JWTs and long hex blobs anywhere in a string."""
    segment = JWT_RE.sub(REDACTED, segment)
    segment = LONG_HEX_RE.sub(REDACTED, segment)
    return segment


def redact_url_query(target: str) -> str:
    """Mask the *values* of auth-like query parameters in a URL/request target.

    Names are kept (useful signal); values become ``[REDACTED]`` when the
    parameter name matches OAuth/secret patterns. Runs before token-level
    masking so param-shaped secrets are covered even when not JWT/hex.
    """
    qpos = target.find("?")
    if qpos < 0:
        return _mask_authish_tokens(target)
    base, query = target[:qpos], target[qpos + 1:]
    kept: list[str] = []
    for part in query.split("&"):
        if "=" in part:
            name, val = part.split("=", 1)
            if OAUTH_PARAM_RE.match(name.lower()) or SECRET_NAME_RE.search(name):
                kept.append(f"{name}={REDACTED}")
                continue
        kept.append(part)
    return _mask_authish_tokens(base) + "?" + "&".join(kept)


# --- structured redaction (parsed headers / params) ---------------------------

def redact_headers(
    headers: dict[str, str],
) -> tuple[dict[str, str], dict[str, str]]:
    """Return ``(redacted_headers, {placeholder: original})``.

    Sensitive values are replaced by ``[REDACTED]#n`` placeholders; the
    mapping records what each placeholder stood for (for ``raw_cache/`` only).
    """
    out: dict[str, str] = {}
    mapping: dict[str, str] = {}
    counter = 0
    for name, value in headers.items():
        if looks_like_secret_value(name, value):
            counter += 1
            ph = f"{REDACTED}#{counter}"
            out[name] = ph
            mapping[ph] = value
        else:
            out[name] = value
    return out, mapping


def redact_query_values(
    params: dict[str, list[str]],
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Same contract as ``redact_headers`` but for query parameter values."""
    out: dict[str, list[str]] = {}
    mapping: dict[str, str] = {}
    counter = 0
    for name, values in params.items():
        masked: list[str] = []
        for v in values:
            if looks_like_secret_value(name, v):
                counter += 1
                ph = f"{REDACTED}#{counter}"
                masked.append(ph)
                mapping[ph] = v
            else:
                masked.append(v)
        out[name] = masked
    return out, mapping
