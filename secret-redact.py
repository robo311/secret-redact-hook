#!/usr/bin/env python3
"""Claude Code hook: keep secret values out of the model's context.

Pure pattern matching (no model, no network). One script, three jobs, picked
by the hook event:

PostToolUse (Read|Grep|Bash)
    Rewrites the tool output (`updatedToolOutput`) before Claude sees it:
    - keys named like *PASSWORD*, *PASS, *PRIVATE*  -> "<redacted>"
    - keys named like *KEY, *TOKEN, *SECRET*, ...   -> "<redacted:…last4>"
      (short values, < 12 chars, are fully masked)
    - value shapes anywhere: PEM private keys, JWTs, Bearer/Basic creds,
      user:pass@ in URLs, well-known token prefixes (ghp_, glpat-, AKIA, ...)
    - values already seen as secrets this session (stored as salted hashes,
      never plaintext) and values of secret keys in config files named in a
      Bash command (catches `yq`/`cut`/`awk` printing bare values, and base64
      of them).
    Fails CLOSED: if redaction crashes, the output is withheld.

PreToolUse (Edit|Write|MultiEdit|NotebookEdit|Bash)
    Denies writing (or matching on) a "<redacted" placeholder, so a real
    secret can never be overwritten by its placeholder.

PreToolUse (Bash) bypass gate
    An interpreter/encoder (python, node, php, base64, xxd, ...) run on a
    config file is denied ONCE with an explanation; the identical command
    retried in the same session is allowed. Output is still redacted.

This is a guard rail against accidents, not a security boundary: the tool
has already read the real file, and a determined command can transform
output into a shape no pattern recognises.

Tests: tests/test_secret_redact.py (next to this file). Install/uninstall: see README.md.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import shlex
import sys
import time
from pathlib import Path

PH = "<redacted"
MIN_PARTIAL_LEN = 12   # below this, even key/token values are fully masked
MIN_KNOWN_LEN = 6      # bare-value matching needs a value at least this long

# ---------------------------------------------------------------- key names
FULL_SEGS = {"password", "passwd", "pass", "pw", "passphrase", "private", "privatekey",
             "cookie", "cookies", "mnemonic"}
PARTIAL_SEGS = {
    "secret", "secrets", "token", "tokens", "key", "keys", "apikey", "apitoken",
    "credential", "credentials", "dsn", "salt", "accesskey", "secretkey",
    "authtoken", "accesstoken", "refreshtoken", "clientsecret", "webhooksecret",
    "auth", "signing", "hmac", "seed", "pin", "otp", "totp", "hotp",
}
SAFE_SEGS = {"public"}
EXCLUDED_KEYS = {"pwd", "oldpwd",   # shell working directory, not a password
                 "key", "keys"}     # bare `key:` is an identifier in code (Vue/TS column defs);
                                    # real keys under it are still caught by value shape


def classify_key(key: str):
    """'full', 'partial' or None for a config key name."""
    if key.lower() in EXCLUDED_KEYS:
        return None
    segs = [s for s in re.split(r"[^a-z0-9]+",
                                re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()) if s]
    if any(s in SAFE_SEGS for s in segs):
        return None
    if any(s in FULL_SEGS or s.endswith("password") for s in segs):
        return "full"
    if any(s in PARTIAL_SEGS or s.endswith(("apikey", "secret", "token")) for s in segs):
        return "partial"
    return None


def placeholder(value: str, kind: str) -> str:
    if kind == "partial" and len(value) >= MIN_PARTIAL_LEN:
        return f"{PH}:…{value[-4:]}>"
    return f"{PH}>"


# ------------------------------------------------------------------- values
LITERALS = {"null", "~", "true", "false", "none", "yes", "no", "on", "off"}
TYPE_WORDS = {"string", "str", "number", "int", "integer", "bool", "boolean", "any",
              "unknown", "undefined", "object", "float", "bytes", "secretstr"}
CODE_PATH_RE = re.compile(r"(?:process|os|env|config|settings|this|self|window|import)\.[\w.]+")
FILE_PATH_RE = re.compile(r"(?:/|\./|\.\./|~/)[\w./@+-]+")


def is_reference(v: str) -> bool:
    """Values that are not secrets themselves: empty, literals, refs, templates, paths."""
    s = v.strip()
    return (not s or s.lower() in LITERALS or s.startswith((PH, "!", "ENC[", "vault:", "ref+"))
            or "${" in s or "%env(" in s or "{{" in s or s.startswith("$")
            or bool(FILE_PATH_RE.fullmatch(s)))


def looks_like_credential(v: str) -> bool:
    """For key/token/secret keys: random-looking values only, not code identifiers.
    (Password-type keys skip this check and are always masked.)"""
    return not (len(v) < 6 or any(c.isspace() for c in v)
                or re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", v)        # plain URL (creds/webhooks
                                                                     # are caught by shape rules)
                or (re.fullmatch(r"[A-Z][A-Z0-9_]*", v)              # CONSTANT_NAME (base32
                    and ("_" in v or not re.search(r"\d", v)))       #  seeds have digits, no _)
                or re.fullmatch(r"[a-z][\w-]*(?:\.[\w-]+)+", v)      # i18n.dotted.key
                or re.fullmatch(r"[A-Za-z_.-]*(?::[A-Za-z_.-]*)+", v)  # cache:prefix:
                or re.fullmatch(r"[a-z]+(?:[-_][a-z]+)*_?", v)       # plain-words_
                or re.fullmatch(r"[a-z]+\d{0,2}(?:[-_][a-z]+\d{0,2})+", v))  # packing-report-v2


def should_mask(v: str, kind: str) -> bool:
    return not is_reference(v) and (kind == "full" or looks_like_credential(v))


def effective_kind(v: str, kind: str) -> str:
    """A `user:password` value (e.g. BASIC_AUTH) is a password: mask it fully."""
    return "full" if re.fullmatch(r"[^\s:/@]+:[^\s:/@]+", v) else kind


def looks_like_code(v: str) -> bool:
    """Unquoted values that are code, not config (identifiers, calls, types)."""
    return (any(c in v for c in "()[]{}$") or "->" in v or "::" in v
            or v.endswith((",", ";")) or v.lower() in TYPE_WORDS
            or bool(CODE_PATH_RE.fullmatch(v))
            or bool(re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", v)))   # obj.prop paths


# ----------------------------------------------------------------- patterns
# Prefixes before a `KEY: value` line: grep `file:12:` / `file-12-`, git hunk header `@@ ... @@ `.
GREP_PREFIX_RE = re.compile(r"^[^\s:]+[:-]\d+[:-]|^[^\s:]+:(?=\s)|^@@ [^@]*@@ ?")
LINE_KV_RE = re.compile(
    r"^(?P<lead>[+-]?\s*(?:-\s+)?(?:export\s+)?)"   # optional +/- from git diff output
    r"(?P<kq>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)(?P=kq)"
    r"(?P<sep>\s*:\s+|\s*:(?=[\"'])|\s*=(?!>)\s*)(?P<val>.*)$")
INLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_$:@.-])(?P<kq>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)(?P=kq)\]?"
    r"(?P<sep>\s*(?:=>|:|=)\s*)(?P<q>[\"'])(?P<inner>(?:\\.|(?!(?P=q)).)*)(?P=q)")
QUOTED_RE = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:''|[^'])*'")
BLOCK_RE = re.compile(r"^[|>][+-]?\d*\s*(?:#.*)?$")
PEM_RE = re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                    r"-----END[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.S)   # PEM, OpenSSH, PGP
# Connection strings (Azure Storage/Service Bus, ADO.NET) and Azure SAS signatures.
CONN_RE = re.compile(r"(?i)(?<![\w])(AccountKey|SharedAccessKey|Password|Pwd)=([^;\"'\s]+)")
SAS_RE = re.compile(r"([?&]sig=)([^&\s\"'<>]+)")
# Webhook URLs: the path itself is the secret. (prefix kept, secret part masked)
WEBHOOK_RES = [re.compile(p) for p in (
    r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/)([A-Za-z0-9/_-]+)",
    r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/)([0-9]+/[A-Za-z0-9_-]+)",
    r"(https://[\w.-]+\.webhook\.office\.com/webhookb2/)([^\s\"'<>]+)",
)]
K8S_SECRET_RE = re.compile(r"^kind:\s*[\"']?Secret[\"']?\s*$", re.M)
K8S_DATA_RE = re.compile(r"^(\s*)(?:data|stringData|binaryData)\s*:\s*$")
K8S_CHILD_RE = re.compile(r"^(\s*[\"']?[\w.-]+[\"']?\s*:)(\s*)(.*)$")
URL_CRED_RE = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@'\"]+:)([^@\s/'\"]+)(?=@)")
BEARER_RE = re.compile(r"(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{16,})")
# Lookbehind (?<![\w.-]) keeps prefixes from matching inside hostnames/slugs
# (e.g. a host like "app-sk-stage.example.com"); sk- keys must also contain a digit and an uppercase letter.
_NB = r"(?<![\w.-])"
SHAPE_RES = [re.compile(p) for p in (
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",   # JWT
    _NB + r"gh[pousr]_[A-Za-z0-9]{30,}", _NB + r"github_pat_[A-Za-z0-9_]{30,}",
    _NB + r"gl(?:pat|rt|dt|ptt|oas|soat|ft|imt|cbt)-[A-Za-z0-9_-]{20,}",          # GitLab
    _NB + r"sk-(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Z])(?:ant-|proj-)?[A-Za-z0-9_-]{20,}",
    _NB + r"xox[abeprs]-[A-Za-z0-9-]{10,}", r"\bAKIA[0-9A-Z]{16}\b",               # Slack, AWS
    r"\bAIza[0-9A-Za-z_-]{35}\b", _NB + r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}",  # Google, Stripe
    _NB + r"npm_[A-Za-z0-9]{30,}",                                                # npm
    _NB + r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",                          # SendGrid
    _NB + r"hf_[A-Za-z0-9]{30,}",                                                 # Hugging Face
    _NB + r"GOCSPX-[A-Za-z0-9_-]{20,}",                                           # Google OAuth
    _NB + r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}",                                  # Shopify
    _NB + r"dckr_pat_[A-Za-z0-9_-]{20,}",                                         # Docker Hub
    _NB + r"do[opr]_v1_[a-f0-9]{64}",                                             # DigitalOcean
    _NB + r"ATATT[A-Za-z0-9_=-]{20,}",                                            # Atlassian
)]
CANDIDATE_RE = re.compile(r"[^\s\"'`,;()<>\[\]{}]{%d,}" % MIN_KNOWN_LEN)


class Redactor:
    def __init__(self, known=None, hashed=None, salt=""):
        self.known = known or {}      # plaintext value -> kind (this call only)
        self.hashed = hashed or {}    # salted hash -> kind (session memory)
        self.salt = salt
        self.count = 0
        self.found = {}               # plaintext value -> kind, to remember

    def sub(self, value, kind, remember=True):
        self.count += 1
        if remember and len(value) >= MIN_KNOWN_LEN:
            self.found[value] = kind
        return placeholder(value, kind)

    def _value(self, val, kind):
        """Redact the value part of a `KEY: value` line. Returns (new, is_block)."""
        stripped = val.strip()
        if BLOCK_RE.match(stripped):
            return val, True
        q = QUOTED_RE.match(stripped)
        if q:
            inner = q.group(0)[1:-1]
            if not should_mask(inner, kind):
                return val, False
            lead = val[: len(val) - len(val.lstrip())]
            quote = q.group(0)[0]
            return (lead + quote + self.sub(inner, effective_kind(inner, kind)) + quote
                    + stripped[q.end():]), False
        bare = re.sub(r"\s+#.*$", "", stripped)
        if looks_like_code(bare) or not should_mask(bare, kind):
            return val, False
        return val.replace(bare, self.sub(bare, effective_kind(bare, kind)), 1), False

    def _line(self, line):
        """Key rules for one line. Returns (new_line, block_indent or None)."""
        prefix, body = "", line
        m = LINE_KV_RE.match(body)
        if not m:
            p = GREP_PREFIX_RE.match(line)
            if p:
                prefix, body = line[: p.end()], line[p.end():]
                m = LINE_KV_RE.match(body)
        block = None
        if m:
            kind = classify_key(m.group("key"))
            if kind:
                new_val, is_block = self._value(m.group("val"), kind)
                if is_block:
                    block = len(body) - len(body.lstrip())
                body = body[: m.start("val")] + new_val
        return INLINE_RE.sub(self._inline, prefix + body), block

    def _inline(self, m):
        kind = classify_key(m.group("key"))
        inner = m.group("inner")
        if not kind or not should_mask(inner, kind):
            return m.group(0)
        q = m.group("q")
        return m.group(0)[: m.start("q") - m.start()] + q + self.sub(inner, effective_kind(inner, kind)) + q

    def _k8s_secrets(self, text):
        """Mask every value under data:/stringData:/binaryData: in `kind: Secret`
        documents. Key names there are arbitrary, so name rules can't catch them."""
        parts = re.split(r"(^---[^\n]*$)", text, flags=re.M)
        for i, doc in enumerate(parts):
            if not K8S_SECRET_RE.search(doc):
                continue
            out, block, child, deep = [], None, None, None
            for line in doc.split("\n"):
                indent = len(line) - len(line.lstrip())
                if block is not None and line.strip() and indent <= block:
                    block, child, deep = None, None, None
                if block is None:
                    m = K8S_DATA_RE.match(line)
                    if m:
                        block = len(m.group(1))
                    out.append(line)
                    continue
                if not line.strip():
                    out.append(line)
                    continue
                if child is None:
                    child = indent
                if indent > child:                       # block scalar continuation
                    if deep:
                        self.count += 1
                        line = line[:indent] + f"{PH}>"
                    out.append(line)
                    continue
                m = K8S_CHILD_RE.match(line)
                if not m:
                    out.append(line)
                    continue
                val = m.group(3)
                stripped = re.sub(r"\s+#.*$", "", val.strip())
                deep = bool(BLOCK_RE.match(stripped))
                q = QUOTED_RE.fullmatch(stripped)
                inner = q.group(0)[1:-1] if q else stripped
                if deep or is_reference(inner):
                    out.append(line)
                    continue
                masked = self.sub(inner, "full")
                out.append(m.group(1) + m.group(2) + (q.group(0)[0] + masked + q.group(0)[0] if q else masked))
            parts[i] = "\n".join(out)
        return "".join(parts)

    def _pem(self, m):
        self.count += 1
        return "\n".join(re.match(r"\s*", part).group(0) + f"{PH}>"
                         for part in m.group(0).split("\n"))

    def redact(self, text: str) -> str:
        if not text:
            return text
        text = PEM_RE.sub(self._pem, text)
        if K8S_SECRET_RE.search(text):
            text = self._k8s_secrets(text)
        out, block_indent = [], None
        for line in text.split("\n"):
            if block_indent is not None:
                indent = len(line) - len(line.lstrip())
                if not line.strip():
                    out.append(line)
                    continue
                if indent > block_indent:
                    if line.strip() != f"{PH}>":
                        self.count += 1
                    out.append(line[:indent] + f"{PH}>")
                    continue
                block_indent = None
            line, block_indent = self._line(line)
            out.append(line)
        text = "\n".join(out)
        text = URL_CRED_RE.sub(
            lambda m: m.group(0) if is_reference(m.group(2)) else m.group(1) + self.sub(m.group(2), "full"),
            text)
        text = BEARER_RE.sub(lambda m: m.group(1) + m.group(2) + self.sub(m.group(3), "partial"), text)
        text = CONN_RE.sub(lambda m: m.group(0) if is_reference(m.group(2)) else m.group(1) + "=" + self.sub(
            m.group(2), "full" if m.group(1).lower() in ("password", "pwd") else "partial"), text)
        text = SAS_RE.sub(lambda m: m.group(1) + self.sub(m.group(2), "full"), text)
        for rx in WEBHOOK_RES:
            text = rx.sub(lambda m: m.group(1) + self.sub(m.group(2), "partial"), text)
        for rx in SHAPE_RES:
            text = rx.sub(lambda m: self.sub(m.group(0), "partial"), text)
        for value, kind in sorted(self.known.items(), key=lambda kv: -len(kv[0])):
            if len(value) < MIN_KNOWN_LEN:
                continue
            for variant in encodings(value):
                if variant in text:
                    self.count += text.count(variant)
                    text = text.replace(variant, placeholder(value, kind))
        if self.hashed:
            text = self._hashed_pass(text)
        return text

    def _hashed_pass(self, text):
        spans = []
        for m in CANDIDATE_RE.finditer(text):
            tok = m.group(0)
            kind = self.hashed.get(hval(self.salt, tok))
            if kind:
                spans.append((m.start(), m.end(), kind, tok))
                continue
            for sm in re.finditer(r"[^=:]{%d,}" % MIN_KNOWN_LEN, tok):
                kind = self.hashed.get(hval(self.salt, sm.group(0)))
                if kind:
                    spans.append((m.start() + sm.start(), m.start() + sm.end(), kind, sm.group(0)))
        for start, end, kind, tok in reversed(spans):
            self.count += 1
            text = text[:start] + placeholder(tok, kind) + text[end:]
        return text


def encodings(value: str):
    raw = value.encode()
    out = {value}
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        e = enc(raw).decode()
        out.update({e, e.rstrip("=")})
    return [v for v in out if len(v) >= MIN_KNOWN_LEN]


def hval(salt: str, value: str) -> str:
    return hashlib.sha256((salt + "\0" + value).encode()).hexdigest()[:32]


def redact_text(text, known=None, hashed=None, salt=""):
    """(redacted_text, count, found_values). Entry point used by tests."""
    r = Redactor(known, hashed, salt)
    return r.redact(text), r.count, r.found


# ------------------------------------------------------ files in a command
CONFIG_FILE_RE = re.compile(
    r"(?:\.(?:ya?ml|env|ini|toml|properties|conf|cfg|json|neon|xml|tfvars)$|(?:^|/)\.env(?:\.[\w.-]+)?$)")
MAX_CONFIG_BYTES = 2 * 1024 * 1024


def known_values_from_command(cmd: str, cwd: str) -> dict:
    """Secret values found in config files a shell command names."""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()
    known = {}
    for tok in tokens:
        tok = tok.lstrip("<>").strip("'\"")
        if not CONFIG_FILE_RE.search(tok):
            continue
        p = Path(os.path.expanduser(tok))
        if not p.is_absolute():
            p = Path(cwd or ".") / p
        try:
            if p.is_file() and p.stat().st_size <= MAX_CONFIG_BYTES:
                known.update(redact_text(p.read_text(errors="replace"))[2])
        except OSError:
            continue
    return known


# -------------------------------------------------------------------- state
def state_dir() -> Path:
    d = Path(os.environ.get("SECRET_REDACT_STATE_DIR")
             or Path.home() / ".claude" / "hooks" / "state" / "secret-redact")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def state_path(session_id: str) -> Path:
    return state_dir() / (re.sub(r"[^A-Za-z0-9_-]", "_", session_id or "nosession") + ".json")


def load_state(session_id):
    try:
        st = json.loads(state_path(session_id).read_text())
    except (OSError, ValueError):
        st = {}
    st.setdefault("salt", secrets.token_hex(16))
    st.setdefault("values", {})
    st.setdefault("gate", [])
    return st


def save_state(session_id, st):
    p = state_path(session_id)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(st, f)
    os.replace(tmp, p)
    cutoff = time.time() - 7 * 86400
    for old in p.parent.glob("*.json"):
        try:
            if old.stat().st_mtime < cutoff:
                old.unlink()
        except OSError:
            pass


# -------------------------------------------------------------- hook events
SKIP_FIELDS = {"filePath", "type", "mode", "filenames"}
CONTEXT_NOTE = (
    "secret-redact hook: {n} secret value(s) in this output were replaced with "
    "<redacted> / <redacted:…last4> placeholders before you saw them. The real file "
    "still contains the real values. Do not write placeholders into files, do not "
    "edit lines containing them, and do not try to recover, decode or print the "
    "values. If a task needs a secret changed, ask the user to do that part.")


def walk(obj, fn):
    if isinstance(obj, dict):
        return {k: (v if k in SKIP_FIELDS else walk(v, fn)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [walk(v, fn) for v in obj]
    if isinstance(obj, str):
        return fn(obj)
    return obj


def post_tool_use(data):
    response = data.get("tool_response")
    sid = data.get("session_id", "")
    try:
        st = load_state(sid)
        known = {}
        if data.get("tool_name") == "Bash":
            known = known_values_from_command(
                (data.get("tool_input") or {}).get("command", ""), data.get("cwd", ""))
        r = Redactor(known, st["values"], st["salt"])
        new = walk(response, r.redact)
        if r.count == 0:
            return None
        for value, kind in {**known, **r.found}.items():
            if len(value) >= MIN_KNOWN_LEN:
                st["values"][hval(st["salt"], value)] = kind
        save_state(sid, st)
        note = CONTEXT_NOTE.format(n=r.count)
    except Exception as e:  # fail closed: never pass unredacted output on a bug
        print(f"secret-redact: redaction failed ({type(e).__name__}: {e}); output withheld",
              file=sys.stderr)
        new = walk(response, lambda s: "[secret-redact hook error: output withheld]")
        note = ("secret-redact hook failed, so this tool output was withheld. "
                "Tell the user; the secret-redact hook (~/.claude/hooks/secret-redact/) needs fixing.")
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                   "updatedToolOutput": new, "additionalContext": note}}


def deny(reason):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


WRITE_MSG = (
    "secret-redact: you are writing a <redacted…> placeholder. Placeholders stand in "
    "for real secret values hidden from you; writing one would overwrite the real "
    "secret. Leave secret lines untouched (choose an edit range that excludes them), "
    "or ask the user to change the secret value themselves.")
MATCH_MSG = (
    "secret-redact: your old_string contains a <redacted…> placeholder, but the real "
    "file has the actual secret there, so this edit cannot match and must not be "
    "attempted with a guessed value. Edit around the secret line (pick an old_string "
    "that excludes it), or ask the user to change that line.")
GATE_MSG = (
    "secret-redact: this command runs an interpreter or encoder over a config file. "
    "Secret values in config files are deliberately hidden from you, and this kind of "
    "command can print them in a form the redaction hook cannot recognise. Do NOT use "
    "it to read, decode or reconstruct secret values. If the command has a legitimate "
    "purpose unrelated to reading secrets, run the identical command again and it will "
    "be allowed (its output is still redacted). If you are unsure, ask the user.")
INTERP_RE = re.compile(
    r"(?:^|[\s;&|(`$])(?:\S*/)?(?:python[0-9.]*|node|nodejs|deno|bun|php|ruby|perl|"
    r"base64|xxd|od|hexdump|rev|openssl|gzip|bzip2|xz|zstd|iconv|tr)(?=\s|$)")
CONFIG_MENTION_RE = re.compile(
    r"\.(?:ya?ml|env|ini|toml|properties|conf|cfg|json|neon|tfvars)\b|(?:^|[\s/'\"<=])\.env\b")


def pre_tool_use(data):
    tool = data.get("tool_name")
    ti = data.get("tool_input") or {}
    if tool == "Bash":
        cmd = ti.get("command", "")
        if PH in cmd:
            return deny(WRITE_MSG)
        if INTERP_RE.search(cmd) and CONFIG_MENTION_RE.search(cmd):
            sid = data.get("session_id", "")
            st = load_state(sid)
            h = hval(st["salt"], cmd.strip())
            if h in st["gate"]:
                return None
            st["gate"].append(h)
            save_state(sid, st)
            return deny(GATE_MSG)
        return None
    edits = ti.get("edits") or []
    new_texts = [ti.get("new_string"), ti.get("content"), ti.get("new_source")] + \
                [e.get("new_string") for e in edits if isinstance(e, dict)]
    old_texts = [ti.get("old_string")] + [e.get("old_string") for e in edits if isinstance(e, dict)]
    if any(isinstance(t, str) and PH in t for t in new_texts):
        return deny(WRITE_MSG)
    if any(isinstance(t, str) and PH in t for t in old_texts):
        return deny(MATCH_MSG)
    return None


def main():
    data = json.load(sys.stdin)
    event = data.get("hook_event_name")
    if event == "PostToolUse":
        out = post_tool_use(data)
    elif event == "PreToolUse":
        try:
            out = pre_tool_use(data)
        except Exception as e:  # guards fail open; output redaction still applies
            print(f"secret-redact: pre-check failed ({type(e).__name__}: {e})", file=sys.stderr)
            out = None
    else:
        out = None
    if out:
        print(json.dumps(out))


if __name__ == "__main__":
    main()
