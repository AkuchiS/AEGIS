"""One shared, tested list of what leaked keys look like.

Used by every AEGIS part. It returns the KIND of key and where it is — never the value.
Each pattern has a test in tests/test_secrets.py built from obviously fake keys.
"""
import math
import re

# (kind, human name, regex). Order matters: more specific prefixes first.
PATTERNS = [
    ("anthropic", "Anthropic API key", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{32,}"),
    ("openai", "OpenAI API key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"),
    ("openai_legacy", "OpenAI API key (older style)", r"\bsk-(?!ant-|proj-|svcacct-|admin-)[A-Za-z0-9]{32,}\b"),
    ("github", "GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    ("github_fine", "GitHub fine-grained token", r"\bgithub_pat_[A-Za-z0-9_]{50,}"),
    ("aws", "AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("google", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("slack", "Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{20,}"),
    ("stripe", "Stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("telegram", "Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
    ("huggingface", "Hugging Face token", r"\bhf_[A-Za-z0-9]{34,}\b"),
    ("npm", "npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("private_key", "Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    ("jwt", "Signed token (JWT) — may be a service key, e.g. Supabase",
     r"\beyJ[A-Za-z0-9_\-]{15,}\.eyJ[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{20,}"),
]
_COMPILED = [(k, n, re.compile(p)) for k, n, p in PATTERNS]

# Name-based: SOMETHING_API_KEY=value, CLOUDFLARE_API_TOKEN: value, "password": "value" ...
_ASSIGN = re.compile(
    r"""(?ix)
    \b([A-Z0-9_]*?(?:api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|secret|
        password|passwd|client[_-]?secret|private[_-]?key|token)[A-Z0-9_]*)
    \s*["']?\s*[:=]\s*["']?([^\s"'#]{16,})""")

# Names that contain "token"/"secret" but don't hold one (hashes, ids, addresses, browser settings).
_NOT_A_KEY_NAME = re.compile(r"(?i)(hash|fingerprint|url|uri|_id$|_ids$|name|path|file|type|count|len|header|"
                             r"farbling|expir|ttl|timeout|policy|prefix|suffix|format|kind|label|version)")

_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|<.*>|\{\{.*\}\}|\$\{.*\}|\$[A-Z_]+|your[_\-].*|change[_\-]?me.*|"
    r"example.*|placeholder.*|dummy.*|fake.*|test.*|redacted.*|none|null|todo|set[_\-]this.*|"
    r"replace[_\-].*|insert[_\-].*|env\(.*\)|os\.environ.*|process\.env.*)$")


def entropy(value):
    """Bits per character. Real keys are random (about 4+); words and code are lower."""
    if not value:
        return 0.0
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in (value.count(ch) for ch in set(value)))


def _looks_placeholder(value):
    if _PLACEHOLDER.match(value):
        return True
    if len(set(value)) <= 3:  # aaaaaaaa, 00000000
        return True
    return False


def find(text):
    """Return a list of (kind, human name) found in text. Never returns the value."""
    hits = []
    seen = set()
    for kind, name, rx in _COMPILED:
        for m in rx.finditer(text):
            tail = m.group(0)[-20:]
            if _PLACEHOLDER.match(m.group(0)) or len(set(tail)) <= 3:
                continue  # sk-xxxxxxxx…, AKIA0000… and similar examples
            if kind not in seen:
                seen.add(kind)
                hits.append((kind, name))
            break
    for m in _ASSIGN.finditer(text):
        value = m.group(2)
        if _NOT_A_KEY_NAME.search(m.group(1)):
            continue
        if _looks_placeholder(value):
            continue
        if any(rx.search(value) for _, _, rx in _COMPILED):
            continue  # already reported by shape
        if len(value) < 20 or entropy(value) < 3.5:
            continue  # too short or too regular to be a real key
        if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            continue  # real keys mix letters and digits; words and paths rarely do
        if re.search(r"[()\[\]{}$<>,;]", value) or "://" in value or value.startswith(("/", "~", ".")):
            continue  # paths, addresses, code and templates, not keys ('/' alone is allowed: AWS secrets use it)
        if re.search(r"\.(?:py|js|ts|json|ya?ml|md|txt|sh|html?|png|jpe?g)$", value, re.I):
            continue  # a file name
        if "named" not in seen:
            seen.add("named")
            hits.append(("named", "Value stored under a key/password name"))
    return hits


_PEM_BLOCK = re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
                        re.S)


def _spans(text):
    """Character ranges of every key find() would report (shapes and named values)."""
    spans = [m.span() for m in _PEM_BLOCK.finditer(text)]  # the whole key, not just its first line
    for _kind, _name, rx in _COMPILED:
        for m in rx.finditer(text):
            if _PLACEHOLDER.match(m.group(0)) or len(set(m.group(0)[-20:])) <= 3:
                continue
            spans.append(m.span())
    for m in _ASSIGN.finditer(text):
        value = m.group(2)
        if _NOT_A_KEY_NAME.search(m.group(1)) or _looks_placeholder(value):
            continue
        if len(value) < 20 or entropy(value) < 3.5:
            continue
        if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            continue
        if re.search(r"[()\[\]{}$<>,;]", value) or "://" in value or value.startswith(("/", "~", ".")):
            continue
        if re.search(r"\.(?:py|js|ts|json|ya?ml|md|txt|sh|html?|png|jpe?g)$", value, re.I):
            continue
        spans.append(m.span(2))
    return spans


def redact(text, mark="[key hidden by AEGIS]"):
    """The same text with every key-shaped value replaced. Returns (new_text, count)."""
    spans = sorted(_spans(text))
    if not spans:
        return text, 0
    merged = []
    for s, e in spans:  # join overlapping ranges so the widest one wins
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, last = [], 0
    for s, e in merged:
        out.append(text[last:s])
        out.append(mark)
        last = e
    out.append(text[last:])
    return "".join(out), len(merged)
