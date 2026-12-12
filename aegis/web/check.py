"""AEGIS Web: a PASSIVE check of ONE website you own or are allowed to test.

It only fetches what any visitor's browser fetches (the home page, the plain-http address,
/.well-known/security.txt), opens one normal encrypted connection to read the certificate,
and asks your usual DNS server for the domain's public email records.
It never logs in, submits forms, guesses paths or sends attack payloads, and it sends
requests slowly with a clear name, so the site owner can see exactly what it was.
"""
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from aegis import __version__
from aegis.core import secrets
from aegis.core.findings import finding, score, unknown
from aegis.core.run import run, which

AREA = "web"
UA = "AEGIS-Web/%s (passive owner self-check; https://github.com/AkuchiS/AEGIS)" % __version__
PAUSE = 1.0
MAX_BODY = 300_000


class RefusedTarget(ValueError):
    pass


def normalise_target(raw):
    """Accept exactly one site. Returns (scheme, host, port). Refuses lists, wildcards and address ranges."""
    raw = (raw or "").strip()
    if not raw or any(c in raw for c in " ,;*\n\t"):
        raise RefusedTarget("give exactly one website, e.g. example.com")
    if "/" in raw and not raw.startswith(("http://", "https://")):
        try:
            ipaddress.ip_network(raw, strict=False)
            is_range = True
        except ValueError:
            is_range = False
        if is_range:
            raise RefusedTarget("address ranges are not allowed — AEGIS Web checks one site you own")
    u = urlparse(raw if "://" in raw else "https://" + raw)
    try:
        port = u.port
    except ValueError:
        raise RefusedTarget("not a valid port in %r" % raw)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not valid_host(host):
        raise RefusedTarget("not a website address: %r" % raw)
    return u.scheme, host, port


_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def valid_host(host):
    """A literal IP address or a proper DNS host name. Nothing that could be read as a tool option."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if not host or len(host) > 253 or host.startswith(("-", "+", ".")):
        return False
    return all(_LABEL.match(l) for l in host.rstrip(".").split("."))


def authority(host, port=None):
    """host[:port] for a URL, with IPv6 addresses in brackets."""
    h = "[%s]" % host if ":" in host else host
    return h + (":%d" % port if port else "")


def safe_url(u):
    """A URL fit for a report: no query string or fragment (they can carry keys), shortened."""
    try:
        p = urlparse(u)
        netloc = p.netloc.rsplit("@", 1)[-1]  # drop any user:password@
    except ValueError:
        return "[unreadable address]"
    path = p.path
    if secrets.find(path) or secrets.find(netloc):
        path = "/[hidden: looks like it contains a key]"
    if secrets.find(netloc):
        netloc = "[hidden]"
    out = "%s://%s%s" % (p.scheme, netloc, path) if p.scheme else path
    if p.query:
        out += "?…"
    return out[:100]


def safe_text(t, limit=80):
    """Free text from a website, with anything key-shaped removed."""
    t = t or ""
    if secrets.find(t):  # check the whole text before shortening it, so no key prefix survives
        return "[text hidden: looks like it contains a key]"
    return t[:limit]


# ---------------------------------------------------------------- fetching

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


# ProxyHandler({}) = never use a proxy from the environment: requests go only to the named site.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def fetch(url, timeout=10):
    """GET one URL without following redirects. Returns dict(status, headers, cookies, body, error)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        resp = _OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        return {"status": None, "error": str(reason), "headers": {}, "cookies": [], "body": ""}
    headers = {k.lower(): v for k, v in resp.headers.items()}
    cookies = resp.headers.get_all("Set-Cookie") or []
    body, body_error, truncated = "", "", False
    try:
        raw = resp.read(MAX_BODY + 1)
        truncated = len(raw) > MAX_BODY
        body = raw[:MAX_BODY].decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001 — any read failure means the page was not seen
        body_error = "page could not be read (%s)" % type(e).__name__
    return {"status": resp.status if hasattr(resp, "status") else resp.code, "headers": headers,
            "cookies": cookies, "body": body, "error": "", "body_error": body_error, "truncated": truncated}


def tls_info(host, port=443, timeout=10):
    """One normal encrypted connection. Returns dict(version, not_after, days_left, error)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                ver = s.version()
    except ssl.SSLCertVerificationError as e:
        return {"error": "certificate not trusted: %s" % (e.verify_message or e), "kind": "untrusted"}
    except ssl.SSLError as e:
        return {"error": "the encrypted connection failed: %s" % e, "kind": "tls"}
    except OSError as e:  # timeout, refused, DNS: says nothing about the site's encryption
        return {"error": "could not connect: %s" % e, "kind": "connect"}
    exp = ssl.cert_time_to_seconds(cert["notAfter"])
    return {"version": ver, "not_after": cert["notAfter"], "days_left": int((exp - time.time()) // 86400),
            "error": ""}


def dig(name, rtype):
    if not valid_host(name):
        return None
    code, out = run(["dig", "+short", "+time=5", "+tries=1", "-t", rtype, "-q", name], timeout=15)
    if code != 0:
        return None
    return [l.strip().strip('"') for l in out.splitlines() if l.strip() and not l.startswith(";")]


# ---------------------------------------------------------------- analysis (pure functions, tested)

def _fix(cloudflare, nginx, apache):
    return ["Cloudflare: " + cloudflare, "nginx: " + nginx, "Apache: " + apache,
            "Other hosts (Netlify, Vercel, WordPress plugin…): search their docs for 'custom response headers'."]


def analyse_headers(h, https_ok):
    out = []
    if https_ok:
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        ok = bool(m and int(m.group(1)) >= 15552000)
        out.append(finding(
            "web.hsts", AREA, "Browsers told to always use the encrypted address (HSTS)", "medium",
            "pass" if ok else ("warn" if hsts else "fail"),
            ("HSTS max-age %s." % m.group(1)) if m else "No HSTS header.",
            why="Without it, someone on the same Wi-Fi can push visitors onto the unencrypted address.",
            steps=_fix("SSL/TLS → Edge Certificates → HTTP Strict Transport Security → enable, max-age 6 months+.",
                       "`add_header Strict-Transport-Security \"max-age=31536000\" always;`",
                       "`Header always set Strict-Transport-Security \"max-age=31536000\"`"),
            verify="`curl -sI https://<site> | grep -i strict-transport` shows max-age of 15552000 or more."))
    csp = h.get("content-security-policy", "")
    dirs = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            dirs.setdefault(bits[0].lower(), [b.lower() for b in bits[1:]])
    src = dirs.get("script-src", dirs.get("default-src"))
    if not csp:
        csp_status, csp_detail = "warn", "No Content-Security-Policy header."
    elif src is None:
        csp_status, csp_detail = "warn", "A policy is set, but it does not limit scripts (no script-src or default-src)."
    elif any(v in ("*", "http:", "https:") for v in src) or (
            "'unsafe-inline'" in src and not any(v.startswith(("'nonce-", "'sha")) or v == "'strict-dynamic'" for v in src)):
        csp_status, csp_detail = "warn", "The script rules allow scripts from anywhere or inline scripts, so they protect little."
    else:
        csp_status, csp_detail = "pass", "Present and limits where scripts can come from."
    out.append(finding(
        "web.csp", AREA, "Rules for which scripts may run (Content-Security-Policy)", "medium",
        csp_status, csp_detail,
        why="It limits the damage if someone manages to inject a script into your pages (stealing logins, card details).",
        steps=["Start in report-only mode so nothing breaks: header `Content-Security-Policy-Report-Only` with "
               "`default-src 'self'` plus the outside sites your pages really use.",
               "Watch the browser console for what it would block, adjust, then switch to `Content-Security-Policy`."],
        verify="`curl -sI https://<site> | grep -i content-security-policy` shows the policy."))
    xfo = h.get("x-frame-options", "").strip().lower()
    fa = re.search(r"frame-ancestors\s+([^;]*)", csp, re.I)
    fa_ok = bool(fa) and not re.search(r"(?:^|\s)(?:\*|https?:|data:)(?:\s|$)", fa.group(1).strip() + " ")
    frame_ok = fa_ok if fa else xfo in ("deny", "sameorigin")  # frame-ancestors, when present, overrides XFO
    out.append(finding(
        "web.frames", AREA, "Protection against being framed (clickjacking)", "medium",
        "pass" if frame_ok else "fail", "Set." if frame_ok else
        "No working X-Frame-Options (DENY/SAMEORIGIN) or CSP frame-ancestors without wildcards.",
        why="Another site can load yours invisibly and trick visitors into clicking buttons on it.",
        steps=_fix("Rules → Transform Rules → Modify Response Header → set `X-Frame-Options: SAMEORIGIN`.",
                   "`add_header X-Frame-Options SAMEORIGIN always;`", "`Header always set X-Frame-Options SAMEORIGIN`"),
        verify="`curl -sI https://<site> | grep -i x-frame-options`."))
    nosniff = h.get("x-content-type-options", "").lower() == "nosniff"
    out.append(finding(
        "web.nosniff", AREA, "Browsers told not to guess file types", "low", "pass" if nosniff else "fail",
        "Set." if nosniff else "No `X-Content-Type-Options: nosniff`.",
        why="Stops a browser treating an uploaded file as a script.",
        steps=_fix("Transform Rule → set `X-Content-Type-Options: nosniff`.",
                   "`add_header X-Content-Type-Options nosniff always;`", "`Header always set X-Content-Type-Options nosniff`"),
        verify="`curl -sI https://<site> | grep -i x-content-type-options`."))
    rp = h.get("referrer-policy", "")
    # Browsers use the last value they recognise in a comma list.
    known = [v.strip().lower() for v in rp.split(",") if v.strip().lower() in (
        "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin",
        "origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url")]
    eff = known[-1] if known else ""
    if not rp:
        rp_status, rp_detail = "warn", "Not set (most browsers default to a safe value)."
    elif eff in ("unsafe-url", "no-referrer-when-downgrade"):
        rp_status, rp_detail = "fail", "%s sends full page addresses to other sites." % eff
    elif not eff:
        rp_status, rp_detail = "warn", "Value not recognised: %s" % safe_text(rp, 60)
    else:
        rp_status, rp_detail = "pass", eff
    out.append(finding(
        "web.referrer", AREA, "Limits on what your links reveal (Referrer-Policy)", "low", rp_status, rp_detail,
        why="Stops full page addresses (which can contain private details) leaking to other sites.",
        steps=_fix("Transform Rule → set `Referrer-Policy: strict-origin-when-cross-origin`.",
                   "`add_header Referrer-Policy strict-origin-when-cross-origin always;`",
                   "`Header always set Referrer-Policy strict-origin-when-cross-origin`"),
        verify="`curl -sI https://<site> | grep -i referrer-policy`."))
    leaks = ["%s: %s" % (k, safe_text(h[k], 60)) for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator")
             if k in h and re.search(r"\d", h[k])]
    out.append(finding(
        "web.versions", AREA, "Software versions shown to visitors", "low", "warn" if leaks else "pass",
        "; ".join(leaks) if leaks else "No version numbers in headers.",
        why="Version numbers tell attackers exactly which known flaws to try.",
        steps=["nginx: `server_tokens off;`  Apache: `ServerTokens Prod` and `ServerSignature Off`.",
               "PHP: `expose_php = Off` in php.ini.", "Then keep that software up to date — hiding is not fixing."],
        verify="`curl -sI https://<site>` shows no version numbers."))
    return out


def analyse_cookies(cookies, https_ok):
    if not cookies:
        return [finding("web.cookies", AREA, "Cookie safety flags", "medium", "pass", "The home page sets no cookies.")]
    bad = []
    for c in cookies:
        parts = [x.strip() for x in c.split(";")]
        name = safe_text(parts[0].split("=", 1)[0], 40)
        attrs = {}
        for a in parts[1:]:  # attributes only — never the cookie's value
            k, _, v = a.partition("=")
            attrs[k.strip().lower()] = v.strip().lower()
        miss = []
        if "secure" not in attrs:  # always: without it the cookie also travels over plain http
            miss.append("Secure")
        if "httponly" not in attrs:
            miss.append("HttpOnly")
        ss = attrs.get("samesite")
        if ss not in ("strict", "lax", "none"):
            miss.append("SameSite")
        elif ss == "none" and "secure" not in attrs:
            miss.append("Secure (required with SameSite=None)")
        if miss:
            bad.append("%s (missing %s)" % (name, ", ".join(miss)))
    return [finding(
        "web.cookies", AREA, "Cookie safety flags", "medium", "warn" if bad else "pass",
        "; ".join(bad[:6]) if bad else "All %d cookies have Secure, HttpOnly and SameSite." % len(cookies),
        why="Without these flags, login cookies can be stolen by scripts or sent over unencrypted connections.",
        steps=["Set the flags where the cookie is created (your app, CMS or plugin settings).",
               "HttpOnly may be legitimately missing on cookies a page script must read (e.g. consent banners)."],
        verify="Browser developer tools → Application → Cookies show the flags ticked.")]


def _join(base, ref):
    try:
        return urljoin(base, ref)
    except ValueError:
        return None  # malformed address in the page: skip it rather than crash


def _host_of(u):
    try:
        return urlparse(u).hostname
    except ValueError:
        return None


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.generator = ""
        self.base = None
        self.forms = []        # form action values
        self.formactions = []  # button/input formaction values (override the form's action)
        self.scripts = []
        self.insecure = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]
        if tag == "meta" and (a.get("name") or "").lower() == "generator":
            self.generator = a.get("content") or ""
        if tag == "form":
            self.forms.append(a.get("action") or "")
        if tag in ("button", "input") and a.get("formaction") is not None:
            self.formactions.append(a.get("formaction") or "")
        if tag == "script" and a.get("src"):
            self.scripts.append((a["src"], "integrity" in a))
        for k in ("src", "href"):
            v = (a.get(k) or "").strip()
            if v.lower().startswith("http://") and tag in ("script", "img", "iframe", "link", "audio", "video", "source", "embed"):
                self.insecure.append(v)


def analyse_page(body, base_url, host, truncated=False):
    p = _Page()
    try:
        p.feed(body)
    except Exception:  # noqa: BLE001 — a broken page must not stop the check
        pass
    base = _join(base_url, p.base) if p.base else base_url
    base = base or base_url
    targets = [_join(base, f) for f in p.forms + p.formactions]
    insecure_forms = [t for t in targets if t and t.lower().startswith("http://")]
    partial = " Only the first %d KB of the page was checked." % (MAX_BODY // 1000) if truncated else ""

    def status(bad, bad_status):
        if bad:
            return bad_status
        return "unknown" if truncated else "pass"

    out = []
    out.append(finding(
        "web.forms", AREA, "Forms send data unencrypted", "high", status(insecure_forms, "fail"),
        ("%d form(s) post to an http:// address, e.g. %s" % (len(insecure_forms), safe_url(insecure_forms[0])))
        if insecure_forms else "%d form(s) on the home page; none send data unencrypted.%s" % (len(p.forms), partial),
        why="Anything typed into these forms (names, emails, passwords) can be read on the way.",
        steps=["Change the form's action (and any button formaction) to the https:// address, or a relative path "
               "like `/contact`. Check any <base href> tag too."],
        verify="View the page source: every <form action> starts with https:// or /."))
    out.append(finding(
        "web.mixed", AREA, "Page loads files over unencrypted http", "medium", status(p.insecure, "fail"),
        ("%d item(s), e.g. %s" % (len(p.insecure), safe_url(p.insecure[0]))) if p.insecure
        else "None found.%s" % partial,
        why="Those files can be swapped in transit; a swapped script takes over the page.",
        steps=["Change each http:// address to https:// (or a relative path)."],
        verify="Browser console shows no 'mixed content' warnings."))
    third = []
    for src, has_sri in p.scripts:
        full = _join(base, src)
        h = _host_of(full) if full else None
        if full and h and h != host and not has_sri:
            third.append(full)
    out.append(finding(
        "web.thirdparty", AREA, "Scripts from other sites", "low", status(third, "warn"),
        ("%d script(s) from other sites without an integrity check, e.g. %s" % (len(third), safe_url(third[0])))
        if third else "None, or all are integrity-checked.%s" % partial,
        why="If that other site is hacked, its script runs on your pages with full access.",
        steps=["Remove scripts you don't need.",
               "For fixed versions from a CDN, add the `integrity=\"sha384-…\"` attribute the CDN provides.",
               "For scripts that change (analytics, chat widgets), choose providers you trust and limit them with CSP."],
        verify="View the page source: outside <script> tags have integrity= or are on your list."))
    if p.generator:
        out.append(finding(
            "web.generator", AREA, "Site software and version", "low", "info",
            "The page says it was made with: %s." % safe_text(p.generator),
            why="AEGIS can't yet tell if this version has known flaws. Check that it is the latest version.",
            steps=["In your site's admin panel, apply all updates (core, plugins, themes).",
                   "Remove unused plugins and themes."],
            verify="Your admin panel shows everything up to date."))
    return out


def analyse_email(domain, txt, dmarc, mx):
    """txt/dmarc/mx: lists from DNS, or None if DNS lookups were not possible."""
    if txt is None:
        return [unknown("web.email", AREA, "Email spoofing protection (SPF/DMARC)", "high", "the `dig` tool is not installed",
                        how_to_check="Use your DNS provider's dashboard to look for TXT records starting v=spf1 and v=DMARC1.")]
    out = []
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    sends = bool(mx)
    if not spf:
        out.append(finding(
            "web.spf", AREA, "SPF record (who may send email as you)", "high", "fail", "No SPF record on %s." % domain,
            why="Anyone can send email pretending to be from your domain — a favourite trick for scams and phishing.",
            steps=(["Ask your email provider for their SPF line (e.g. Google: `v=spf1 include:_spf.google.com ~all`) "
                    "and add it as a TXT record at %s." % domain] if sends else
                   ["This domain doesn't receive email. Add TXT record `v=spf1 -all` at %s to say it never sends any." % domain]),
            verify="`dig +short TXT %s` shows one line starting v=spf1." % domain))
    else:
        weak = any(re.search(r"(?:^|\s)\+?all(?:\s|$)", t.strip(), re.I) for t in spf)
        out.append(finding("web.spf", AREA, "SPF record (who may send email as you)", "high",
                           "fail" if weak or len(spf) > 1 else "pass",
                           ("SPF ends in 'all' or '+all', which allows everyone." if weak else
                            "%d SPF records — there must be exactly one." % len(spf) if len(spf) > 1 else "SPF record present."),
                           why="A broken SPF record is the same as none.",
                           steps=["Merge into one TXT record starting v=spf1 and ending ~all or -all."],
                           verify="`dig +short TXT %s` shows exactly one v=spf1 line." % domain))
    if dmarc is None:
        out.append(unknown("web.dmarc", AREA, "DMARC record (what to do with fake email)", "high",
                           "the DNS lookup for _dmarc.%s failed." % domain,
                           how_to_check="`dig +short TXT _dmarc.%s`" % domain))
        return out
    d = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", d[0], re.I) if len(d) == 1 else None
    policy = m.group(1).lower() if m else ""
    if len(d) > 1:
        status, detail = "fail", "%d DMARC records — mail servers ignore DMARC when there is more than one." % len(d)
    elif d and policy not in ("none", "quarantine", "reject"):
        status, detail = "fail", "DMARC record has no valid p= policy, so it is ignored."
    elif d:
        status = "pass" if policy in ("quarantine", "reject") else "warn"
        detail = "DMARC policy p=%s." % policy
    else:
        status, detail = "fail", "No DMARC record at _dmarc.%s." % domain
    out.append(finding(
        "web.dmarc", AREA, "DMARC record (what to do with fake email)", "high", status, detail,
        why="DMARC tells Gmail, Outlook and others to bin email that fakes your domain.",
        steps=["Add a TXT record at _dmarc.%s: `v=DMARC1; p=none; rua=mailto:<your-address>` and watch the reports "
               "for 2–4 weeks." % domain,
               "Then change p=none to p=quarantine, and later p=reject.",
               "Domain that never sends email: go straight to `v=DMARC1; p=reject`."],
        verify="`dig +short TXT _dmarc.%s` shows v=DMARC1 with p=quarantine or p=reject." % domain))
    return out


# ---------------------------------------------------------------- the check

def check(target, attestation):
    scheme, host, port = normalise_target(target)
    again = "aegis check web %s://%s" % (scheme, authority(host, port))  # the exact command to re-check this site
    findings = []
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    https_ok = False
    page = None
    if scheme == "https":
        t = tls_info(host, port or 443)
        if t.get("kind") == "connect":
            findings.append(unknown("web.tls", AREA, "Encryption (HTTPS certificate)", "critical",
                                    t["error"][:120] + ".", how_to_check="Open https://%s in a browser." % authority(host, port)))
        elif t.get("error"):
            findings.append(finding(
                "web.tls", AREA, "Encryption (HTTPS certificate)", "critical" if t["kind"] == "untrusted" else "high", "fail",
                "Could not make a trusted encrypted connection: %s" % t["error"],
                why="Visitors get a warning page or no protection at all.",
                steps=["Cloudflare: SSL/TLS → Overview → Full (strict), and make sure the site has a valid certificate.",
                       "Own server: use a free Let's Encrypt certificate (certbot) and turn on automatic renewal."],
                verify="Open https://%s in a browser: a padlock and no warning." % authority(host, port)))
        else:
            https_ok = True
            days = t["days_left"]
            findings.append(finding(
                "web.tls", AREA, "Encryption (HTTPS certificate)", "critical" if days < 7 else "medium",
                "fail" if days < 7 else ("warn" if days < 21 else "pass"),
                "Trusted certificate, %s, expires in %d days." % (t["version"], days),
                why="An expired certificate shows visitors a big warning and breaks logins.",
                steps=["Turn on automatic renewal (Let's Encrypt/certbot does this; Cloudflare does it for you)."],
                verify="Run `%s` again: expiry more than 21 days away." % again))
            if t["version"] in ("TLSv1", "TLSv1.1"):
                findings.append(finding("web.tlsver", AREA, "Old encryption version", "high", "fail",
                                        "The site still chose %s." % t["version"],
                                        why="These versions have known weaknesses.",
                                        steps=["Set the minimum TLS version to 1.2 (Cloudflare: SSL/TLS → Edge Certificates)."],
                                        verify="Run `%s` again: the version shown is TLSv1.2 or newer." % again))
        time.sleep(PAUSE)
        page = fetch("https://%s/" % authority(host, port))
    # Plain http: should send visitors to https
    if not port or scheme == "http":
        time.sleep(PAUSE)
        plain = fetch("http://%s/" % authority(host, port))
        loc = plain["headers"].get("location", "")
        if plain["status"] in (301, 302, 307, 308) and loc.startswith("https://"):
            findings.append(finding("web.redirect", AREA, "Plain http sends visitors to https", "medium", "pass",
                                    "http:// redirects to %s." % safe_url(loc)))
        elif plain["status"] is None:
            findings.append(finding("web.redirect", AREA, "Plain http sends visitors to https", "medium", "info",
                                    "Plain http did not answer (%s). Fine if port 80 is closed on purpose." %
                                    plain["error"][:80]))
        else:
            findings.append(finding(
                "web.redirect", AREA, "Plain http sends visitors to https", "medium", "fail",
                "http:// answered with status %s instead of redirecting to https." % plain["status"],
                why="Visitors who type the address without https stay unencrypted.",
                steps=["Cloudflare: SSL/TLS → Edge Certificates → Always Use HTTPS → on.",
                       "nginx: `return 301 https://$host$request_uri;` in the port-80 server block."],
                verify="`curl -sI http://%s` shows 301 and a Location starting https://." % authority(host, port)))
        if page is None:
            page = plain

    base = "%s://%s/" % ("https" if https_ok else "http", authority(host, port))
    # Follow ONE redirect, only to the same site (e.g. / -> /en/). Anything else: say what wasn't checked.
    first_cookies = []
    if page and page["status"] in (301, 302, 303, 307, 308):
        dest = _join(base, page["headers"].get("location", ""))
        if dest and _host_of(dest) == host and dest.lower().startswith(("https://" if https_ok else "http", "https://")):
            first_cookies = page["cookies"]  # cookies set on the redirect count too
            time.sleep(PAUSE)
            page = fetch(dest)
            base = dest
        else:
            dest = dest or "an unreadable address"
            findings += analyse_headers(page["headers"], https_ok)
            findings += analyse_cookies(page["cookies"], https_ok)
            findings.append(unknown("web.page", AREA, "Home page content, cookies and forms", "medium",
                                    "the home page sends visitors to another site (%s)." % safe_url(dest),
                                    how_to_check="Run `aegis check web` on that site too, if it is yours."))
            page = None
    if page and page["status"] is not None and page["status"] < 300:
        findings += analyse_headers(page["headers"], https_ok)
        findings += analyse_cookies(first_cookies + page["cookies"], https_ok)
        if page.get("body_error"):
            findings.append(unknown("web.page", AREA, "Home page content and forms", "medium", page["body_error"] + ".",
                                    how_to_check="Run `%s` again. Until then, in your browser's developer tools "
                                                 "(Network tab), see which outside sites the page loads scripts from "
                                                 "and where its forms send what people type." % again))
        else:
            findings += analyse_page(page["body"], base, host, truncated=page.get("truncated", False))
    elif page and page["status"] is not None:
        findings.append(unknown("web.page", AREA, "Home page", "high",
                                "the home page answered with status %s, so its content was not checked." % page["status"],
                                how_to_check="Open the site in a browser; fix the error page, then run `%s` again." % again))
    elif page:
        findings.append(unknown("web.page", AREA, "Home page", "high", "the site did not answer: %s" % page["error"][:120],
                                how_to_check="Check the address and that the site is up, then run `%s` again." % again))

    time.sleep(PAUSE)
    st = fetch("%s://%s/.well-known/security.txt" % ("https" if https_ok else "http", authority(host, port)))
    st_steps = ["Create /.well-known/security.txt with at least `Contact: mailto:<you>` and `Expires: <date a year ahead>`.",
                "Generator and format: https://securitytxt.org"]
    if st["status"] is None or st.get("body_error"):
        findings.append(unknown("web.securitytxt", AREA, "How to report a security problem to you (security.txt)", "low",
                                "the request failed (%s)." % (st["error"] or st.get("body_error"))[:80],
                                how_to_check="Open https://%s/.well-known/security.txt in a browser." % authority(host, port)))
    else:
        has_st = st["status"] == 200 and "contact:" in st["body"].lower()
        findings.append(finding(
            "web.securitytxt", AREA, "How to report a security problem to you (security.txt)", "low",
            "pass" if has_st else "warn", "Present." if has_st else "No /.well-known/security.txt.",
            why="People who find a problem on your site need a way to tell you before others find it.",
            steps=st_steps, verify="Open https://%s/.well-known/security.txt in a browser." % authority(host, port)))

    if not is_ip and host not in ("localhost",):
        domain = host[4:] if host.startswith("www.") else host
        if which("dig"):
            findings += analyse_email(domain, dig(domain, "TXT"), dig("_dmarc." + domain, "TXT"), dig(domain, "MX"))
        else:
            findings += analyse_email(domain, None, None, None)

    findings.append(unknown("web.deeper", AREA, "Deeper checks", "info",
                            "passive mode only. Old encryption settings, exposed files and outdated plugins need "
                            "proof of ownership (coming).",
                            how_to_check="For your own site, testssl.sh (GPL-2.0) gives a full encryption review."))
    return {"part": "web", "target": host, "url": "%s://%s" % (scheme, authority(host, port)),
            "when": time.strftime("%Y-%m-%d %H:%M"), "attestation": attestation,
            "score": score(findings), "findings": findings}
