"""Parse a .eml file and run phishing-indicator rules. Standard library only."""
import email
import re
from dataclasses import dataclass, field, asdict
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

URGENCY = ["urgent", "immediately", "within 24 hours", "account suspended",
           "verify your account", "final notice", "action required",
           "password expires", "unusual sign-in", "confirm your identity"]
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".iso", ".img",
             ".lnk", ".hta", ".jar", ".docm", ".xlsm", ".html", ".htm"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}
BRANDS = {"paypal": "paypal.com", "microsoft": "microsoft.com", "google": "google.com",
          "absa": "absa.co.za", "fnb": "fnb.co.za", "standardbank": "standardbank.co.za",
          "capitec": "capitec.co.za", "amazon": "amazon.com", "linkedin": "linkedin.com",
          "dhl": "dhl.com", "sars": "sars.gov.za"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


@dataclass
class Finding:
    rule: str
    severity: str
    points: int
    detail: str
    mitre: str = "T1566"


@dataclass
class Report:
    file: str
    subject: str
    sender: str
    score: int = 0
    verdict: str = "likely safe"
    findings: list = field(default_factory=list)
    urls: list = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        return d


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def domain_of(addr_or_url):
    if "@" in addr_or_url and "//" not in addr_or_url:
        return addr_or_url.rsplit("@", 1)[-1].strip(">").lower()
    host = urlparse(addr_or_url if "//" in addr_or_url else "//" + addr_or_url).hostname
    return (host or "").lower()


def base_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _lookalike(host):
    base = base_domain(host)
    label = base.split(".")[0]
    for brand, real in BRANDS.items():
        if base == real:
            return None
        norm = label.translate(HOMOGLYPH).replace("-", "")
        if norm == brand or (brand in norm and base != real and len(label) <= len(brand) + 8):
            return brand, real
    return None


def check_headers(msg):
    out = []
    name, addr = parseaddr(msg.get("From", ""))
    from_dom = domain_of(addr)
    _, reply = parseaddr(msg.get("Reply-To", ""))
    if reply and domain_of(reply) != from_dom:
        out.append(Finding("reply-to-mismatch", "medium", 20,
                           f"Reply-To domain {domain_of(reply)} differs from From domain {from_dom}"))
    low = name.lower().replace(" ", "")
    for brand, real in BRANDS.items():
        if brand in low and base_domain(from_dom) != real:
            out.append(Finding("display-name-spoof", "high", 30,
                               f"Display name mentions '{brand}' but sender domain is {from_dom}"))
            break
    hit = _lookalike(from_dom) if from_dom else None
    if hit:
        out.append(Finding("lookalike-domain", "high", 30,
                           f"Sender domain {from_dom} imitates {hit[0]} ({hit[1]})"))
    auth = " ".join(msg.get_all("Authentication-Results", [])).lower()
    for mech, pts in (("spf", 15), ("dkim", 15), ("dmarc", 20)):
        m = re.search(mech + r"=(\w+)", auth)
        if m and m.group(1) in {"fail", "softfail", "none", "permerror"}:
            out.append(Finding(f"{mech}-{m.group(1)}", "high" if pts > 15 else "medium", pts,
                               f"{mech.upper()} result: {m.group(1)}", "T1566.001"))
    if not auth:
        out.append(Finding("no-auth-results", "low", 5, "No Authentication-Results header present"))
    return out


def check_links(html_links, text_urls):
    out, seen = [], set()
    for href, text in html_links:
        host = domain_of(href)
        shown = re.search(r"(https?://)?([\w.-]+\.[a-z]{2,})", text.lower())
        if shown and host and base_domain(shown.group(2)) != base_domain(host):
            out.append(Finding("link-text-mismatch", "high", 30,
                               f"Link shows {shown.group(2)} but goes to {host}", "T1566.002"))
    for url in [h for h, _ in html_links] + text_urls:
        host = domain_of(url)
        if not host or host in seen:
            continue
        seen.add(host)
        if IP_RE.match(host):
            out.append(Finding("ip-url", "high", 25, f"URL uses raw IP address {host}", "T1566.002"))
        if host.startswith("xn--") or ".xn--" in host:
            out.append(Finding("punycode", "high", 25, f"Punycode domain {host}", "T1566.002"))
        if host in SHORTENERS:
            out.append(Finding("shortener", "medium", 10, f"Shortened URL {host}", "T1566.002"))
        hit = _lookalike(host)
        if hit:
            out.append(Finding("lookalike-domain", "high", 30,
                               f"{host} imitates {hit[0]} ({hit[1]})", "T1566.002"))
        if urlparse(url).scheme == "http":
            out.append(Finding("plain-http", "low", 5, f"Unencrypted link to {host}", "T1566.002"))
        if host.count(".") >= 4:
            out.append(Finding("deep-subdomain", "low", 8, f"Many subdomains in {host}", "T1566.002"))
    return out


def check_body(text):
    low = text.lower()
    hits = [p for p in URGENCY if p in low]
    if not hits:
        return []
    return [Finding("urgency-language", "medium", min(10 * len(hits), 25),
                    "Pressure phrases: " + ", ".join(hits))]


def check_attachments(msg):
    out = []
    for part in msg.walk():
        fn = part.get_filename()
        if not fn:
            continue
        low = fn.lower()
        ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
        if len(low.split(".")) > 2 and ("." + low.split(".")[-1]) in RISKY_EXT:
            out.append(Finding("double-extension", "high", 30, f"Attachment {fn} has a double extension", "T1566.001"))
        elif ext in RISKY_EXT:
            out.append(Finding("risky-attachment", "high", 25, f"Risky attachment type {ext}: {fn}", "T1566.001"))
    return out


def verdict(score):
    if score >= 60:
        return "likely phishing"
    if score >= 30:
        return "suspicious"
    return "likely safe"


def analyze_bytes(raw, name="message.eml"):
    msg = email.message_from_bytes(raw, policy=policy.default)
    _, addr = parseaddr(msg.get("From", ""))
    rep = Report(file=name, subject=str(msg.get("Subject", "")), sender=addr)
    text, html = "", ""
    for part in msg.walk():
        if part.get_content_type() == "text/plain" and not part.get_filename():
            text += part.get_content()
        elif part.get_content_type() == "text/html" and not part.get_filename():
            html += part.get_content()
    parser = _Links()
    parser.feed(html)
    urls = re.findall(r"https?://[^\s<>\"']+", text)
    rep.urls = sorted({u for u, _ in parser.links if u} | set(urls))
    rep.findings = (check_headers(msg) + check_links(parser.links, urls)
                    + check_body(text + " " + re.sub(r"<[^>]+>", " ", html))
                    + check_attachments(msg))
    rep.score = min(100, sum(f.points for f in rep.findings))
    rep.verdict = verdict(rep.score)
    return rep


def analyze_file(path):
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(), str(path))
