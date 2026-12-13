"""Explainable phishing checks for a raw email (.eml). Standard library only."""
import re
import sys
from email import message_from_string, policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

BRANDS = ["paypal", "google", "microsoft", "amazon", "apple", "netflix", "sbi", "hdfc", "icici", "linkedin"]
URGENT = ["urgent", "immediately", "suspended", "verify your", "within 24 hours", "password expires",
          "click below", "kyc", "account will be closed", "otp"]
RISKY_EXT = (".exe", ".scr", ".js", ".vbs", ".iso", ".htm", ".html", ".zip", ".docm", ".xlsm", ".apk")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd"}


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href") or "", []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def host_of(url):
    try:
        return (urlparse(url if "//" in url else "//" + url).hostname or "").lower()
    except ValueError:
        return ""


def site(host):
    """Rough registered domain: the last two labels, three for names like co.in."""
    parts = host.split(".")
    n = 3 if len(parts) > 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov") else 2
    return ".".join(parts[-n:])


def lookalike(domain):
    name = domain.split(".")[0]
    normal = name.translate(str.maketrans("013457", "oleast")).replace("rn", "m")
    for brand in BRANDS:
        if name != brand and (normal == brand or (len(brand) > 4 and brand in normal)):
            return brand
    return None


def analyze(raw):
    msg = message_from_string(raw, policy=policy.default)
    findings = []

    def flag(points, title, detail):
        findings.append({"points": points, "title": title, "detail": detail})

    sender = parseaddr(str(msg.get("From", "")))[1].lower()
    sender_domain = sender.rpartition("@")[2]
    reply = parseaddr(str(msg.get("Reply-To", "")))[1].lower()
    if reply and site(reply.rpartition("@")[2]) != site(sender_domain):
        flag(20, "Reply-To goes elsewhere", f"From is {sender}, but replies go to {reply}.")
    brand = lookalike(sender_domain)
    if brand:
        flag(30, "Lookalike sender domain", f"{sender_domain} imitates {brand}.")

    # Only the receiving server's header can be trusted; it is added at the top.
    auth = str((msg.get_all("Authentication-Results") or [""])[0]).lower()
    for check in ("spf", "dkim", "dmarc"):
        if re.search(rf"\b{check}=(fail|softfail|none)\b", auth):
            flag(15, f"{check.upper()} did not pass", "The sending server could not be verified.")

    text, links = str(msg.get("Subject", "")), []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = (part.get_filename() or "").lower()
        if filename.endswith(RISKY_EXT):
            flag(25, "Risky attachment", filename)
        if part.get_content_maintype() != "text" or filename:
            continue
        body = part.get_content()
        if part.get_content_subtype() == "html":
            parser = Links()
            parser.feed(body)
            links += parser.links
            body = re.sub(r"<[^>]+>", " ", body)
        else:
            links += [(u, u) for u in re.findall(r"https?://[^\s<>\"')]+", body)]
        text += " " + body

    for href, label in dict.fromkeys(links):
        host = host_of(href)
        if not host:
            continue
        shown = re.search(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", label.lower())
        if shown and site(shown[1]) != site(host):
            flag(30, "Link text hides the real address", f"Shows {shown[1]} but opens {host}.")
        if re.fullmatch(r"[\d.]+", host):
            flag(25, "Link to a bare IP address", host)
        if host in SHORTENERS:
            flag(10, "Shortened link", host)
        if "xn--" in host:
            flag(25, "Internationalised domain", f"{host} may imitate another name.")
        if lookalike(site(host)):
            flag(30, "Lookalike link domain", host)

    words = [w for w in URGENT if re.search(rf"\b{re.escape(w)}\b", text.lower())]
    if words:
        flag(min(5 * len(words), 20), "Pressure language", ", ".join(words))

    score = min(sum(f["points"] for f in findings), 100)
    verdict = "Likely phishing" if score >= 50 else "Suspicious" if score >= 25 else "No strong signs"
    return {"score": score, "verdict": verdict, "findings": findings}


if __name__ == "__main__":
    result = analyze(open(sys.argv[1], encoding="utf-8", errors="replace").read())
    print(f"{result['verdict']} ({result['score']}/100)")
    for f in result["findings"]:
        print(f"  +{f['points']} {f['title']}: {f['detail']}")
