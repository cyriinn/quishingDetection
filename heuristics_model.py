import re
import socket
import math
import json
import os
from urllib.parse import urlparse
from collections import Counter
from difflib import SequenceMatcher

import tldextract

extractor = tldextract.TLDExtract(suffix_list_urls=[])

BRANDS = ["google", "paypal", "amazon", "microsoft", "facebook", "roblox"]

RISKY_TLDS = {
    "tk","ml","cf","gq","xyz","top","icu","click","cam","cfd","sbs","work","fit",
    "support","zip","mov","ru","biz.id",
}

ABUSED_HOSTING = {
    "sites.google.com",
    "vercel.app",
    "netlify.app",
    "framer.app",
    "weeblysite.com",
    "github.io",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "blogspot.com",
    "typedream.app",
    "godaddysites.com",
    "workers.dev",
}

DYNDNS_PROVIDERS = {"duckdns.org"}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly", "rb.gy",
    "shorturl.at", "msgwa.cc", "wpclick.cc",
}

PHISH_KEYWORDS = {
    "login","signin","sign-in","verify","verification","account","secure","security",
    "update","confirm","payment","billing","wallet","support","unlock","recover","reset",
    "password","otp","2fa","authorize","session","sso","token","email",
}

PHISH_PATH_HINTS = {
    "webmail", "owa", "outlook", "office", "microsoftonline",
    "wp-includes", "wp-content", "cgi-bin", "admin", "auth",
    "invoice", "billing", "payment", "secure", "login", "signin",
    "verify", "update", "session", "token", "download",
    "index.php", "home", "register", "account", "confirm",
    "payement", "paiement", "webmai", "3dsec",
}

PHISH_PHP_BASENAMES = {
    "login.php", "signin.php", "verify.php", "verification.php",
    "payment.php", "payement.php", "paiement.php",
    "update.php", "confirm.php",
    "auth.php", "session.php", "token.php",
    "user.php", "index.php",
    "3dsec.php", "3dsece.php",
    "rz.php",
}

try:
    from domain_age import domain_age_days
except Exception:
    domain_age_days = None

DNS_CACHE_FILE = "dns_cache.json"
_DNS_CACHE: dict[str, bool] = {}

def load_dns_cache():
    #load cached DNS results (host -> bool)
    global _DNS_CACHE
    if not os.path.exists(DNS_CACHE_FILE):
        return

    try:
        with open(DNS_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, dict):
            cleaned = {}
            for k, v in data.items():
                if isinstance(k, str) and isinstance(v, bool):
                    cleaned[k] = v
            _DNS_CACHE = cleaned
    except Exception:
        pass

def save_dns_cache():
    #save DNS cache to disk
    try:
        with open(DNS_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(_DNS_CACHE, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def calc_entropy(text: str) -> float:
    #shannon entropy (rough randomness check)
    if not text:
        return 0.0
    freq = Counter(text)
    n = len(text)
    ent = 0.0
    for ch, count in freq.items():
        p = count / n
        ent -= p * math.log2(p)
    return ent

def looks_like_ip(host: str) -> bool:
    #true if host is an IPv4 address
    try:
        socket.inet_aton(host)
        return True
    except Exception:
        return False

def dns_ok(host: str, timeout_seconds: int = 2) -> bool:
    #try DNS resolve; cache result to avoid repeated calls.
    host = (host or "").strip().lower()
    if not host:
        return False

    if host in _DNS_CACHE:
        return _DNS_CACHE[host]

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout_seconds)
    try:
        socket.gethostbyname(host)
        _DNS_CACHE[host] = True
        return True
    except Exception:
        _DNS_CACHE[host] = False
        return False
    finally:
        socket.setdefaulttimeout(old_timeout)

def split_tokens(url: str):
    parts = re.split(r"[./\-_=?:&#]", url)
    return [p for p in parts if p]

def host_endswith_any(host: str, suffixes: set[str]) -> bool:
    host = (host or "").lower()
    return any(host.endswith(s) for s in suffixes)

def count_subdomain_labels(subdomain: str) -> int:
    if not subdomain:
        return 0
    return len([x for x in subdomain.split(".") if x])

def contains_keywords(text: str, keywords: set[str]) -> bool:
    text = (text or "").lower()
    return any(k in text for k in keywords)

def looks_random_domain(domain: str) -> bool:
    d = (domain or "").lower().strip()
    if len(d) < 6:
        return False
    vowels = sum(c in "aeiou" for c in d)
    letters = sum(c.isalpha() for c in d)
    digits = sum(c.isdigit() for c in d)
    return vowels <= 1 and (letters + digits) >= 6

def is_very_short_alnum_domain(domain: str) -> bool:
    d = (domain or "").lower().strip()
    return len(d) <= 4 and any(c.isdigit() for c in d) and any(c.isalpha() for c in d)

def path_depth(path: str) -> int:
    return len([p for p in (path or "").split("/") if p])

UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

def count_suspicious_path_segments(path: str) -> int:
    parts = [p for p in (path or "").split("/") if p]
    suspicious = 0

    for seg in parts:
        seg_l = (seg or "").lower()

        if UUID_RE.fullmatch(seg_l):
            suspicious += 1
            continue

        if len(seg_l) >= 10:
            digits = sum(c.isdigit() for c in seg_l)
            letters = sum(c.isalpha() for c in seg_l)
            if digits >= 4 or (digits >= 2 and letters >= 4):
                suspicious += 1

    return suspicious

def edit_distance_leq1(a: str, b: str) -> bool:
    #true if strings match exactly or differ by only one edit (insert/delete/substitute)
    a = (a or "").lower()
    b = (b or "").lower()

    if a == b:
        return True

    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False

    #same length: allow <=1 mismatch
    if la == lb:
        return sum(1 for i in range(la) if a[i] != b[i]) <= 1

    #ensure a is shorter
    if la > lb:
        a, b = b, a
        la, lb = lb, la

    i = j = 0
    edits = 0
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            edits += 1
            if edits > 1:
                return False
            j += 1

    return True

def calculate_phishing_score(url: str, blacklist=None, use_network_features: bool = True):
    total_score = 0
    triggered = []

    url = (url or "").strip()
    if not url:
        return 0, ["Empty URL"]

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    netloc = (parsed.netloc or "")
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    path_query = f"{path} {query}".strip()

    info = extractor(url)
    sub = (info.subdomain or "").lower()
    domain = (info.domain or "").lower()
    reg_domain = (info.registered_domain or "").lower()
    tld = (info.suffix or "").lower()

    tokens = split_tokens(url)
    avg_len = sum(len(t) for t in tokens) / max(len(tokens), 1)
    max_len = max((len(t) for t in tokens), default=0)

    #Lexical-Based Features
    #URL Shortener Usage
    if host in URL_SHORTENERS:
        total_score += 4
        triggered.append("URL shortener domain")

    #Dynamic DNS Providers
    if host_endswith_any(host, DYNDNS_PROVIDERS):
        total_score += 6
        triggered.append("Dynamic DNS provider")

    #Random-Looking Domain Names
    if looks_random_domain(domain):
        total_score += 4
        triggered.append("Random-looking domain (low vowel ratio)")

    #Very Short Alphanumeric Domains
    if is_very_short_alnum_domain(domain):
        total_score += 3
        triggered.append("Very short alphanumeric domain")

    #URL Path Depth
    depth = path_depth(path)
    if depth >= 4:
        total_score += 2
        triggered.append("Deep path (>=4 segments)")
    elif depth == 3:
        total_score += 1
        triggered.append("Moderate path depth (3 segments)")

    #PHP Endpoint in Deep Paths
    if (depth >= 4 or depth == 3) and path.endswith(".php"):
        total_score += 1
        triggered.append("PHP endpoint")

    #UUID or Random Identifiers in Path
    if UUID_RE.search(path):
        total_score += 3
        triggered.append("UUID in path")

    #Suspicious Path Segments
    sus_segs = count_suspicious_path_segments(path)
    if sus_segs >= 2:
        total_score += 3
        triggered.append("Multiple suspicious path segments")
    elif sus_segs == 1:
        total_score += 2
        triggered.append("Suspicious path segment")

    #Phishing-Related Path Keywords
    if contains_keywords(path_query, PHISH_PATH_HINTS) or re.search(r"webmai\d", path_query):
        total_score += 2
        triggered.append("Phishy path hint keyword")

    #Domain Encoding / Obfuscation
    #IDN and Punycode (Homograph signals)
    if "xn--" in host or "xn--" in reg_domain:
        total_score += 5
        triggered.append("Punycode domain (possible IDN homograph)")
    else:
        for ch in reg_domain:
            if ord(ch) > 127:
                total_score += 5
                triggered.append("Non-ASCII domain (IDN/homograph)")
                break

    #Suspicious Character Density
    bad_chars = re.findall(r"[~!@#$%^&*_=+?{}\[\]|\\]", url)
    density = len(bad_chars) / max(len(url), 1)
    if density > 0.15:
        total_score += 5
        triggered.append("High suspicious-char density")
    elif density > 0.05:
        total_score += 3
        triggered.append("Moderate suspicious-char density")

    #'@' Userinfo Trick
    if "@" in netloc:
        total_score += 5
        triggered.append("Userinfo '@' in netloc")

    #Excessive URL Length
    if len(url) > 120:
        total_score += 5
        triggered.append("Very long URL")
    elif len(url) > 80:
        total_score += 3
        triggered.append("Long URL")

    #Invalid or Missing URL Scheme
    if parsed.scheme not in ("http", "https"):
        total_score += 2
        triggered.append("Invalid or missing scheme")

    #HTTP Usage with Credential Context (conditional)
    elif parsed.scheme == "http":
        if contains_keywords(path_query, PHISH_KEYWORDS) or any(b in sub for b in BRANDS) or any(b in domain for b in BRANDS):
            total_score += 1
            triggered.append("HTTP + credential/brand context")

    #Domain Composition / Token Analysis
    #Primary Domain Length
    if len(domain) > 14:
        total_score += 5
        triggered.append("Very long primary domain")
    elif len(domain) > 7:
        total_score += 3
        triggered.append("Long primary domain")

    #Excessive Number of Dots
    dots = url.count(".")
    if dots > 5:
        total_score += 5
        triggered.append("Too many dots")
    elif dots > 3:
        total_score += 3
        triggered.append("Many dots")

    #Digit-to-Letter Ratio
    nums = sum(c.isdigit() for c in domain)
    chars = sum(c.isalpha() for c in domain)
    ratio = nums / max(chars, 1)
    if ratio > 0.5:
        total_score += 5
        triggered.append("High digit ratio in domain")
    elif ratio > 0.3:
        total_score += 3
        triggered.append("Moderate digit ratio in domain")

    #Domain Entropy
    if calc_entropy(domain) > 4.0 and len(domain) >= 8:
        total_score += 3
        triggered.append("High domain entropy")

    #Average Token Length
    if avg_len > 15:
        total_score += 5
        triggered.append("High avg token length")
    elif avg_len > 10:
        total_score += 3
        triggered.append("Moderate avg token length")

    #Longest Token Length
    if max_len > 20:
        total_score += 3
        triggered.append("Very long token")

    #Hyphen Abuse in Domain
    hyphens = domain.count("-")
    if hyphens > 3:
        total_score += 5
        triggered.append("Many hyphens in domain")
    elif hyphens > 1:
        total_score += 3
        triggered.append("Some hyphens in domain")

    #Risky Top-Level Domains
    if tld in RISKY_TLDS:
        total_score += 3
        triggered.append(f"Risky TLD: {tld}")

    #Host-Based / Infrastructure
    #Direct IP Address Usage
    if looks_like_ip(host):
        total_score += 8
        triggered.append("Direct IP usage")

    #Excessive Subdomain Labels
    sub_labels = count_subdomain_labels(sub)
    if sub_labels >= 3:
        total_score += 6
        triggered.append("Many subdomain labels")

    #Brand Impersonation
    #Brand Name in Subdomain
    for b in BRANDS:
        if b in sub and (reg_domain and b not in reg_domain):
            total_score += 8
            triggered.append(f"Brand in subdomain but not reg domain: {b}")
            break

    #Brand Keywords with Credential Intent
    brand_found = None
    for b in BRANDS:
        if b in sub or b in path_query:
            brand_found = b
            break

    if brand_found:
        total_score += 5
        triggered.append(f"Brand keyword present: {brand_found}")
        if contains_keywords(path_query, PHISH_KEYWORDS):
            total_score += 8
            triggered.append("Brand + credential intent")

    #Extra brand-in-domain signal used by your implementation
    for b in BRANDS:
        if b in domain and (reg_domain and b not in reg_domain):
            total_score += 4
            triggered.append(f"Brand in domain: {b}")
            if contains_keywords(path_query, PHISH_KEYWORDS):
                total_score += 4
                triggered.append("Brand-in-domain + credential intent")
            break

    #Brand Similarity and Typosquatting
    for b in BRANDS:
        if domain and domain != b and SequenceMatcher(None, domain, b).ratio() > 0.90:
            total_score += 6
            triggered.append(f"High brand similarity: {b}")
            break

    for b in BRANDS:
        if domain and domain != b and edit_distance_leq1(domain, b):
            total_score += 7
            triggered.append(f"Brand typosquat (edit<=1): {b}")
            break

    #Hosting / Network Context
    #Abused Hosting Platforms
    if host_endswith_any(host, ABUSED_HOSTING):
        total_score += 8
        triggered.append("Abused hosting platform")
        if contains_keywords(path_query, PHISH_KEYWORDS):
            total_score += 5
            triggered.append("Hosting + credential intent")

    #Credential Keywords in Path or Query
    if contains_keywords(path_query, PHISH_KEYWORDS):
        total_score += 4
        triggered.append("Credential keyword in path/query")

    #DNS Resolution Failure
    if use_network_features and host:
        if not dns_ok(host, timeout_seconds=2):
            total_score += 2
            triggered.append("DNS not resolved")

    #Domain Age (optional; WHOIS-based)
    if use_network_features and domain_age_days and reg_domain:
        age = domain_age_days(reg_domain)
        if age is None:
            total_score += 1
            triggered.append("Domain age unknown")
        else:
            if age < 180:
                total_score += 6
                triggered.append("Very young domain (<6 months)")
            elif age < 365:
                total_score += 5
                triggered.append("Young domain (<1y)")

    #Combo rules 
    if "Very young domain (<6 months)" in triggered:
        total_score += 1
        triggered.append("Boost: very young domain")

    if ("Suspicious path segment" in triggered) and ("Very long token" in triggered):
        total_score += 2
        triggered.append("Combo: suspicious segment + very long token")

    if ("Moderate path depth (3 segments)" in triggered) and ("Long primary domain" in triggered or "Very long primary domain" in triggered) and path.endswith(".php"):
        total_score += 2
        triggered.append("Combo: moderate depth + long domain + php")

        base = path.rsplit("/", 1)[-1]
        if base in PHISH_PHP_BASENAMES:
            total_score += 1
            triggered.append("Boost: phishy php basename")

    extra_context = (
        ("Domain age unknown" in triggered) or ("Phishy path hint keyword" in triggered) or (tld in RISKY_TLDS) or
        ("Suspicious path segment" in triggered) or ("UUID in path" in triggered) or ("URL shortener domain" in triggered) or
        ("Dynamic DNS provider" in triggered)
    )

    if extra_context and ("DNS not resolved" in triggered) and ("Long primary domain" in triggered or "Very long primary domain" in triggered):
        total_score += 2
        triggered.append("Combo: DNS fail + long domain (+context)")

    if "Domain age unknown" in triggered and ("Long primary domain" in triggered or "Very long primary domain" in triggered):
        total_score += 1
        triggered.append("Combo: long domain + age unknown")

    if "DNS not resolved" in triggered and "Domain age unknown" in triggered:
        total_score += 1
        triggered.append("Combo: DNS fail + age unknown")

    if any(t.startswith("High brand similarity:") for t in triggered):
        total_score += 1
        triggered.append("Boost: high brand similarity")

    if ("Domain age unknown" in triggered) and any(t.startswith("Brand keyword present:") for t in triggered):
        total_score += 1
        triggered.append("Combo: brand keyword + age unknown")

    if ("Random-looking domain (low vowel ratio)" in triggered) and ("Phishy path hint keyword" in triggered):
        total_score += 1
        triggered.append("Combo: random domain + phishy path hint")

    if ("Many dots" in triggered) and ("Long primary domain" in triggered or "Very long primary domain" in triggered):
        total_score += 1
        triggered.append("Combo: many dots + long domain")

    if ("Very short alphanumeric domain" in triggered) and ("Moderate digit ratio in domain" in triggered or "High digit ratio in domain" in triggered):
        total_score += 1
        triggered.append("Combo: short alnum + digit ratio")

    if ("Deep path (>=4 segments)" in triggered) and ("Phishy path hint keyword" in triggered):
        total_score += 1
        triggered.append("Combo: deep path + phishy hint")

    if ("Long primary domain" in triggered or "Very long primary domain" in triggered) and ("Moderate digit ratio in domain" in triggered):
        total_score += 1
        triggered.append("Combo: long domain + moderate digit ratio")

    if ("Deep path (>=4 segments)" in triggered) and ("Long primary domain" in triggered or "Very long primary domain" in triggered):
        total_score += 1
        triggered.append("Combo: deep path + long domain")

    if ("Moderate path depth (3 segments)" in triggered) and ("Young domain (<1y)" in triggered):
        total_score += 1
        triggered.append("Combo: path depth + young domain")

    if ("High digit ratio in domain" in triggered) and (len(domain) <= 6):
        total_score += 2
        triggered.append("Boost: high digit ratio + short domain")

    if ("Suspicious path segment" in triggered) and ("Long primary domain" in triggered or "Very long primary domain" in triggered):
        total_score += 1
        triggered.append("Combo: suspicious segment + long domain")

    if ("DNS not resolved" in triggered) and ("Domain age unknown" in triggered) and (len(domain) <= 5):
        total_score += 3
        triggered.append("Boost: dns fail + age unknown + short domain")

    return total_score, triggered
