import csv
from urllib.parse import urlparse
import tldextract

tld = tldextract.TLDExtract(suffix_list_urls=[])

def normalize_url(url):
    url = url.strip().lower()
    parsed = urlparse(url)

    ext = tld(url)
    if not ext.registered_domain:
        return None

    path = parsed.path.rstrip("/")

    # IMPORTANT: skip entries with empty path (too broad, causes false positives)
    if not path:
        return None

    return f"{ext.registered_domain}{path}"


def load_phishtank_blacklist(csv_path):
    blacklist = set()

    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("verified", "").lower() == "yes":
                url = row.get("url", "")
                norm = normalize_url(url)
                if norm:
                    blacklist.add(norm)

    print(f"[+] Loaded {len(blacklist)} phishing URLs")
    return blacklist

def is_blacklisted(url, blacklist):
    norm = normalize_url(url)
    if not norm:
        return False

    for b in blacklist:
        if norm == b or norm.startswith(b + "/"):
            return True
    return False