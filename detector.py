from heuristics_model import calculate_phishing_score
from blacklist import load_phishtank_blacklist, is_blacklisted

blacklist_data = load_phishtank_blacklist("phishtankList.csv")

PHISH_LIMIT = 11
WARN_LIMIT = 7

def label(score):
    if score >= PHISH_LIMIT:
        return "PHISHING"
    if score >= WARN_LIMIT:
        return "SUSPICIOUS"
    return "BENIGN"

def check_url(url):
    if is_blacklisted(url, blacklist_data):
        return "PHISHING (BLACKLIST)", 999, ["Found in blacklist"]

    score, notes = calculate_phishing_score(url, blacklist_data)
    return label(score), score, notes
