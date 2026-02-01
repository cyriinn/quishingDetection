from heuristics_model import phishing_score

def load_urls(path):
    with open(path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]

phishing_urls = (
    load_urls("datasets/openphish_300.txt") +
    load_urls("datasets/phishtank_300.txt")
)

benign_urls = load_urls("datasets/benign_400.txt")

phish_scores = []
benign_scores = []

print("[*] Calculating phishing scores...")

for url in phishing_urls:
    score, _ = phishing_score(url)
    phish_scores.append(score)

print("[*] Calculating benign scores...")

for url in benign_urls:
    score, _ = phishing_score(url)
    benign_scores.append(score)

print("\n=== SCORE DISTRIBUTION ===")
print("PHISHING:")
print(" min:", min(phish_scores))
print(" max:", max(phish_scores))
print(" avg:", sum(phish_scores)/len(phish_scores))

print("\nBENIGN:")
print(" min:", min(benign_scores))
print(" max:", max(benign_scores))
print(" avg:", sum(benign_scores)/len(benign_scores))
