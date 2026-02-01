import csv

INPUT_FILE = "phishTank-Dataset.csv"
OUTPUT_FILE = "datasets/phishtank_300.txt"
MAX_URLS = 300

urls = []

with open(INPUT_FILE, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)

    for row in reader:
        url = row.get("url")

        if url:
            urls.append(url.strip())

        if len(urls) >= MAX_URLS:
            break

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    for u in urls:
        f.write(u + "\n")

print(f"Saved {len(urls)} URLs to {OUTPUT_FILE}")
