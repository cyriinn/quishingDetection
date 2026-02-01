INPUT_CSV = "trancoList.csv"
OUTPUT_TXT = "datasets/benign_400.txt"
MAX_URLS = 400

benign_urls = []

with open(INPUT_CSV, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue

        # line format: rank,domain
        try:
            rank, domain = line.split(",", 1)
        except ValueError:
            continue

        url = f"https://{domain.strip()}"
        benign_urls.append(url)

        if len(benign_urls) >= MAX_URLS:
            break

with open(OUTPUT_TXT, "w", encoding="utf-8") as f:
    for url in benign_urls:
        f.write(url + "\n")

print(f"[OK] Generated {len(benign_urls)} benign URLs")
