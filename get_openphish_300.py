import requests

# URL of OpenPhish feed
OPENPHISH_FEED = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"

def get_openphish_300(output_file="datasets/openphish_300.txt"):
    resp = requests.get(OPENPHISH_FEED)
    urls = [line.strip() for line in resp.text.splitlines() if line.strip()]
    
    # Take first 300 URLs
    urls_300 = urls[:300]
    
    with open(output_file, "w", encoding="utf-8") as f:
        for url in urls_300:
            f.write(url + "\n")
    
    print(f"[+] Saved {len(urls_300)} OpenPhish URLs to {output_file}")

if __name__ == "__main__":
    get_openphish_300()
