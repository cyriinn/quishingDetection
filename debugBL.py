from blacklist import load_phishtank_blacklist

bl = load_phishtank_blacklist("phishtankList.csv")

print("Is 'google.com' directly in blacklist?", "google.com" in bl)

print("\nFirst 50 blacklist entries that start with 'google.com':")
for x in sorted([v for v in bl if v.startswith("google.com")])[:50]:
    print(x)
