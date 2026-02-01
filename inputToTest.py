from detector import check_url

print("Manual URL Testing")
print("Type 'q' to quit\n")

while True:
    url = input("Enter URL: ").strip()
    if url.lower() == "q":
        break

    verdict, score, indicators = check_url(url)
    
    print("\nResult :", verdict)
    print("Score  :", score)
    
    if indicators:
        print("Indicators:")
        for i in indicators:
            print("-", i)
    
    print("=" * 40)
