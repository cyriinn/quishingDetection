from collections import Counter

from detector import check_url
from heuristics_model import (
    calculate_phishing_score,
    load_dns_cache,
    save_dns_cache,
)
from domain_age import load_cache as load_whois_cache, save_cache as save_whois_cache

def load_urls(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]

def compute_metrics(tp, fp, tn, fn):
    total = max(tp + fp + tn + fn, 1)
    acc = (tp + tn) / total
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec) / max(prec + rec, 1e-12)
    return acc, prec, rec, f1

def print_report(title, tp, fp, tn, fn):
    acc, prec, rec, f1 = compute_metrics(tp, fp, tn, fn)

    print(f"\n=== {title} ===")
    print("Confusion Matrix")
    print("----------------")
    print(f"TP: {tp}")
    print(f"FP: {fp}")
    print(f"TN: {tn}")
    print(f"FN: {fn}")

    print("\nMetrics")
    print("-------")
    print(f"Accuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1       : {f1:.4f}")

    return acc, prec, rec, f1

def evaluate_heuristic_only(dataset, threshold: int):
    TP = FP = TN = FN = 0
    for url, y_true in dataset:
        score, _ = calculate_phishing_score(
            url,
            blacklist=None,
            use_network_features=True,  # keep DNS + WHOIS ON
        )
        y_pred = (score >= threshold)

        if y_pred and y_true:
            TP += 1
        elif y_pred and not y_true:
            FP += 1
        elif (not y_pred) and (not y_true):
            TN += 1
        else:
            FN += 1
    return TP, FP, TN, FN

def evaluate_detector(dataset):
    TP = FP = TN = FN = 0
    for url, y_true in dataset:
        verdict, _, _ = check_url(url)
        y_pred = verdict.startswith("PHISHING") or verdict.startswith("SUSPICIOUS")

        if y_pred and y_true:
            TP += 1
        elif y_pred and not y_true:
            FP += 1
        elif (not y_pred) and (not y_true):
            TN += 1
        else:
            FN += 1
    return TP, FP, TN, FN

def false_negative_diagnostics(dataset, threshold: int, top_n: int = 20):
    fn_list = []
    for url, y_true in dataset:
        score, notes = calculate_phishing_score(url, blacklist=None, use_network_features=True)
        y_pred = (score >= threshold)
        if (not y_pred) and y_true:
            fn_list.append((score, url, notes))

    fn_list.sort(key=lambda x: x[0], reverse=True)

    print(f"\n--- Heuristic Only FN Diagnostics (threshold={threshold}) ---")
    print(f"Total FN: {len(fn_list)}")

    print(f"\nTop {top_n} False Negatives (highest scores but still missed):")
    for s, u, n in fn_list[:top_n]:
        print(f"\nScore={s} URL={u}")
        for item in n:
            print(" -", item)

    cnt = Counter([s for s, _, _ in fn_list])
    print("\nFN score distribution (highest scores shown):")
    for k in sorted(cnt.keys(), reverse=True)[:15]:
        print(f"score={k}: {cnt[k]}")

def threshold_sweep_for_accuracy(dataset, min_thr=3, max_thr=12):
    best = None
    for thr in range(min_thr, max_thr + 1):
        TP, FP, TN, FN = evaluate_heuristic_only(dataset, threshold=thr)
        acc, prec, rec, f1 = compute_metrics(TP, FP, TN, FN)
        if best is None or acc > best["acc"]:
            best = {
                "thr": thr,
                "TP": TP, "FP": FP, "TN": TN, "FN": FN,
                "acc": acc, "prec": prec, "rec": rec, "f1": f1
            }
    return best

def main():
    load_dns_cache()
    load_whois_cache()

    print("Loading datasets...")
    openphish = load_urls("datasets/openphish_300.txt")
    phishtank = load_urls("datasets/phishtank_300.txt")
    benign = load_urls("datasets/benign_400.txt")

    phishing_urls = openphish + phishtank
    dataset = [(u, True) for u in phishing_urls] + [(u, False) for u in benign]

    print(f"[Total URLs: {len(dataset)} (phish={len(phishing_urls)}, benign={len(benign)})")

    # Your current default threshold behavior (WARN_LIMIT=7 treated as phishing)
    DEFAULT_THRESHOLD = 7

    # 1) Heuristic-only (default threshold)
    TP, FP, TN, FN = evaluate_heuristic_only(dataset, threshold=DEFAULT_THRESHOLD)
    print_report("Heuristic Only (DNS+WHOIS ON, cached)", TP, FP, TN, FN)

    # 2) Heuristic + blacklist (detector)
    TP, FP, TN, FN = evaluate_detector(dataset)
    print_report("Heuristic + Blacklist (Detector)", TP, FP, TN, FN)

    # 3) Threshold sweep to maximize ACCURACY (heuristic-only)
    best = threshold_sweep_for_accuracy(dataset, min_thr=3, max_thr=12)
    print("\n=== Best Heuristic-Only Threshold for ACCURACY ===")
    print(f"Best threshold: {best['thr']}")
    print(f"Accuracy : {best['acc']:.4f}")
    print(f"Precision: {best['prec']:.4f}")
    print(f"Recall   : {best['rec']:.4f}")
    print(f"F1       : {best['f1']:.4f}")
    print(f"TP={best['TP']} FP={best['FP']} TN={best['TN']} FN={best['FN']}")

    # 4) FN diagnostics at default threshold AND best threshold
    false_negative_diagnostics(dataset, threshold=DEFAULT_THRESHOLD, top_n=20)
    false_negative_diagnostics(dataset, threshold=best["thr"], top_n=20)

    # Save caches after evaluation
    save_dns_cache()
    save_whois_cache()
    print("\n[+] Saved DNS cache to dns_cache.json and WHOIS cache to whois_age_cache.json")

if __name__ == "__main__":
    main()
