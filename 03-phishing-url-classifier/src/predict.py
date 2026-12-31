"""Score URLs with a trained model.

    python src/predict.py "http://paypal.secure-login.example-abc.xyz/verify"
    python src/predict.py --file urls.txt
"""
from __future__ import annotations

import argparse

import joblib

from features import extract


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("urls", nargs="*")
    ap.add_argument("--file", help="text file with one URL per line")
    ap.add_argument("--model", default="models/phish_rf.joblib")
    ap.add_argument("--threshold", type=float, default=0.5)
    a = ap.parse_args()

    urls = list(a.urls)
    if a.file:
        urls += [l.strip() for l in open(a.file, encoding="utf-8") if l.strip()]
    if not urls:
        ap.error("give at least one URL or --file")

    model = joblib.load(a.model)
    probs = model.predict_proba(extract(urls))[:, 1]
    for u, p in sorted(zip(urls, probs), key=lambda t: -t[1]):
        verdict = "PHISHING?" if p >= a.threshold else "looks ok "
        print(f"{p:5.2f}  {verdict}  {u}")
    print("\nA lexical model only sees the URL text. It cannot know if a site is "
          "really malicious; treat scores as a triage signal, not a verdict.")


if __name__ == "__main__":
    main()
