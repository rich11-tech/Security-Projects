"""Generate a SYNTHETIC URL dataset so the pipeline runs out of the box.

IMPORTANT: this data is made from templates that mimic common phishing traits
(brand in subdomain, IP hosts, hyphen stuffing, risky TLDs...). Any model will
score very well on it because the patterns are the ones used to generate it.
Treat results on this file as a smoke test only, and replace it with a real
labelled dataset (see README) before drawing any conclusions.
"""
from __future__ import annotations

import argparse
import random
import string

import pandas as pd

WORDS = ["green", "north", "blue", "river", "stone", "bright", "city", "maple", "swift",
         "harbor", "lumen", "atlas", "cedar", "delta", "ember", "forge", "grove", "ivory",
         "juniper", "kite", "lotus", "mosaic", "nimbus", "orchid", "pebble", "quartz"]
NOUNS = ["shop", "labs", "news", "books", "travel", "studio", "cafe", "farm", "design",
         "health", "tools", "music", "garden", "foods", "bikes", "media"]
BRANDS = ["paypal", "apple", "microsoft", "amazon", "netflix", "natwest", "hsbc", "dhl", "royalmail"]
GOOD_TLDS = ["com", "com", "com", "org", "co.uk", "net", "io", "uk"]
BAD_TLDS = ["xyz", "top", "tk", "ml", "click", "work", "com", "net", "icu"]
BENIGN_PATHS = ["", "/", "/about", "/products/{n}", "/blog/{w}-{w2}", "/contact", "/login",
                "/account/settings", "/help/support", "/category/{w}/{n}", "/search?q={w}&page={n}"]
BAD_WORDS = ["login", "verify", "secure", "account", "update", "confirm", "signin", "billing"]


def _rand(rng, k=8):
    return "".join(rng.choices(string.ascii_lowercase + string.digits, k=k))


def benign(rng):
    host = f"{rng.choice(WORDS)}{rng.choice(NOUNS)}.{rng.choice(GOOD_TLDS)}"
    if rng.random() < 0.5:
        host = "www." + host
    path = rng.choice(BENIGN_PATHS).format(n=rng.randint(1, 9999), w=rng.choice(WORDS),
                                            w2=rng.choice(NOUNS))
    scheme = "https" if rng.random() < 0.9 else "http"
    return f"{scheme}://{host}{path}"


def phishing(rng):
    brand, word = rng.choice(BRANDS), rng.choice(BAD_WORDS)
    kind = rng.choice(["subdomain", "ip", "hyphens", "random", "punycode", "at", "plain"])
    tld = rng.choice(BAD_TLDS)
    if kind == "subdomain":
        host = f"{brand}.{word}.{rng.choice(WORDS)}-{_rand(rng, 5)}.{tld}"
    elif kind == "ip":
        host = ".".join(str(rng.randint(1, 254)) for _ in range(4))
    elif kind == "hyphens":
        host = f"{brand}-{word}-{rng.choice(WORDS)}-{rng.choice(BAD_WORDS)}.{tld}"
    elif kind == "random":
        host = f"{_rand(rng, rng.randint(10, 18))}.{tld}"
    elif kind == "punycode":
        host = f"xn--{brand}-{_rand(rng, 4)}.{tld}"
    elif kind == "at":
        host = f"{rng.choice(WORDS)}{rng.choice(NOUNS)}.com"
        return f"http://{host}@{_rand(rng, 6)}.{tld}/{word}"
    else:
        host = f"{rng.choice(WORDS)}{rng.choice(NOUNS)}.{tld}"
    path = rng.choice([f"/{word}", f"/{word}/{brand}", f"/{brand}/{word}.php?id={_rand(rng, 10)}",
                       f"/wp-content/{word}/index.html", ""])
    scheme = "https" if rng.random() < 0.45 else "http"      # phishing sites use HTTPS too
    return f"{scheme}://{host}{path}"


def generate(n: int = 4000, seed: int = 7, label_noise: float = 0.03) -> pd.DataFrame:
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        y = int(i % 2 == 0)
        rows.append((phishing(rng) if y else benign(rng), y))
    df = pd.DataFrame(rows, columns=["url", "label"]).sample(frac=1, random_state=seed)
    flip = df.sample(frac=label_noise, random_state=seed).index   # real labels are imperfect
    df.loc[flip, "label"] = 1 - df.loc[flip, "label"]
    return df.reset_index(drop=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/urls_sample.csv")
    ap.add_argument("--n", type=int, default=4000)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    df = generate(a.n, a.seed)
    df.to_csv(a.out, index=False)
    print(f"wrote {len(df)} synthetic URLs to {a.out}  (label 1 = phishing)")
