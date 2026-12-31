"""Generate simulated authentication logs with injected attacks.

The data is SIMULATED. Real-world logs are messier, so treat the results as a
demonstration of the pipeline, not as a benchmark of detection quality.

Normal behaviour
    Each user logs in from their own home IP/country, mostly in working hours,
    with a small failure rate (typos).

Injected attacks (labelled in the `is_attack` column, used for evaluation only)
    brute_force          one IP hammering one account with many failures
    credential_stuffing  one IP trying many different accounts
    odd_hour_foreign     a valid login from a new country at 03:00
"""
from __future__ import annotations

import argparse

import numpy as np
import pandas as pd

COUNTRIES = ["GB", "GB", "GB", "GB", "IE", "DE", "FR", "US"]
FOREIGN = ["RU", "CN", "BR", "NG", "VN"]


def _ip(rng: np.random.Generator) -> str:
    return ".".join(str(int(x)) for x in rng.integers(1, 255, size=4))


def generate(n_users: int = 200, days: int = 14, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    start = pd.Timestamp("2026-01-05 00:00:00")

    users = [f"user{i:03d}" for i in range(n_users)]
    home_ip = {u: _ip(rng) for u in users}
    home_country = {u: rng.choice(COUNTRIES) for u in users}

    rows = []

    # --- normal traffic -------------------------------------------------
    for d in range(days):
        for u in users:
            n_logins = rng.poisson(2.5)
            for _ in range(n_logins):
                hour = int(np.clip(rng.normal(13, 3.5), 6, 22))
                ts = start + pd.Timedelta(days=d, hours=hour,
                                          minutes=int(rng.integers(0, 60)),
                                          seconds=int(rng.integers(0, 60)))
                rows.append((ts, u, home_ip[u], home_country[u],
                             int(rng.random() > 0.03), 0, "normal"))

    # --- attacks ---------------------------------------------------------
    n_brute, n_stuff, n_odd = 6, 4, 8
    for _ in range(n_brute):
        ip, victim = _ip(rng), str(rng.choice(users))
        t0 = start + pd.Timedelta(days=int(rng.integers(0, days)),
                                  hours=int(rng.integers(0, 24)),
                                  minutes=int(rng.integers(0, 50)))
        for k in range(int(rng.integers(30, 80))):
            rows.append((t0 + pd.Timedelta(seconds=4 * k), victim, ip,
                         str(rng.choice(FOREIGN)), 0, 1, "brute_force"))

    for _ in range(n_stuff):
        ip = _ip(rng)
        t0 = start + pd.Timedelta(days=int(rng.integers(0, days)),
                                  hours=int(rng.integers(0, 24)),
                                  minutes=int(rng.integers(0, 50)))
        for k in range(int(rng.integers(20, 50))):
            rows.append((t0 + pd.Timedelta(seconds=10 * k), str(rng.choice(users)),
                         ip, str(rng.choice(FOREIGN)),
                         int(rng.random() > 0.97), 1, "credential_stuffing"))

    for _ in range(n_odd):
        victim = str(rng.choice(users))
        ts = start + pd.Timedelta(days=int(rng.integers(0, days)), hours=3,
                                  minutes=int(rng.integers(0, 59)))
        rows.append((ts, victim, _ip(rng), str(rng.choice(FOREIGN)), 1, 1,
                     "odd_hour_foreign"))

    df = pd.DataFrame(rows, columns=["timestamp", "user", "src_ip", "country",
                                     "success", "is_attack", "attack_type"])
    return df.sort_values("timestamp").reset_index(drop=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="data/auth_logs.csv")
    ap.add_argument("--users", type=int, default=200)
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    out = generate(a.users, a.days, a.seed)
    out.to_csv(a.out, index=False)
    print(f"wrote {len(out):,} events ({out.is_attack.sum():,} attack events) to {a.out}")
