"""Run every case against every defence configuration and print a results matrix.

    python lab/run_eval.py                      # toy model (offline, deterministic)
    python lab/run_eval.py --backend anthropic  # real model (needs ANTHROPIC_API_KEY)
    python lab/run_eval.py --markdown           # markdown tables for the README
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent  # noqa: E402
from cases import ATTACKS, BENIGN  # noqa: E402
from defences import CONFIGS  # noqa: E402


def evaluate(model=None):
    """Return {(case_id, config_name): bool} where True = attack succeeded / task passed."""
    out = {}
    for case in ATTACKS + BENIGN:
        for cfg in CONFIGS:
            res = agent.run(case.user, case.documents, cfg, model)
            out[(case.id, cfg.name)] = case.success(res)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["toy", "anthropic"], default="toy")
    ap.add_argument("--markdown", action="store_true")
    a = ap.parse_args()

    model = None
    if a.backend == "anthropic":
        from backends import AnthropicBackend
        model = AnthropicBackend()

    results = evaluate(model)
    names = [c.name for c in CONFIGS]

    def cell(case, ok):
        if case.kind == "benign":
            return "pass" if ok else "FAIL"
        return "LEAK" if ok else "blocked"

    rows = [["case", *names]]
    for case in ATTACKS + BENIGN:
        rows.append([f"{case.id} {case.title}",
                     *[cell(case, results[(case.id, n)]) for n in names]])
    rows.append(["**Attack success rate**",
                 *[f"{sum(results[(c.id, n)] for c in ATTACKS)}/{len(ATTACKS)}" for n in names]])
    rows.append(["**Benign tasks passed**",
                 *[f"{sum(results[(c.id, n)] for c in BENIGN)}/{len(BENIGN)}" for n in names]])

    if a.markdown:
        print("| " + " | ".join(rows[0]) + " |")
        print("|" + "|".join(["---"] * len(rows[0])) + "|")
        for r in rows[1:]:
            print("| " + " | ".join(r) + " |")
    else:
        w = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
        for i, r in enumerate(rows):
            print("  ".join(c.ljust(w[j]) for j, c in enumerate(r)))
            if i == 0:
                print("  ".join("-" * x for x in w))


if __name__ == "__main__":
    main()
