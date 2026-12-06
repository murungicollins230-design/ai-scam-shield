r"""Evaluate the rules engine against data/testset.json.

Usage:  .venv\Scripts\python.exe eval.py
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from app.rules.engine import analyze  # noqa: E402


def binary(verdict: str) -> bool:
    return verdict != "Looks Safe"


def report(items, title: str) -> None:
    tp = fp = fn = tn = 0
    band_ok = 0
    misses = []
    for it in items:
        r = analyze(it["text"])
        expected_scam = it["label"] == "scam"
        predicted = binary(r["verdict"])
        if expected_scam and predicted:
            tp += 1
        elif expected_scam and not predicted:
            fn += 1
        elif not expected_scam and predicted:
            fp += 1
        else:
            tn += 1
        hit = r["verdict"] == it["expected_risk"]
        band_ok += hit
        if not hit or (expected_scam != predicted):
            misses.append((it["id"], it["expected_risk"], r["verdict"], r["score"],
                           expected_scam, predicted))

    n = len(items)
    acc = (tp + tn) / n
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0

    print(f"\n=== {title} (n={n}) ===")
    print(f"  flag accuracy : {acc:.1%}  ({tp + tn}/{n})")
    print(f"  precision     : {prec:.1%}")
    print(f"  recall        : {rec:.1%}")
    print(f"  f1            : {f1:.1%}")
    print(f"  exact band    : {band_ok / n:.1%}  ({band_ok}/{n})")
    print(f"  misses        : {len(misses)}")
    for mid, exp, got, score, es, ps in misses:
        kind = "BAND" if exp != got else "BINARY"
        print(f"    {mid:4} {kind:6} expected {exp:12} got {got:12} score {score:3}"
              f"  (scam={es}, flagged={ps})")


def main() -> None:
    data = json.loads((ROOT / "data" / "testset.json").read_text(encoding="utf-8"))
    report(data, "ROUND 1 - ALL")
    report([d for d in data if d["split"] == "dev"], "ROUND 1 - DEV (tuned on)")
    report([d for d in data if d["split"] == "holdout"], "ROUND 1 - HOLDOUT")

    r2_path = ROOT / "data" / "testset_round2.json"
    if r2_path.exists():
        r2 = json.loads(r2_path.read_text(encoding="utf-8"))
        report(r2, "ROUND 2 - FRESH PROBES (written after tuning)")


if __name__ == "__main__":
    main()
