"""AEGIS command-line interface.

    python -m aegis.cli classify path/to/file.pdf
    python -m aegis.cli attack   path/to/file.pdf      # needs pikepdf
"""
import sys
import argparse
from .detector import get_detector


def _print_result(r):
    print()
    print(f"  VERDICT : {r['verdict'].upper()}")
    print(f"  file    : {r['size_kb']} KB, header {r['header']}")
    if r["flagged_by"]:
        print(f"  flagged by view(s): {', '.join(r['flagged_by'])}")
    print(f"  (clean false-positive budget epsilon = {r['epsilon']})")
    print("  per-view conformal test:")
    for v in r["views"]:
        mark = "REJECT" if v["rejects"] else "pass"
        print(f"    {v['view']:11s}  p={v['p_value']:.4f}  alpha={v['alpha']:.4f}  -> {mark}")
        if v["shap"]:
            top = ", ".join(f"{s['feature']}({s['contribution']:+.2f})" for s in v["shap"][:4])
            print(f"                 top evidence: {top}")
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aegis", description="AEGIS document-malware detector (PDF)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classify", help="classify a PDF file")
    c.add_argument("path")
    a = sub.add_parser("attack", help="run the budget-20 add-only evasion attack on a PDF (needs pikepdf)")
    a.add_argument("path")
    a.add_argument("--budget", type=int, default=20)
    args = ap.parse_args(argv)

    D = get_detector()
    raw = open(args.path, "rb").read()

    if args.cmd == "classify":
        _print_result(D.classify(raw))
    elif args.cmd == "attack":
        res = D.attack(raw, budget=args.budget)
        print()
        if res.get("trace") == []:
            print("  " + res.get("note", "nothing to attack"))
            return
        for s in res["trace"]:
            flag = "CAUGHT" if s["caught"] else "EVADED"
            print(f"  step {s['step']:2d}  {s['action']:22s}  p=({s['p_general']:.3f},{s['p_structural']:.3f})  {flag}")
        if res.get("still_caught"):
            print(f"\n  RESULT: still caught after {args.budget} add-only edits.\n")
        else:
            print(f"\n  RESULT: evaded at step {res.get('evaded_at_step')}.\n")


if __name__ == "__main__":
    main()
