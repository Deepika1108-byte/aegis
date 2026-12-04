"""AEGIS command-line interface.

    python -m aegis.cli classify path/to/file.pdf      # PDF, .doc or .xls
    python -m aegis.cli attack   path/to/file.pdf      # PDF only (needs pikepdf)
    python -m aegis.cli selftest-office  /dir/of/real/office/files
"""
import argparse
from . import route


def _print_result(r, name):
    print()
    print(f"  VERDICT : {r['verdict'].upper()}   [{r.get('kind', '?')}]")
    if r.get("size_kb"):
        print(f"  file    : {name}  ({r['size_kb']} KB, header {r.get('header', '')})")
    else:
        print(f"  file    : {name}")
    if r["flagged_by"]:
        print(f"  flagged by view(s): {', '.join(r['flagged_by'])}")
    print(f"  (clean false-positive budget epsilon = {r['epsilon']})")
    for v in r["views"]:
        mark = "REJECT" if v["rejects"] else "pass"
        print(f"    {v['view']:11s}  p={v['p_value']:.4f}  alpha={v['alpha']:.4f}  -> {mark}")
        if v["shap"]:
            top = ", ".join(f"{s['feature']}({s['contribution']:+.2f})" for s in v["shap"][:4])
            print(f"                 top evidence: {top}")
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aegis", description="AEGIS document-malware detector")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classify", help="classify a PDF, .doc or .xls file")
    c.add_argument("path")
    a = sub.add_parser("attack", help="budget-20 add-only evasion attack on a PDF (needs pikepdf)")
    a.add_argument("path")
    a.add_argument("--budget", type=int, default=20)
    st = sub.add_parser("selftest-office", help="validate live Office features against the training rows")
    st.add_argument("dir")
    args = ap.parse_args(argv)

    if args.cmd == "selftest-office":
        from . import selftest
        selftest.run(args.dir)
        return

    import os
    raw = open(args.path, "rb").read()
    name = os.path.basename(args.path)

    if args.cmd == "classify":
        _print_result(route.classify(name, raw), name)
    elif args.cmd == "attack":
        if route.detect_kind(raw) != "pdf":
            print("\n  The evasion-attack demo is implemented for PDF only.\n")
            return
        D = route._get_pdf()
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
