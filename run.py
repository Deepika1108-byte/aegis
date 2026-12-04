#!/usr/bin/env python3
"""Launch the AEGIS local web app.

    python run.py                 # http://127.0.0.1:7860
    python run.py --port 8000
"""
import argparse
from server.app import run

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7860)
    a = ap.parse_args()
    run(host=a.host, port=a.port)
