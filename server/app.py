"""AEGIS local web server.

Serves the single-page UI and two JSON endpoints that run the REAL detector on
an uploaded PDF:
    POST /api/classify   (multipart 'file')  -> verdict + per-view p-values + SHAP
    POST /api/attack     (multipart 'file')  -> budget-20 evasion attack trace

Run:  python run.py     (from the repo root)
"""
import os
import sys
import io

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, request, jsonify, send_from_directory
from aegis.detector import get_detector

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_MB = 25

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024

# Build the detector once, at startup (takes a few seconds).
DET = get_detector()


@app.get("/")
def index():
    return send_from_directory(STATIC, "index.html")


@app.get("/meta")
def meta():
    return jsonify(dict(
        epsilon=DET.det.alphas[0] + DET.det.alphas[1],
        alpha_general=DET.det.alphas[0],
        alpha_structural=DET.det.alphas[1],
        oneway=DET.oneway,
    ))


def _read_pdf():
    if "file" not in request.files:
        return None, ("no file uploaded", 400)
    up = request.files["file"]
    raw = up.read()
    if not raw:
        return None, ("empty file", 400)
    if raw[:5] != b"%PDF-":
        return None, ("this build classifies PDF files only (file does not start with %PDF-)", 415)
    return raw, None


@app.post("/api/classify")
def classify():
    raw, err = _read_pdf()
    if err:
        return jsonify(error=err[0]), err[1]
    try:
        return jsonify(DET.classify(raw))
    except Exception as e:
        return jsonify(error=f"could not parse file: {e}"), 422


@app.post("/api/attack")
def attack():
    raw, err = _read_pdf()
    if err:
        return jsonify(error=err[0]), err[1]
    try:
        return jsonify(DET.attack(raw))
    except ImportError:
        return jsonify(error="the attack demo needs pikepdf:  pip install pikepdf"), 501
    except Exception as e:
        return jsonify(error=f"attack failed: {e}"), 422


def run(host="127.0.0.1", port=7860):
    print(f"\n  AEGIS is running at  http://{host}:{port}\n  (Ctrl+C to stop)\n", flush=True)
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    run()
