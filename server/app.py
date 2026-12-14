"""AEGIS local web server.

Runs the REAL detector on an uploaded document:
    POST /api/classify  (multipart 'file')  -> verdict + per-view p-values + SHAP
                                                (PDF, .doc or .xls)
    POST /api/attack    (multipart 'file')  -> budget-20 evasion attack trace (PDF only)

Run:  python run.py     (from the repo root)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, request, jsonify, send_from_directory
from aegis import route

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_MB = 25

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024

# Build the PDF detector at startup; Office detectors are built on first use.
PDF = route._get_pdf()


@app.get("/")
def index():
    return send_from_directory(STATIC, "index.html")


@app.get("/meta")
def meta():
    return jsonify(dict(
        pdf=dict(alpha_general=PDF.det.alphas[0], alpha_structural=PDF.det.alphas[1],
                 epsilon=PDF.det.alphas[0] + PDF.det.alphas[1], oneway=PDF.oneway,
                 normalised=bool(getattr(PDF, "normalised", False))),
    ))


def _read():
    if "file" not in request.files:
        return None, None, ("no file uploaded", 400)
    up = request.files["file"]
    raw = up.read()
    if not raw:
        return None, None, ("empty file", 400)
    return up.filename or "upload", raw, None


@app.post("/api/classify")
def classify():
    name, raw, err = _read()
    if err:
        return jsonify(error=err[0]), err[1]
    try:
        return jsonify(route.classify(name, raw))
    except ValueError as e:
        return jsonify(error=str(e)), 415
    except Exception as e:
        return jsonify(error=f"could not parse file: {e}"), 422


@app.post("/api/attack")
def attack():
    name, raw, err = _read()
    if err:
        return jsonify(error=err[0]), err[1]
    if route.detect_kind(raw) != "pdf":
        return jsonify(error="the evasion-attack demo is implemented for PDF only"), 415
    try:
        return jsonify(route._get_pdf().attack(raw))
    except ImportError:
        return jsonify(error="the attack demo needs pikepdf:  pip install pikepdf"), 501
    except Exception as e:
        return jsonify(error=f"attack failed: {e}"), 422


def run(host="127.0.0.1", port=7860):
    print(f"\n  AEGIS is running at  http://{host}:{port}\n  (Ctrl+C to stop)\n", flush=True)
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    run()
