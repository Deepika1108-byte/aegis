# Runs the real AEGIS pipeline (PDF + Word/Excel). Works on Hugging Face Spaces
# (Docker SDK, port 7860) and any container host. Render uses render.yaml instead.
FROM python:3.11-slim

WORKDIR /app

# (pikepdf/oletools install from wheels; no extra system packages needed)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PORT=7860
EXPOSE 7860

# -w 1: build the detector once in the master, then serve.
# -t 300: generous worker timeout for the first (cold) classification.
CMD gunicorn server.app:app -b 0.0.0.0:${PORT:-7860} -w 1 -t 300
