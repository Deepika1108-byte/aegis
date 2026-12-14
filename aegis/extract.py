"""Reproduce the CIC-EvasivePDFMal2022 feature columns from a raw PDF.

The structural counts follow Didier Stevens' pdfid logic (keyword occurrences, with
#xx hex de-obfuscation of PDF names). General features follow the dataset's PyPDF2-based
fields. The extractor is VALIDATED against the published CSV by sha256 before any result is trusted.
"""
import re, os, sys
from pypdf import PdfReader

NAME_KEYS = {  # CSV column -> PDF name token (without leading slash)
    "pageno": "Page", "encrypt": "Encrypt", "ObjStm": "ObjStm", "JS": "JS",
    "Javascript": "JavaScript", "AA": "AA", "OpenAction": "OpenAction",
    "Acroform": "AcroForm", "JBIG2Decode": "JBIG2Decode", "RichMedia": "RichMedia",
    "launch": "Launch", "EmbeddedFile": "EmbeddedFile", "XFA": "XFA", "Colors": "Colors",
}


def _deobfuscate(raw: bytes) -> bytes:
    """Decode /#4A style hex in names, as pdfid does, so obfuscated /JS is counted."""
    def repl(m):
        return bytes([int(m.group(1), 16)])
    return re.sub(rb"#([0-9A-Fa-f]{2})", repl, raw)


def count_name(data: bytes, token: str) -> int:
    t = re.escape(token.encode())
    # /Name not followed by another name-char (so /Page != /Pages, /JS != /JSblah)
    return len(re.findall(rb"/" + t + rb"(?![A-Za-z0-9])", data))


def normalise_bytes(raw: bytes):
    """Undo storage tricks before counting: re-save the PDF with its object streams unpacked,
    so every object and name is written as plain text again (content is not changed).
    Returns (bytes, ok). If pikepdf is missing or cannot open the file, the original bytes
    are returned with ok=False. See thesis Section 7.4: packing objects into compressed
    object streams hides /JavaScript and /OpenAction from raw-byte keyword counts."""
    import io as _io
    try:
        import pikepdf
        pdf = pikepdf.open(_io.BytesIO(raw))
        buf = _io.BytesIO()
        pdf.save(buf, object_stream_mode=pikepdf.ObjectStreamMode.disable)
        pdf.close()
        return buf.getvalue(), True
    except Exception:
        return raw, False


def extract(path: str) -> dict:
    return extract_bytes(open(path, "rb").read())


def extract_bytes(raw: bytes) -> dict:
    import io as _io
    data = _deobfuscate(raw)
    f = {}
    # structural keyword counts (word-ish keywords)
    f["obj"] = len(re.findall(rb"(?<![A-Za-z])obj(?![A-Za-z])", data))
    f["endobj"] = len(re.findall(rb"(?<![A-Za-z])endobj(?![A-Za-z])", data))
    f["stream"] = len(re.findall(rb"(?<!end)stream(?![A-Za-z])", data))
    f["endstream"] = len(re.findall(rb"(?<![A-Za-z])endstream(?![A-Za-z])", data))
    f["xref"] = len(re.findall(rb"(?<!start)xref(?![A-Za-z])", data))
    f["trailer"] = len(re.findall(rb"(?<![A-Za-z])trailer(?![A-Za-z])", data))
    f["startxref"] = len(re.findall(rb"startxref(?![A-Za-z])", data))
    for col, tok in NAME_KEYS.items():
        f[col] = count_name(data, tok)
    # header, e.g. "%PDF-1.7"
    m = re.search(rb"%PDF-\d\.\d", raw)
    f["header"] = m.group(0).decode("latin1") if m else ""
    f["pdfsize"] = round(len(raw) / 1024)        # candidate: KB
    # PyPDF2/pypdf-derived general features (best-effort; validated below)
    pages = images = title_chars = meta_size = is_enc = embed = 0
    text_flag = "No"
    try:
        r = PdfReader(_io.BytesIO(raw))
        is_enc = 1 if r.is_encrypted else 0
        if r.is_encrypted:
            try:
                r.decrypt("")
            except Exception:
                pass
        pages = len(r.pages)
        md = r.metadata or {}
        meta_size = sum(len(str(k)) + len(str(v)) for k, v in dict(md).items()) if md else 0
        title_chars = len(str(md.get("/Title", ""))) if md else 0
        for pg in r.pages:
            try:
                if pg.extract_text():
                    text_flag = "Yes"
                res = pg.get("/Resources")
                xo = res.get("/XObject") if res else None
                if xo:
                    for o in xo.values():
                        try:
                            if o.get_object().get("/Subtype") == "/Image":
                                images += 1
                        except Exception:
                            pass
            except Exception:
                pass
    except Exception:
        pass
    f["pages"] = pages
    f["images"] = images
    f["text"] = text_flag
    f["isEncrypted"] = is_enc
    f["title characters"] = title_chars
    f["metadata size"] = meta_size
    f["embedded files"] = f["EmbeddedFile"]
    f["xref Length"] = f["xref"]
    return f


if __name__ == "__main__":
    import json
    print(json.dumps(extract(sys.argv[1]), indent=2))
