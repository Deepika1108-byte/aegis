"""Problem-space PDF edits for the veto-aware attacker, realized on real files with pikepdf.
All edits are add-only (append benign content), matching the H.I.D.E. v2 threat model.
Each returns new PDF bytes; re-extract with extract.py to get the true resulting features.
"""
import io, pikepdf
from pikepdf import Pdf, Dictionary, Array, Name, Stream


def _persist_bucket(pdf):
    """A referenced array in the catalog so appended dummy objects survive save (not garbage-collected)."""
    if "/HideBucket" not in pdf.Root:
        pdf.Root.HideBucket = pdf.make_indirect(Array([]))
    return pdf.Root.HideBucket


def add_objects(pdf, n):
    b = _persist_bucket(pdf)
    for _ in range(n):
        b.append(pdf.make_indirect(Dictionary(Type=Name("/HideDummy"))))


def add_streams(pdf, n):
    b = _persist_bucket(pdf)
    for _ in range(n):
        b.append(pdf.make_indirect(Stream(pdf, b"benign padding content")))


def add_pages(pdf, n):
    for _ in range(n):
        pdf.add_blank_page(page_size=(200, 200))


def add_images(pdf, n):
    """Add n 1x1 image XObjects into the first page's resources (so they count as images)."""
    if len(pdf.pages) == 0:
        pdf.add_blank_page(page_size=(200, 200))
    pg = pdf.pages[0]
    res = pg.get("/Resources")
    if res is None:
        pg.Resources = Dictionary()
        res = pg.Resources
    xo = res.get("/XObject")
    if xo is None:
        res.XObject = Dictionary()
        xo = res.XObject
    for i in range(n):
        img = Stream(pdf, b"\x00")
        img.Type = Name("/XObject"); img.Subtype = Name("/Image")
        img.Width = 1; img.Height = 1; img.BitsPerComponent = 8
        img.ColorSpace = Name("/DeviceGray")
        xo[Name(f"/HideImg{i}")] = pdf.make_indirect(img)


def set_metadata(pdf, title_chars=0, extra_chars=0):
    with pdf.open_metadata() as m:
        if title_chars:
            m["dc:title"] = "b" * title_chars
        if extra_chars:
            m["dc:description"] = "b" * extra_chars
    try:
        if title_chars:
            pdf.docinfo[Name("/Title")] = "b" * title_chars
    except Exception:
        pass


def set_header(pdf, ver="1.7"):
    pdf.remove_unreferenced_resources()
    return ver  # applied at save time via min_version


def _save(pdf, min_ver=None, pad_kb=0):
    buf = io.BytesIO()
    kw = {}
    if min_ver:
        kw["min_version"] = min_ver
    pdf.save(buf, **kw)
    data = buf.getvalue()
    if pad_kb:
        data = data + b"\n%% " + b" " * int(pad_kb * 1024)
    return data


# ---- one atomic edit applied to raw bytes -> new bytes ----
def apply_edit(raw: bytes, kind: str, m: int = 1) -> bytes:
    pdf = Pdf.open(io.BytesIO(raw))
    minver = None
    pad = 0
    if kind == "obj":
        add_objects(pdf, m)
    elif kind == "stream":
        add_streams(pdf, m)
    elif kind == "page":
        add_pages(pdf, m)
    elif kind == "image":
        add_images(pdf, m)
    elif kind == "meta":
        set_metadata(pdf, extra_chars=64 * m)
    elif kind == "title":
        set_metadata(pdf, title_chars=8 * m)
    elif kind == "pad":
        pad = 10 * m
    elif kind == "header":
        minver = "1.7"
    else:
        raise ValueError(kind)
    return _save(pdf, min_ver=minver, pad_kb=pad)


if __name__ == "__main__":
    import sys, os
    sys.path.insert(0, os.path.dirname(__file__))
    from extract import extract
    import tempfile
    src = sys.argv[1]
    raw = open(src, "rb").read()
    base = extract(src)
    print("base: obj=%d stream=%d images=%d pages=%d size=%d" %
          (base["obj"], base["stream"], base["images"], base["pages"], base["pdfsize"]))
    for kind, m in [("obj", 16), ("stream", 4), ("page", 1), ("image", 4), ("pad", 4)]:
        try:
            nb = apply_edit(raw, kind, m)
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as t:
                t.write(nb); tp = t.name
            f = extract(tp); os.unlink(tp)
            print(f"after {kind}x{m}: obj=%d stream=%d images=%d pages=%d size=%d  (Δobj=%+d Δstream=%+d Δimg=%+d)" %
                  (f["obj"], f["stream"], f["images"], f["pages"], f["pdfsize"],
                   f["obj"] - base["obj"], f["stream"] - base["stream"], f["images"] - base["images"]))
        except Exception as e:
            print(f"{kind}x{m}: FAILED {type(e).__name__}: {e}")
