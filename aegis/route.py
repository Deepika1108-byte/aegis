"""Pick the right detector for an uploaded file and classify it.

PDF (%PDF-) -> the PDF detector; OLE .doc/.xls -> the Word/Excel detector.
OOXML .docx/.xlsx (zip) is not supported in this build.
"""
import olefile
from .detector import get_detector as _get_pdf
from .office_detector import AegisOffice
from .office_extract import structure_view

_OFFICE = {}


def _office(fmt, verbose=True):
    if fmt not in _OFFICE:
        _OFFICE[fmt] = AegisOffice(fmt, verbose=verbose)
    return _OFFICE[fmt]


def detect_kind(data):
    if data[:5] == b"%PDF-":
        return "pdf"
    if olefile.isOleFile(data):
        return "ole"
    if data[:2] == b"PK":
        return "ooxml"
    return "unknown"


def classify(name, data):
    kind = detect_kind(data)
    if kind == "pdf":
        r = _get_pdf().classify(data)
        r["kind"] = "pdf"
        return r
    if kind == "ole":
        s = structure_view(data)
        fmt = "word" if s.get("s_is_word") else ("excel" if s.get("s_is_excel") else None)
        if fmt is None:
            raise ValueError("this OLE file is neither a Word document nor an Excel workbook")
        r = _office(fmt).classify(name, data)
        r["kind"] = fmt
        return r
    if kind == "ooxml":
        raise ValueError("this build supports PDF and legacy OLE .doc/.xls; modern .docx/.xlsx (OOXML) is not supported yet")
    raise ValueError("unsupported file type (expected a PDF or an OLE .doc/.xls)")


def warm(formats=("word", "excel")):
    """Pre-build the Office detectors (optional; otherwise built on first use)."""
    for f in formats:
        _office(f)
