"""Pick the right detector for an uploaded file and classify it.

PDF (%PDF-)              -> the PDF detector (two-view veto)
OLE .doc/.xls           -> the Word/Excel two-view detector, unless the file has no active
                           content at all (see _no_active_content), in which case it is
                           reported benign without scoring
OOXML .docx/.xlsx (zip) -> the OOXML macro-view detector (structure view is OLE-only)
"""
import io
import zipfile
import olefile
from .detector import get_detector as _get_pdf
from .office_detector import AegisOffice, AegisOOXML
from .office_extract import structure_view, macro_view

_OFFICE = {}
_OOXML = {}


def _office(fmt, verbose=True):
    if fmt not in _OFFICE:
        _OFFICE[fmt] = AegisOffice(fmt, verbose=verbose)
    return _OFFICE[fmt]


def _ooxml(verbose=True):
    if "d" not in _OOXML:
        _OOXML["d"] = AegisOOXML(verbose=verbose)
    return _OOXML["d"]


def _ooxml_kind(data):
    """word / excel / ppt / ooxml, from the OOXML package parts."""
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    except Exception:
        return "ooxml"
    if any(n.startswith("word/") for n in names):
        return "word"
    if any(n.startswith("xl/") for n in names):
        return "excel"
    if any(n.startswith("ppt/") for n in names):
        return "ppt"
    return "ooxml"


def _no_active_content(s, m):
    """True when an OLE Word/Excel file carries nothing the Office detector was trained to judge.

    Every benign .doc/.xls in the training corpus has a VBA project, so the two views
    learned "no VBA" as a malicious sign and flagged ordinary macro-free files (e.g. saved
    from LibreOffice). Macro-free malware in the corpus carries XLM (Excel 4.0) macros,
    embedded OLE objects (ObjectPool) or an encrypted workbook that hides its macros, so
    those files still go to the detector. Only files with none of these are let through."""
    def num(d, k, default=0.0):
        v = d.get(k, default)
        try:
            v = float(v)
        except (TypeError, ValueError):
            return default
        return default if v != v else v                # NaN -> default
    if num(s, "s_n_streams") <= 0:
        return False                                   # damaged or empty container
    if num(m, "m_parse_error") == 1 or num(m, "m_has_vba") == 1 or num(m, "m_has_xlm") == 1:
        return False
    if num(s, "s_n_objectpool") > 0:
        return False                                   # embedded OLE objects
    sec = num(s, "s_meta_security", -1.0)
    if sec > 0 and int(sec) & 1:
        return False                                   # password-protected: content not visible
    return True


_NO_ACTIVE_NOTE = ("No VBA macros, no Excel 4.0 (XLM) macros, no embedded OLE objects and no "
                   "encryption were found, so this file has no active content for the macro-malware "
                   "detector to judge and is reported benign without scoring. The Word/Excel detector "
                   "was trained only on files that carry macros. Threats without macros (for example "
                   "DDE fields or document exploits) are out of scope.")


_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"   # CFB/OLE2 header


def detect_kind(data):
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:8] == _OLE_MAGIC:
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
        m = macro_view(name, data)
        if _no_active_content(s, m):
            feats = {"macro: has vba": int(m.get("m_has_vba", 0)), "macro: has xlm": int(m.get("m_has_xlm", 0)),
                     "struct: n objectpool": int(s.get("s_n_objectpool", 0)), "struct: n streams": int(s.get("s_n_streams", 0))}
            return dict(verdict="Benign", flagged_by=[], epsilon=None, format=fmt, kind=fmt,
                        gate="no-active-content", features=feats, views=[], scope_note=_NO_ACTIVE_NOTE)
        r = _office(fmt).classify(name, data)
        r["kind"] = fmt
        return r
    if kind == "ooxml":
        sub = _ooxml_kind(data)
        if sub == "ppt":
            raise ValueError("PowerPoint OOXML is out of scope; supported: PDF, .doc/.xls, .docx/.xlsx")
        if sub == "ooxml":
            raise ValueError("this ZIP is not a recognized Word or Excel OOXML document")
        r = _ooxml().classify(name, data)
        r["kind"] = "docx" if sub == "word" else "xlsx"
        r["scope_note"] = ("OOXML (.docx/.xlsx) is screened by the macro-view conformal "
                           "detector only — the structure view is OLE-specific and does not "
                           "apply. Validated separately: 94.1% accuracy, 93.8% TPR, 5.0% FPR "
                           "(ε=0.05). Non-macro OOXML threats (template injection, DDE, "
                           "embedded OLE) are out of scope.")
        return r
    raise ValueError("unsupported file type (expected PDF, OLE .doc/.xls, or OOXML .docx/.xlsx)")


def warm(formats=("word", "excel")):
    """Pre-build the Office detectors (optional; otherwise built on first use)."""
    for f in formats:
        _office(f)
