"""Office (OLE .doc / .xls) feature extractor for live classification.

Three feature groups, matching the Paper 3 training schema:
  s_*  structure / container  -- from olefile  (structure_view)
  m_*  macro code             -- from oletools.olevba  (macro_view)
  k_*  keyword counts         -- reproduced here from the extracted VBA

structure_view() and macro_view() are the IDENTICAL functions used to build the
training table, so the s_/m_ features match by construction. The k_ keyword
features were originally supplied by the Koutsokostas et al. dataset's own
feature file; they are reproduced here with olevba keyword/IOC analysis. Run
`python -m aegis.cli selftest-office <dir-of-real-files>` to measure how closely
the reproduced k_ features match the bundled training rows before relying on them.
"""
import io
import re
import collections
import numpy as np
import olefile
from oletools.olevba import VBA_Parser

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"   # CFB/OLE2 header


def entropy(b):
    if not b:
        return 0.0
    c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256) / len(b)
    c = c[c > 0]
    return float(-(c * np.log2(c)).sum())


def _num(v):
    try:
        return float(v)
    except Exception:
        return -1.0


def structure_view(data):
    """VIEW 1: container + metadata (olefile). Identical to the training extractor."""
    f = dict(s_file_size=len(data), s_file_entropy=entropy(data),
             s_is_ole=int(data[:8] == _OLE_MAGIC), s_is_zip=int(data[:2] == b'PK'))
    if not f['s_is_ole']:
        return f
    ole = olefile.OleFileIO(io.BytesIO(data))
    ents = ole.listdir(streams=True, storages=True)
    streams = ole.listdir(streams=True, storages=False)
    names = ['/'.join(e).lower() for e in ents]
    sizes = [ole.get_size('/'.join(s)) for s in streams]
    f.update(s_n_streams=len(streams), s_n_storages=len(ents) - len(streams),
             s_total_stream_size=sum(sizes), s_max_stream_size=max(sizes or [0]),
             s_is_word=int(any(n.endswith('worddocument') for n in names)),
             s_is_excel=int(any(n.endswith('workbook') or n.endswith('book') for n in names)),
             s_has_vba_storage=int(any('vba' in n for n in names)),
             s_n_objectpool=sum('objectpool' in n for n in names),
             s_has_compobj=int(any('compobj' in n for n in names)),
             s_has_summary=int(ole.exists('\x05SummaryInformation')),
             s_has_docsummary=int(ole.exists('\x05DocumentSummaryInformation')))
    try:
        m = ole.get_metadata()
        for a in ('title', 'subject', 'author', 'last_saved_by', 'company', 'template', 'creating_application'):
            v = getattr(m, a, None)
            f[f's_meta_len_{a}'] = len(v) if v else 0
        for a in ('revision_number', 'num_pages', 'num_words', 'num_chars', 'codepage', 'security'):
            f[f's_meta_{a}'] = _num(getattr(m, a, None))
        f['s_meta_has_create_time'] = int(m.create_time is not None)
        f['s_meta_has_saved_time'] = int(m.last_saved_time is not None)
    except Exception:
        f['s_meta_error'] = 1
    ole.close()
    return f


def macro_view(name, data):
    """VIEW 2: macro code content (olevba). Identical to the training extractor."""
    f = dict(m_has_vba=0)
    try:
        vp = VBA_Parser(name, data=data)
        f['m_has_vba'] = int(vp.detect_vba_macros())
        f['m_has_xlm'] = int(vp.detect_xlm_macros()) if hasattr(vp, 'detect_xlm_macros') else 0
        if f['m_has_vba']:
            codes = [c for (_, _, _, c) in vp.extract_macros() if c]
            code = '\n'.join(codes)
            lines = code.splitlines()
            strs = re.findall(r'"[^"\n]*"', code)
            f.update(m_n_modules=len(codes), m_code_len=len(code), m_n_lines=len(lines),
                     m_max_line_len=max((len(l) for l in lines), default=0),
                     m_avg_line_len=float(np.mean([len(l) for l in lines])) if lines else 0.0,
                     m_code_entropy=entropy(code.encode('latin-1', 'ignore')),
                     m_n_proc=len(re.findall(r'(?im)^\s*(?:public\s+|private\s+)?(?:sub|function)\s', code)),
                     m_n_chr=len(re.findall(r'(?i)\bchr[wb]?\$?\(', code)), m_n_concat=code.count('&'),
                     m_n_strings=len(strs), m_max_string_len=max((len(s) for s in strs), default=0),
                     m_n_comment_lines=len(re.findall(r"(?m)^\s*'", code)),
                     m_nonalnum_ratio=sum((not ch.isalnum()) and (not ch.isspace()) for ch in code) / max(len(code), 1))
            cnt = collections.Counter(t for (t, k, d) in vp.analyze_macros())
            for t in ('AutoExec', 'Suspicious', 'IOC', 'Hex String', 'Base64 String', 'Dridex String', 'VBA string'):
                f['m_olevba_' + t.replace(' ', '_').lower()] = cnt.get(t, 0)
            try:
                f['m_vba_stomping'] = int(vp.detect_vba_stomping())
            except Exception:
                f['m_vba_stomping'] = -1
        vp.close()
    except Exception:
        f['m_parse_error'] = 1
    return f


# --- keyword (k_) features: reproduced from the extracted VBA ---
# literal keyword -> count of case-insensitive token occurrences in the macro code
_KW_LITERAL = {
    "k_kill": "kill", "k_call": "call", "k_callbyname": "callbyname", "k_shellexecute": "shellexecute",
    "k_chrw": "chrw", "k_createobject": "createobject", "k_xor": "xor", "k_binary": "binary",
    "k_strreverse": "strreverse", "k_chr": "chr", "k_lib": "lib", "k_system": "system",
    "k_document_open": "document_open", "k_auto_open": "auto_open", "k_showwindow": "showwindow",
    "k_workbook_open": "workbook_open", "k_print": "print", "k_filecopy": "filecopy",
    "k_virtual": "virtual", "k_autoopen": "autoopen", "k_open": "open", "k_shell": "shell",
    "k_windows": "windows", "k_write": "write", "k_document_close": "document_close", "k_run": "run",
    "k_output": "output", "k_vbhide": "vbhide", "k_chrb": "chrb",
    "k_executeexcel4macro": "executeexcel4macro", "k_savetofile": "savetofile", "k_environ": "environ",
    "k_createtextfile": "createtextfile",
}
# dotted API -> case-insensitive substring count
_KW_DOTTED = {
    "k_shell_application": "shell.application",
    "k_activeworkbook_saveas": "activeworkbook.saveas",
    "k_wscript_shell": "wscript.shell",
}
KW_COLUMNS = (list(_KW_LITERAL) + list(_KW_DOTTED) +
              ["k_base64_strings", "k_hex_strings", "k_vba_stomping"])


def _vba_code_and_counts(name, data):
    code, analysis, stomp = "", collections.Counter(), 0
    try:
        vp = VBA_Parser(name, data=data)
        if vp.detect_vba_macros():
            code = '\n'.join(c for (_, _, _, c) in vp.extract_macros() if c)
            analysis = collections.Counter(t for (t, k, d) in vp.analyze_macros())
            try:
                stomp = int(vp.detect_vba_stomping())
            except Exception:
                stomp = 0
        vp.close()
    except Exception:
        pass
    return code, analysis, stomp


def kw_view(name, data):
    """Reproduce the k_ keyword-count features from the macro code."""
    code, analysis, stomp = _vba_code_and_counts(name, data)
    low = code.lower()
    f = {}
    for col, kw in _KW_LITERAL.items():
        f[col] = len(re.findall(r'(?<![a-z0-9_])' + re.escape(kw) + r'(?![a-z0-9_])', low))
    for col, kw in _KW_DOTTED.items():
        f[col] = low.count(kw)
    f["k_base64_strings"] = analysis.get("Base64 String", 0)
    f["k_hex_strings"] = analysis.get("Hex String", 0)
    f["k_vba_stomping"] = stomp
    return f


def extract_office(name, data):
    """Full feature dict (s_ + m_ + k_) for a raw Office file's bytes."""
    f = {}
    f.update(structure_view(data))
    f.update(macro_view(name, data))
    f.update(kw_view(name, data))
    return f
