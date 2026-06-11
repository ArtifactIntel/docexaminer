#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║  DocExaminer v2.1                                                ║
║  By Artifact Intel | artifactintel.com                           ║
║                                                                  ║
║  Mode 1 — Document Research                                      ║
║    Guided intake, named databases, full ZIP object scanning,     ║
║    EXIF extraction, comparison engine, CSV export                ║
║                                                                  ║
║  Mode 2 — Forensic Examination                                   ║
║    Recursive directory scan, filesystem timestamps, NTFS ADS,    ║
║    OOXML + PDF metadata, scan report + exceptions report CSV     ║
║                                                                  ║
║  Supported formats : DOCX, XLSX, PPTX, PDF                       ║
║  Dependencies      : None (Python 3.8+ stdlib only)              ║
╚══════════════════════════════════════════════════════════════════╝
"""

# (See module docstring above for rationale)
import os
import sys
import json
import hashlib
import zipfile
import csv
import shutil
import struct
import io
import re
from datetime import datetime, timezone, timedelta
from xml.etree import ElementTree as ET
from pathlib import Path

# ── Version ────────────────────────────────────────────────────────────────────

VERSION   = "2.1"
TOOL_NAME = "DocExaminer"
BRAND     = "Artifact Intel"

# ── Supported extensions ───────────────────────────────────────────────────────

SUPPORTED_OOXML = {".docx", ".xlsx", ".pptx"}
SUPPORTED_PDF   = {".pdf"}
ALL_SUPPORTED   = SUPPORTED_OOXML | SUPPORTED_PDF

# Format display names
FORMAT_NAMES = {
    ".docx": "Word Processing",
    ".xlsx": "Spreadsheet",
    ".pptx": "Presentation",
    ".pdf":  "PDF Document",
}

# ── Research mode constants ────────────────────────────────────────────────────

SCRIPT_DIR   = Path(__file__).parent.resolve()
CFG_PATH     = SCRIPT_DIR / "docexaminer.cfg"
SEPARATOR    = "─" * 66
HEAVY_SEP    = "━" * 66
MAX_LINE     = 100
ABSENT       = "(absent)"
BLANK        = "(blank)"
NONE_VAL     = "(none)"

SCALE_COLUMN_MAX = 4
SCALE_BATCH_MAX  = 8
BATCH_SIZE       = 4
DIFF_OFFER_ABOVE = 6

# ── NTFS Zone.Identifier labels ────────────────────────────────────────────────

ZONE_LABELS = {
    "0": "Local Machine",
    "1": "Local Intranet",
    "2": "Trusted Sites",
    "3": "Internet",
    "4": "Restricted Sites",
}

# ── Forensic scan CSV headers ──────────────────────────────────────────────────

SCAN_HEADERS = [
    # ── File system + integrity ──────────────────────────────────────────────
    "file_path", "file_name", "extension", "file_size_bytes", "sha256",
    "fs_created_utc", "fs_created_local",
    "fs_modified_utc", "fs_modified_local",
    "fs_accessed_utc", "fs_accessed_local",
    # ── Zone / ADS ───────────────────────────────────────────────────────────
    "ads_present", "zone_id", "zone_id_label", "referrer_url", "host_url",
    # ── OOXML core.xml ───────────────────────────────────────────────────────
    "dc_creator", "last_modified_by",
    "doc_created_utc", "doc_created_local",
    "doc_modified_utc", "doc_modified_local",
    "revision", "last_printed",
    # ── OOXML app.xml ────────────────────────────────────────────────────────
    "application", "app_version", "company", "template",
    "total_time", "words", "pages",
    # ── OOXML ZIP structural summary ─────────────────────────────────────────
    "zip_object_count", "zip_timestamps_identical",
    "thumbnail_present", "custom_xml_present",
    "media_object_count", "software_tags_found",
    # ── PDF metadata ─────────────────────────────────────────────────────────
    "pdf_author", "pdf_creator", "pdf_producer", "pdf_title",
    "pdf_subject", "pdf_keywords",
    "pdf_created_utc", "pdf_created_local",
    "pdf_modified_utc", "pdf_modified_local",
    "xmp_document_id", "xmp_instance_id",
    "pdf_page_count", "pdf_version", "pdf_encrypted",
    # ── Normalized cross-type + derived ──────────────────────────────────────
    "normalized_author", "normalized_created_utc", "normalized_application",
    "timestamp_delta_seconds", "created_equals_modified",
]

EXCEPTION_HEADERS = [
    "file_path", "file_name", "extension", "sha256",
    "error_type", "error_message",
    "scan_timestamp_utc", "scan_timestamp_local",
]

# ── XML namespace maps ─────────────────────────────────────────────────────────

NS_CORE = {
    "dc"     : "http://purl.org/dc/elements/1.1/",
    "cp"     : "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dcterms": "http://purl.org/dc/terms/",
    "xsi"    : "http://www.w3.org/2001/XMLSchema-instance",
}
NS_APP = {
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
}
_XMP_NS = {
    "xmp"  : "http://ns.adobe.com/xap/1.0/",
    "xmpMM": "http://ns.adobe.com/xap/1.0/mm/",
    "dc"   : "http://purl.org/dc/elements/1.1/",
    "pdf"  : "http://ns.adobe.com/pdf/1.3/",
}

# ── Magic byte signatures ──────────────────────────────────────────────────────

MAGIC_SIGNATURES = [
    (b"\xff\xd8\xff",        "jpeg"),
    (b"\x89PNG\r\n\x1a\n",  "png"),
    (b"GIF87a",              "gif"),
    (b"GIF89a",              "gif"),
    (b"BM",                  "bmp"),
    (b"RIFF",                "riff"),
    (b"\x00\x00\x01\x00",   "ico"),
    (b"PK\x03\x04",         "zip"),
    (b"\xd0\xcf\x11\xe0",   "ole_cfb"),
    (b"%PDF",                "pdf"),
    (b"\x1f\x8b",           "gzip"),
    (b"<?xml",               "xml_text"),
    (b"\xef\xbb\xbf<?xml",  "xml_utf8_bom"),
    (b"WEBP",                "webp"),
]

ZIP_OS_MAP = {
    0: "MS-DOS / Windows", 3: "Unix", 7: "Macintosh",
    10: "Windows NTFS",   19: "macOS",
}

# ── EXIF tag names ─────────────────────────────────────────────────────────────

EXIF_TAG_NAMES = {
    0x00fe:"NewSubfileType",  0x0100:"ImageWidth",    0x0101:"ImageLength",
    0x0102:"BitsPerSample",   0x0103:"Compression",   0x010e:"ImageDescription",
    0x010f:"Make",            0x0110:"Model",          0x0111:"StripOffsets",
    0x0112:"Orientation",     0x0115:"SamplesPerPixel",0x0128:"ResolutionUnit",
    0x011a:"XResolution",     0x011b:"YResolution",    0x0131:"Software",
    0x0132:"DateTime",        0x013b:"Artist",         0x8298:"Copyright",
    0x8769:"ExifIFD",         0x8825:"GPSIFD",
    0x9003:"DateTimeOriginal",0x9004:"DateTimeDigitized",
    0x9207:"MeteringMode",    0x9208:"LightSource",    0x9209:"Flash",
    0x920a:"FocalLength",     0x927c:"MakerNote",      0x9286:"UserComment",
    0xa000:"FlashPixVersion", 0xa001:"ColorSpace",
    0xa002:"PixelXDimension", 0xa003:"PixelYDimension",
    0xa217:"SensingMethod",   0xa300:"FileSource",     0xa301:"SceneType",
    0xa401:"CustomRendered",  0xa402:"ExposureMode",   0xa403:"WhiteBalance",
    0xa420:"ImageUniqueID",   0xa430:"CameraOwnerName",0xa431:"BodySerialNumber",
    0xa433:"LensMake",        0xa434:"LensModel",
    0x9c9b:"XPTitle",         0x9c9c:"XPComment",
    0x9c9d:"XPAuthor",        0x9c9e:"XPKeywords",    0x9c9f:"XPSubject",
    0x0000:"GPSVersionID",    0x0001:"GPSLatitudeRef", 0x0002:"GPSLatitude",
    0x0003:"GPSLongitudeRef", 0x0004:"GPSLongitude",   0x0005:"GPSAltitudeRef",
    0x0006:"GPSAltitude",     0x001d:"GPSDateStamp",
}

_TIFF_TYPE_SIZE = {
    1:1, 2:1, 3:2, 4:4, 5:8, 6:1, 7:1, 8:2, 9:4, 10:8, 11:4, 12:8,
}

# ── PDF info fields ────────────────────────────────────────────────────────────

PDF_INFO_FIELDS = [
    "Author","Creator","Producer","Title","Subject","Keywords",
    "CreationDate","ModDate",
]
_PDF_STR_RE = re.compile(
    rb"/(" + rb"|".join(f.encode() for f in PDF_INFO_FIELDS) + rb")"
    rb"\s*\(([^)]*)\)", re.DOTALL
)
_PDF_HEX_RE = re.compile(
    rb"/(" + rb"|".join(f.encode() for f in PDF_INFO_FIELDS) + rb")"
    rb"\s*<([0-9A-Fa-f\s]*)>", re.DOTALL
)

# ── Generator taxonomy ─────────────────────────────────────────────────────────

# ══════════════════════════════════════════════════════════════════════════════
# DISCLAIMER
# ══════════════════════════════════════════════════════════════════════════════
# The disclaimer is shown to the examiner on first launch (full text with
# acceptance prompt) and as a brief reminder on subsequent launches.
# Acceptance is stored in docexaminer.cfg so it persists across sessions.
# The --disclaimer CLI flag can be used to review the full text at any time.

DISCLAIMER_TEXT = """
  ⚠  AIR GAP RECOMMENDATION
  If you are scanning documents from an untrusted or unknown
  source — including evidence files, suspect media, or documents
  received from third parties — run this tool on an air-gapped
  or isolated forensic workstation. Malformed documents, embedded
  macros, and malicious file structures may pose a risk to
  internet-connected systems. Artifact Intel accepts no liability
  for damage caused by execution of this tool against hostile
  file content. Never run this tool against original evidence.
  Files should be write-blocked or placed into a read-only mode.

  FORENSIC AND RESEARCH USE
  DocExaminer is a free DFIR research tool provided by Artifact
  Intel. It is designed to assist forensic examiners in analyzing
  document metadata.

  FORENSIC LIMITATIONS
  Metadata fields extracted by this tool can be spoofed, or
  modified by any application that writes OOXML or PDF files.
  Findings should be treated as investigative leads requiring
  corroboration — not as definitive proof of document origin,
  authorship, or authenticity.

  VERIFY AND TEST YOUR RESULTS
  All results produced by this tool must be manually verified
  and independently tested before being relied upon for any
  investigative, legal, or operational purpose. No automated
  tool eliminates the need for examiner judgment. Controlled
  testing against known documents is strongly recommended
  before use in active casework.

  NO WARRANTY
  This software is provided "as is" without warranty of any
  kind, express or implied. Artifact Intel accepts no liability
  for inaccurate results, data loss, or any damages arising
  from the use of this tool. Use at your own risk.

  By continuing, you acknowledge that you have read and
  understood this disclaimer.
"""


def show_disclaimer(cfg):
    """
    Display the disclaimer on first launch; show a brief reminder on subsequent.

    First launch: full disclaimer text is shown and the examiner must press
    Enter to accept (or Ctrl+C to exit). Acceptance is stored in cfg with
    the acceptance date so there is an audit record.

    Subsequent launches: one-line reminder with the acceptance date is shown
    instead of the full text. This prevents disclaimer fatigue while keeping
    the tool honest about its limitations.

    The --disclaimer CLI flag bypasses this function and prints the full text
    directly (handled in cli_forensic()).

    Args:
        cfg: dict loaded from docexaminer.cfg

    Returns:
        Updated cfg dict with disclaimer_accepted=True and acceptance_date set.
    """
    already_accepted = cfg.get("disclaimer_accepted", False)

    print()
    print(HEAVY_SEP)
    print(f"  {TOOL_NAME} v{VERSION}  |  By {BRAND}  |  artifactintel.com")
    print(f"  DISCLAIMER — Please read before use")
    print(HEAVY_SEP)

    if already_accepted:
        # Brief reminder — less friction, still present.
        accepted_date = cfg.get("acceptance_date", "unknown date")
        print(f"\n  Disclaimer previously accepted on {accepted_date}.")
        print(f"  Run with --disclaimer flag to review the full disclaimer.")
        print(f"\n  ⚠  AIR GAP: Use on an isolated workstation when scanning")
        print(f"     untrusted documents. Results must be manually verified.")
        print()
    else:
        # First launch — show full text and require acknowledgment.
        print(DISCLAIMER_TEXT)
        print(HEAVY_SEP)
        print()
        try:
            input("  Press Enter to accept and continue, or Ctrl+C to exit: ")
        except KeyboardInterrupt:
            print("\n\n  Exiting DocExaminer.")
            sys.exit(0)

        cfg["disclaimer_accepted"] = True
        cfg["acceptance_date"]     = datetime.now().strftime("%Y-%m-%d")
        save_cfg(cfg)
        print(f"\n  ✓  Disclaimer accepted. Launching {TOOL_NAME}...\n")

    return cfg


GENERATOR_CATEGORIES = {
    "1": "AI Assistant / Chatbot",
    "2": "Microsoft Office",
    "3": "Google Workspace",
    "4": "Open Source / Alternative Office",
    "5": "Programmatic / Script",
    "6": "Unknown",
    "7": "Other",
}

GENERATOR_PLATFORMS = {
    "1": {
        "1":{"platform":"ChatGPT","vendor":"OpenAI"},
        "2":{"platform":"Claude","vendor":"Anthropic"},
        "3":{"platform":"Grok","vendor":"xAI"},
        "4":{"platform":"Gemini","vendor":"Google"},
        "5":{"platform":"Microsoft Copilot","vendor":"Microsoft"},
        "6":{"platform":"Perplexity","vendor":"Perplexity AI"},
        "7":{"platform":"Meta AI","vendor":"Meta"},
        "8":{"platform":None,"vendor":None},
    },
    "2": {
        "1":{"platform":"Microsoft Office 365","vendor":"Microsoft","version":"365"},
        "2":{"platform":"Microsoft Office 2021","vendor":"Microsoft","version":"2021"},
        "3":{"platform":"Microsoft Office 2019","vendor":"Microsoft","version":"2019"},
        "4":{"platform":"Microsoft Office 2016","vendor":"Microsoft","version":"2016"},
        "5":{"platform":"Microsoft Office 2013","vendor":"Microsoft","version":"2013"},
        "6":{"platform":"Microsoft Office","vendor":"Microsoft","version":"Unknown"},
    },
    "3": {
        "1":{"platform":"Google Docs","vendor":"Google"},
        "2":{"platform":"Google Sheets","vendor":"Google"},
        "3":{"platform":"Google Slides","vendor":"Google"},
    },
    "4": {
        "1":{"platform":"LibreOffice","vendor":"The Document Foundation"},
        "2":{"platform":"OpenOffice","vendor":"Apache"},
        "3":{"platform":"WPS Office","vendor":"Kingsoft"},
        "4":{"platform":"OnlyOffice","vendor":"Ascensio System"},
        "5":{"platform":None,"vendor":None},
    },
    "5": {
        "1":{"platform":"python-docx","vendor":"python-docx"},
        "2":{"platform":"openpyxl","vendor":"openpyxl"},
        "3":{"platform":"python-pptx","vendor":"python-pptx"},
        "4":{"platform":"ReportLab","vendor":"ReportLab"},
        "5":{"platform":"Pandoc","vendor":"Pandoc"},
        "6":{"platform":"Aspose","vendor":"Aspose"},
        "7":{"platform":"Apache POI","vendor":"Apache"},
        "8":{"platform":None,"vendor":None},
    },
}

DOCUMENT_STATES = {
    "1": "Original — never opened after generation",
    "2": "Opened in application, closed without saving",
    "3": "Opened in application, saved once — no edits",
    "4": "Opened in application, content added, saved once",
    "5": "Multiple save sessions — human edited",
    "6": "Unknown",
}

OPENED_WITH = {
    "1": "Microsoft Word / Excel / PowerPoint",
    "2": "LibreOffice",
    "3": "Google Docs / Sheets / Slides",
    "4": "Adobe Acrobat / Reader",
    "5": "Other",
}

# ════════════════════════════════════════════════════════════════════════════════
# SHARED UTILITIES
# ════════════════════════════════════════════════════════════════════════════════

def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def now_utc():
    return datetime.now(timezone.utc)

def to_local(dt):
    return dt.astimezone()

def fmt_dt(dt):
    if dt is None: return ""
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def run_timestamp():
    return datetime.now().strftime("%Y-%m-%d_%H%M%S")

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def fmt_size(n):
    if n is None: return "?"
    if n < 1024:        return f"{n} B"
    if n < 1048576:     return f"{n/1024:.1f} KB"
    return f"{n/1048576:.2f} MB"

def truncate(s, n):
    s = str(s)
    return s if len(s) <= n else s[:n-1] + "…"

def normalize_value(v):
    """
    Normalize a stored value for display and CSV output.
    Implements the blank-vs-absent distinction:
      None        → ABSENT  (field was never written by the generator)
      empty str   → BLANK   (field was written but left empty)
      other value → str(v)  (actual content)
    This distinction is forensically significant — see ABSENT/BLANK constants.
    """
    if v is None:             return ABSENT
    if str(v).strip() == "": return BLANK
    return str(v)

def state_short(s):
    s = str(s)
    if "never opened"   in s: return "Original"
    if "closed without" in s: return "Opened/No Save"
    if "content added"  in s: return "Edited/Saved"
    if "saved once"     in s: return "Opened/Saved"
    if "Multiple"       in s: return "Multi-Session"
    return s[:16]

# ── Terminal helpers ───────────────────────────────────────────────────────────

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def prompt(msg, default=None):
    suffix = f" [{default}]" if default is not None else ""
    try:
        val = input(f"  {msg}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n\n  Exiting DocExaminer.")
        sys.exit(0)
    return val if val else (default if default is not None else "")

def prompt_choice(options, title=None, allow_back=True):
    if title: print(f"\n  {title}")
    for key in sorted(options):
        print(f"   [{key}] {options[key]}")
    if allow_back: print(f"   [0] Cancel / Back")
    while True:
        choice = prompt("Select").strip()
        if choice == "0" and allow_back: return None
        if choice in options: return choice
        valid = ", ".join(sorted(options.keys()))
        if allow_back: valid = "0, " + valid
        print(f"  Invalid. Choose from: {valid}")

def yn(msg, default="y"):
    indicator = "[Y/n]" if default == "y" else "[y/N]"
    val = prompt(f"{msg} {indicator}").lower()
    if not val: return default == "y"
    return val.startswith("y")

def section(title):
    print()
    print(f"  {SEPARATOR}")
    print(f"  {title}")
    print(f"  {SEPARATOR}")

def header(db_path=None, db=None):
    print()
    print(HEAVY_SEP)
    print(f"  {TOOL_NAME} v{VERSION}  |  By {BRAND}  |  artifactintel.com")
    print(HEAVY_SEP)
    if db_path and db:
        name  = db.get("meta",{}).get("name") or Path(db_path).stem
        count = len(db.get("entries",[]))
        plats = sorted(set(e.get("platform","") for e in db.get("entries",[]) if e.get("platform")))
        prev  = ", ".join(plats[:5]) + (f"  +{len(plats)-5} more" if len(plats)>5 else "")
        print(f"  Database : {name}  ({db_path})")
        print(f"  Entries  : {count}")
        if prev: print(f"  Sources  : {prev}")
    else:
        print(f"  Database : (none loaded)")
    print()

def print_entry_detail(e):
    print(f"\n  ID            : #{e['id']}")
    print(f"  File          : {e.get('original_filename','')}")
    print(f"  Format        : {e.get('format','')}")
    print(f"  Platform      : {e.get('platform','')}")
    print(f"  Category      : {e.get('generator_category','')}")
    print(f"  State         : {e.get('document_state','')}")
    if e.get('opened_with'): print(f"  Opened With   : {e.get('opened_with')}")
    print(f"  SHA-256       : {e.get('sha256','')[:48]}...")
    print(f"  Submitted     : {e.get('submitted_at','')}")
    if e.get('notes'): print(f"  Notes         : {e.get('notes')}")
    zs = e.get("zip_scan",{})
    if zs: print(f"  ZIP Objects   : {zs.get('summary',{}).get('total_objects',0)}")
    print(f"\n  core.xml fields:")
    for k,v in e.get("core_fields",{}).items():
        print(f"   {k:<35} {normalize_value(v)}")
    print(f"\n  app.xml fields:")
    af = e.get("app_fields",{})
    if af:
        for k,v in af.items(): print(f"   {k:<35} {normalize_value(v)}")
    else:
        print(f"   {ABSENT}")

# ════════════════════════════════════════════════════════════════════════════════
# SHARED PARSING — OOXML, PDF, ZIP, EXIF
# ════════════════════════════════════════════════════════════════════════════════

# ── OOXML datetime parsing ─────────────────────────────────────────────────────

def parse_ooxml_datetime(value):
    if not value: return None
    value = value.strip().rstrip("Z")
    # Strip fractional seconds before parsing (e.g. "2026-06-01T22:35:38.253Z").
    # Python strptime cannot handle the .253 fractional part with %S alone.
    # Some generators (notably the docx library used by many AI tools) write
    # sub-second precision into dcterms:created and dcterms:modified.
    # Without this strip, those timestamps silently return None — causing
    # timestamp_delta_seconds and created_equals_modified to remain empty,
    # which would make AI-generated documents appear inconclusive rather
    # than showing the 0-second delta that is their primary AI indicator.
    # Strip fractional seconds if present (e.g. 2026-06-01T22:35:38.253)
    value = re.sub(r'\.\d+$', '', value)
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(value, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None

def xml_text(element, tag, ns):
    node = element.find(tag, ns)
    if node is not None and node.text:
        return node.text.strip()
    return ""

# ── OOXML docProps extraction (research mode — full field ingestion) ────────────

_NS_MAP = {
    "http://schemas.openxmlformats.org/package/2006/metadata/core-properties":"cp",
    "http://purl.org/dc/elements/1.1/":"dc",
    "http://purl.org/dc/terms/":"dcterms",
    "http://purl.org/dc/dcmitype/":"dcmitype",
    "http://www.w3.org/2001/XMLSchema-instance":"xsi",
    "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties":"ap",
    "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes":"vt",
}

def _ns_prefix(uri):
    return _NS_MAP.get(uri, uri.split("/")[-1].split(".")[-1][:6])

def parse_xml_all_fields(xml_string):
    if not xml_string: return [], {}
    fields_ordered, fields_dict = [], {}
    try:
        root = ET.fromstring(xml_string)
    except ET.ParseError as e:
        return [], {"_parse_error": str(e)}
    def _walk(el):
        tag = el.tag
        if "}" in tag:
            ns_uri = tag.split("}")[0].lstrip("{")
            local  = tag.split("}")[1]
            ns_s   = _ns_prefix(ns_uri)
            display= f"{ns_s}:{local}" if ns_s else local
        else:
            display = tag
        children = list(el)
        if not children:
            text = (el.text or "").strip()
            fields_ordered.append(display)
            fields_dict[display] = text if text else BLANK
        for child in children: _walk(child)
    _walk(root)
    return fields_ordered, fields_dict

def parse_xml_namespaces(xml_string):
    if not xml_string: return []
    namespaces = []; seen = set()
    try:
        for event, elem in ET.iterparse(io.StringIO(xml_string), events=["start-ns"]):
            prefix, uri = elem
            if uri not in seen: namespaces.append(uri); seen.add(uri)
    except ET.ParseError: pass
    return namespaces

def parse_xml_root_info(xml_string):
    if not xml_string: return None, 0
    try:
        root = ET.fromstring(xml_string)
        tag  = root.tag
        if "}" in tag: tag = tag.split("}")[1]
        count = sum(1 for _ in root.iter() if not list(_))
        return tag, count
    except ET.ParseError:
        return None, 0

def extract_docprops(filepath):
    result = {
        "core_xml_raw":None,"app_xml_raw":None,
        "core_fields":{},"app_fields":{},
        "zip_contents":[],"error":None,
    }
    try:
        with zipfile.ZipFile(filepath,"r") as z:
            result["zip_contents"] = sorted(z.namelist())
            for name in z.namelist():
                lower = name.lower()
                if lower == "docprops/core.xml":
                    result["core_xml_raw"] = z.read(name).decode("utf-8",errors="replace")
                elif lower == "docprops/app.xml":
                    result["app_xml_raw"]  = z.read(name).decode("utf-8",errors="replace")
    except zipfile.BadZipFile:
        result["error"] = "Not a valid ZIP/OOXML file"; return result
    except OSError as e:
        result["error"] = str(e); return result
    _, result["core_fields"] = parse_xml_all_fields(result["core_xml_raw"])
    _, result["app_fields"]  = parse_xml_all_fields(result["app_xml_raw"])
    return result

# ── OOXML metadata (forensic scan mode — structured fields) ────────────────────

def get_ooxml_metadata(file_path):
    result = {
        "dc_creator":"","last_modified_by":"",
        "doc_created_utc":"","doc_created_local":"",
        "doc_modified_utc":"","doc_modified_local":"",
        "revision":"","last_printed":"",
        "application":"","app_version":"","company":"","template":"",
        "total_time":"","words":"","pages":"",
    }
    with zipfile.ZipFile(file_path,"r") as zf:
        names = zf.namelist()
        # Build case-insensitive name map
        name_map = {n.lower(): n for n in names}

        if "docprops/core.xml" in name_map:
            with zf.open(name_map["docprops/core.xml"]) as fh:
                tree = ET.parse(fh)
            root = tree.getroot()
            result["dc_creator"]       = xml_text(root,"dc:creator",NS_CORE)
            result["last_modified_by"] = xml_text(root,"cp:lastModifiedBy",NS_CORE)
            result["revision"]         = xml_text(root,"cp:revision",NS_CORE)
            result["last_printed"]     = xml_text(root,"cp:lastPrinted",NS_CORE)
            c_dt = parse_ooxml_datetime(xml_text(root,"dcterms:created",NS_CORE))
            m_dt = parse_ooxml_datetime(xml_text(root,"dcterms:modified",NS_CORE))
            if c_dt:
                result["doc_created_utc"]   = fmt_dt(c_dt)
                result["doc_created_local"] = fmt_dt(to_local(c_dt))
            if m_dt:
                result["doc_modified_utc"]   = fmt_dt(m_dt)
                result["doc_modified_local"] = fmt_dt(to_local(m_dt))

        if "docprops/app.xml" in name_map:
            with zf.open(name_map["docprops/app.xml"]) as fh:
                tree = ET.parse(fh)
            root = tree.getroot()
            result["application"] = xml_text(root,"ep:Application",NS_APP)
            result["app_version"] = xml_text(root,"ep:AppVersion",NS_APP)
            result["company"]     = xml_text(root,"ep:Company",NS_APP)
            result["template"]    = xml_text(root,"ep:Template",NS_APP)
            result["total_time"]  = xml_text(root,"ep:TotalTime",NS_APP)
            result["words"]       = xml_text(root,"ep:Words",NS_APP)
            result["pages"]       = xml_text(root,"ep:Pages",NS_APP)
    return result

# ── PDF metadata ───────────────────────────────────────────────────────────────

def parse_pdf_date(raw):
    if not raw: return "", ""
    raw = raw.strip().lstrip("D:").lstrip("d:")
    date_part = raw[:14].ljust(14,"0")
    try:
        dt_naive = datetime.strptime(date_part, "%Y%m%d%H%M%S")
    except ValueError:
        return "", ""
    tz_part = raw[14:]
    offset  = timezone.utc
    tz_m    = re.match(r"([+\-Z])(\d{2})'?(\d{2})?'?", tz_part)
    if tz_m:
        sign = tz_m.group(1)
        if sign != "Z":
            hrs   = int(tz_m.group(2))
            mins  = int(tz_m.group(3) or 0)
            delta = timedelta(hours=hrs, minutes=mins)
            offset = timezone(delta if sign=="+" else -delta)
    dt_aware = dt_naive.replace(tzinfo=offset).astimezone(timezone.utc)
    return fmt_dt(dt_aware), fmt_dt(to_local(dt_aware))

def decode_pdf_string(raw_bytes):
    try:
        s = raw_bytes.decode("latin-1")
        if s.startswith("\xfe\xff"):
            return raw_bytes.decode("utf-16-be").lstrip("\ufeff").strip()
        return s.strip()
    except Exception:
        return ""

def extract_xmp_stream(data):
    start = data.find(b"<?xpacket")
    if start == -1: return None
    end = data.find(b"<?xpacket end", start)
    if end == -1:   return None
    end = data.find(b"?>", end)
    if end == -1:   return None
    return data[start:end+2]

def get_pdf_metadata(file_path):
    result = {
        "pdf_author":"","pdf_creator":"","pdf_producer":"",
        "pdf_title":"","pdf_subject":"","pdf_keywords":"",
        "pdf_created_utc":"","pdf_created_local":"",
        "pdf_modified_utc":"","pdf_modified_local":"",
        "xmp_document_id":"","xmp_instance_id":"",
        "pdf_page_count":"","pdf_version":"","pdf_encrypted":"False",
    }
    with open(file_path,"rb") as fh:
        data = fh.read(5*1024*1024)

    # ── PDF version from header ────────────────────────────────────────────────
    header_match = re.match(rb"%PDF-(\d+\.\d+)", data[:16])
    if header_match:
        result["pdf_version"] = header_match.group(1).decode("ascii")

    # ── Encryption check ───────────────────────────────────────────────────────
    if re.search(rb"/Encrypt\b", data):
        result["pdf_encrypted"] = "True"

    # ── Page count ────────────────────────────────────────────────────────────
    # Count /Type /Page entries (exclude /Pages parent nodes)
    page_matches = re.findall(rb"/Type\s*/Page\b", data)
    if page_matches:
        result["pdf_page_count"] = str(len(page_matches))
    else:
        # Fallback: try /Count in Pages dict
        count_match = re.search(rb"/Count\s+(\d+)", data)
        if count_match:
            result["pdf_page_count"] = count_match.group(1).decode("ascii")

    # ── Information Dictionary ────────────────────────────────────────────────
    info = {}
    for m in _PDF_STR_RE.finditer(data):
        key = m.group(1).decode("latin-1")
        val = decode_pdf_string(m.group(2))
        if key not in info: info[key] = val
    for m in _PDF_HEX_RE.finditer(data):
        key = m.group(1).decode("latin-1")
        if key in info: continue
        hex_str = re.sub(rb"\s+",b"",m.group(2))
        try:
            raw = bytes.fromhex(hex_str.decode("ascii"))
            info[key] = decode_pdf_string(raw)
        except Exception: pass
    result["pdf_author"]   = info.get("Author","")
    result["pdf_creator"]  = info.get("Creator","")
    result["pdf_producer"] = info.get("Producer","")
    result["pdf_title"]    = info.get("Title","")
    result["pdf_subject"]  = info.get("Subject","")
    result["pdf_keywords"] = info.get("Keywords","")
    c_utc,c_loc = parse_pdf_date(info.get("CreationDate",""))
    m_utc,m_loc = parse_pdf_date(info.get("ModDate",""))
    result["pdf_created_utc"]   = c_utc
    result["pdf_created_local"] = c_loc
    result["pdf_modified_utc"]  = m_utc
    result["pdf_modified_local"]= m_loc

    # ── XMP Stream ────────────────────────────────────────────────────────────
    xmp_bytes = extract_xmp_stream(data)
    if xmp_bytes:
        try:
            root = ET.fromstring(xmp_bytes)
            def xmp_find(tag_ns, tag_name):
                ns_uri = _XMP_NS.get(tag_ns,"")
                full   = f"{{{ns_uri}}}{tag_name}" if ns_uri else tag_name
                for el in root.iter(full):
                    if el.text and el.text.strip(): return el.text.strip()
                return ""
            result["xmp_document_id"] = xmp_find("xmpMM","DocumentID")
            result["xmp_instance_id"] = xmp_find("xmpMM","InstanceID")
            if not result["pdf_author"]:   result["pdf_author"]   = xmp_find("dc","creator")
            if not result["pdf_creator"]:  result["pdf_creator"]  = xmp_find("xmp","CreatorTool")
            if not result["pdf_producer"]: result["pdf_producer"] = xmp_find("pdf","Producer")
            if not result["pdf_created_utc"]:
                raw = xmp_find("xmp","CreateDate")
                if raw:
                    c,l = parse_pdf_date(raw.replace("-","").replace("T","").replace(":",""))
                    result["pdf_created_utc"] = c; result["pdf_created_local"] = l
            if not result["pdf_modified_utc"]:
                raw = xmp_find("xmp","ModifyDate")
                if raw:
                    m,l = parse_pdf_date(raw.replace("-","").replace("T","").replace(":",""))
                    result["pdf_modified_utc"] = m; result["pdf_modified_local"] = l
            # XMP page count fallback
            if not result["pdf_page_count"]:
                pc = xmp_find("xmp","PageCount")
                if pc: result["pdf_page_count"] = pc
        except ET.ParseError: pass
    return result

# ── ZIP structural summary (forensic scan mode) ────────────────────────────────

def get_zip_summary(file_path):
    """
    Lightweight ZIP structural summary for Forensic Examination Mode.

    WHY DIFFERENT FROM scan_zip_objects():
    scan_zip_objects() reads every file's content, computes SHA-256,
    parses XML namespaces — appropriate for Research Mode building a
    detailed reference database on a small number of known documents.

    For Forensic Mode scanning hundreds/thousands of documents, the full
    object scan would be prohibitively slow. get_zip_summary() instead:
      - Only reads ZipInfo headers (no content) for most fields
      - Reads only small media files (JPEG/PNG) for software tags
      - Checks structural presence by path name only
      - Runs in milliseconds per file vs seconds for full scan

    The tradeoff is deliberate: forensic mode gets enough for triage
    (is this document suspicious?), research mode gets everything for
    deep analysis. This is the lightweight ZIP structural summary for forensic scan mode.
    Does not read file content — uses ZipInfo headers only.
    Returns dict of summary fields.
    """
    result = {
        "zip_object_count":       "",
        "zip_timestamps_identical":"",
        "thumbnail_present":      "False",
        "custom_xml_present":     "False",
        "media_object_count":     "0",
        "software_tags_found":    "",
    }
    try:
        with zipfile.ZipFile(file_path,"r") as z:
            info_list = [i for i in z.infolist() if not i.is_dir()]
            result["zip_object_count"] = str(len(info_list))

            # Timestamp uniqueness — from ZIP directory headers, no content read
            timestamps = set()
            for info in info_list:
                try:
                    timestamps.add(info.date_time)
                except Exception:
                    pass
            if info_list:
                result["zip_timestamps_identical"] = "True" if len(timestamps) <= 1 else "False"

            # Structural presence checks
            names_lower = [i.filename.lower() for i in info_list]
            result["thumbnail_present"]  = "True" if any("docprops/thumbnail" in n for n in names_lower) else "False"
            result["custom_xml_present"] = "True" if any(n.startswith("customxml/") for n in names_lower) else "False"

            # Media object count
            media_count = sum(1 for n in names_lower if "/media/" in n)
            result["media_object_count"] = str(media_count)

            # Software tags — only read media files (small, targeted)
            software_tags = []
            for info in info_list:
                if "/media/" not in info.filename.lower():
                    continue
                ext = Path(info.filename).suffix.lower()
                if ext not in (".jpg",".jpeg",".png"):
                    continue
                try:
                    raw = z.read(info.filename)
                    fmt = detect_format(raw)
                    tag = None
                    if fmt == "jpeg":
                        exif_r = parse_jpeg_exif(raw)
                        tag    = exif_r["fields"].get("Software")
                    elif fmt == "png":
                        png_r = parse_png_header(raw)
                        tag   = png_r.get("software")
                    if tag and tag not in software_tags:
                        software_tags.append(tag)
                except Exception:
                    pass
            result["software_tags_found"] = " | ".join(software_tags) if software_tags else ""

    except (zipfile.BadZipFile, OSError):
        pass
    return result

# ── Filesystem timestamps ──────────────────────────────────────────────────────

def get_fs_times(file_path):
    stat = os.stat(file_path)
    def from_ts(ts):
        utc   = datetime.fromtimestamp(ts, tz=timezone.utc)
        local = to_local(utc)
        return fmt_dt(utc), fmt_dt(local)
    c_utc,c_loc = from_ts(stat.st_ctime)
    m_utc,m_loc = from_ts(stat.st_mtime)
    a_utc,a_loc = from_ts(stat.st_atime)
    return {
        "file_size_bytes"  : str(stat.st_size),
        "fs_created_utc"   : c_utc,  "fs_created_local" : c_loc,
        "fs_modified_utc"  : m_utc,  "fs_modified_local": m_loc,
        "fs_accessed_utc"  : a_utc,  "fs_accessed_local": a_loc,
    }

# ── NTFS Zone.Identifier ADS ───────────────────────────────────────────────────

def get_zone_identifier(file_path):
    result = {
        "ads_present":"False","zone_id":"","zone_id_label":"",
        "referrer_url":"","host_url":"",
    }
    ads_path = file_path + ":Zone.Identifier"
    try:
        with open(ads_path,"r",encoding="utf-8",errors="replace") as fh:
            content = fh.read()
        result["ads_present"] = "True"
        for line in content.splitlines():
            line = line.strip()
            if line.startswith("ZoneId="):
                zid = line.split("=",1)[1].strip()
                result["zone_id"]       = zid
                result["zone_id_label"] = ZONE_LABELS.get(zid,f"Unknown ({zid})")
            elif line.startswith("ReferrerUrl="):
                result["referrer_url"] = line.split("=",1)[1].strip()
            elif line.startswith("HostUrl="):
                result["host_url"] = line.split("=",1)[1].strip()
    except (FileNotFoundError, OSError):
        pass
    return result

# ── Binary / EXIF analysis ─────────────────────────────────────────────────────

def detect_format(raw_bytes):
    if not raw_bytes: return "empty"
    for sig, fmt in MAGIC_SIGNATURES:
        if raw_bytes[:len(sig)] == sig: return fmt
    return "unknown_binary"

def _read_tiff_value(data, endian, typ, count, val_offset):
    type_size = _TIFF_TYPE_SIZE.get(typ,1)
    total     = type_size * count
    if total <= 4:
        raw = data[val_offset:val_offset+total]
    else:
        try:
            ptr = struct.unpack(endian+"I", data[val_offset:val_offset+4])[0]
            raw = data[ptr:ptr+total]
        except (struct.error, IndexError):
            return "(read error)"
    if not raw: return "(empty)"
    try:
        if typ == 2:
            return raw.rstrip(b"\x00").decode("latin-1",errors="replace").strip()
        elif typ == 7:
            if count >= 8 and raw[:8] in (b"ASCII\x00\x00\x00",b"UNICODE\x00"):
                text = raw[8:].decode("utf-8",errors="replace").rstrip("\x00").strip()
                return text if text else "(empty)"
            try:
                decoded = raw.decode("utf-8",errors="strict").strip("\x00").strip()
                if decoded.isprintable() and decoded: return decoded
            except UnicodeDecodeError: pass
            return "0x" + raw[:64].hex() + ("..." if len(raw)>64 else "")
        elif typ == 1:
            return str(raw[0]) if count==1 else " ".join(str(b) for b in raw[:16])
        elif typ == 3:
            vals = [struct.unpack(endian+"H",raw[i*2:i*2+2])[0] for i in range(min(count,8))]
            return str(vals[0]) if count==1 else " ".join(str(v) for v in vals)
        elif typ == 4:
            vals = [struct.unpack(endian+"I",raw[i*4:i*4+4])[0] for i in range(min(count,4))]
            return str(vals[0]) if count==1 else " ".join(str(v) for v in vals)
        elif typ == 5:
            parts = []
            for i in range(min(count,4)):
                n = struct.unpack(endian+"I",raw[i*8:i*8+4])[0]
                d = struct.unpack(endian+"I",raw[i*8+4:i*8+8])[0]
                parts.append(f"{n}/{d}" if d!=0 else f"{n}/0")
            return parts[0] if count==1 else " ".join(parts)
        elif typ == 9:
            vals = [struct.unpack(endian+"i",raw[i*4:i*4+4])[0] for i in range(min(count,4))]
            return str(vals[0]) if count==1 else " ".join(str(v) for v in vals)
        elif typ == 10:
            parts = []
            for i in range(min(count,4)):
                n = struct.unpack(endian+"i",raw[i*8:i*8+4])[0]
                d = struct.unpack(endian+"i",raw[i*8+4:i*8+8])[0]
                parts.append(f"{n}/{d}" if d!=0 else f"{n}/0")
            return parts[0] if count==1 else " ".join(parts)
        else:
            return "0x" + raw[:32].hex() + ("..." if len(raw)>32 else "")
    except (struct.error, IndexError):
        return "(parse error)"

def _walk_ifd(data, endian, ifd_offset, depth=0, visited=None):
    if visited is None: visited = set()
    if depth > 4 or ifd_offset in visited: return {}
    visited.add(ifd_offset)
    fields = {}
    try:
        if ifd_offset+2 > len(data): return fields
        count = struct.unpack(endian+"H", data[ifd_offset:ifd_offset+2])[0]
        if count > 500: count = 500
        for i in range(count):
            entry_offset = ifd_offset + 2 + i*12
            if entry_offset+12 > len(data): break
            tag, typ, cnt = struct.unpack(endian+"HHI", data[entry_offset:entry_offset+8])
            val_offset = entry_offset + 8
            tag_name = EXIF_TAG_NAMES.get(tag, f"tag_0x{tag:04x}")
            if tag in (0x8769,0xa005) and typ==4:
                try:
                    sub = struct.unpack(endian+"I",data[val_offset:val_offset+4])[0]
                    fields.update(_walk_ifd(data,endian,sub,depth+1,visited))
                except (struct.error,IndexError): pass
                continue
            if tag == 0x8825 and typ==4:
                try:
                    gps_off = struct.unpack(endian+"I",data[val_offset:val_offset+4])[0]
                    gps_f   = _walk_ifd(data,endian,gps_off,depth+1,visited)
                    for k,v in gps_f.items():
                        fields[k if k.startswith("GPS") else f"GPS_{k}"] = v
                except (struct.error,IndexError): pass
                continue
            if tag == 0x927c:
                type_size = _TIFF_TYPE_SIZE.get(typ,1)
                total     = type_size*cnt
                if total<=4: raw=data[val_offset:val_offset+total]
                else:
                    try:
                        ptr = struct.unpack(endian+"I",data[val_offset:val_offset+4])[0]
                        raw = data[ptr:ptr+min(total,256)]
                    except (struct.error,IndexError): raw=b""
                fields["MakerNote"] = "0x"+raw[:64].hex()+("..." if len(raw)>=64 else "")
                continue
            value = _read_tiff_value(data,endian,typ,cnt,val_offset)
            fields[tag_name] = value
    except (struct.error,IndexError): pass
    return fields

def parse_jpeg_exif(raw_bytes):
    result = {"present":False,"fields":{},"app_segments":[]}
    if not raw_bytes or len(raw_bytes)<4 or raw_bytes[:2]!=b"\xff\xd8": return result
    try:
        offset = 2
        while offset < len(raw_bytes)-4:
            if raw_bytes[offset] != 0xff: break
            marker = raw_bytes[offset+1]
            if 0xe0 <= marker <= 0xef:
                if offset+4 <= len(raw_bytes):
                    seg_len  = struct.unpack(">H",raw_bytes[offset+2:offset+4])[0]
                    seg_data = raw_bytes[offset+4:offset+2+seg_len]
                    seg_id   = seg_data[:16].split(b"\x00")[0].decode("latin-1",errors="replace")
                    result["app_segments"].append({"marker":f"APP{marker-0xe0}","id":seg_id,"size":seg_len})
                    if marker==0xe1 and seg_data[:4]==b"Exif":
                        tiff = seg_data[6:]
                        if len(tiff)>=8:
                            if tiff[:2]==b"II": endian="<"
                            elif tiff[:2]==b"MM": endian=">"
                            else:
                                offset+=2+seg_len; continue
                            ifd_offset = struct.unpack(endian+"I",tiff[4:8])[0]
                            fields     = _walk_ifd(tiff,endian,ifd_offset)
                            if fields:
                                result["present"] = True
                                result["fields"]  = fields
                    offset += 2+seg_len
                else: break
            elif marker in (0xda,0xd8,0xd9): break
            else:
                if offset+4>len(raw_bytes): break
                seg_len = struct.unpack(">H",raw_bytes[offset+2:offset+4])[0]
                offset += 2+seg_len
    except (struct.error,IndexError): pass
    return result

def parse_png_header(raw_bytes):
    result = {"width":None,"height":None,"color_depth":None,"color_type":None,
              "software":None,"metadata":{},"chunks":[]}
    if not raw_bytes or raw_bytes[:8]!=b"\x89PNG\r\n\x1a\n": return result
    try:
        result["width"]       = struct.unpack(">I",raw_bytes[16:20])[0]
        result["height"]      = struct.unpack(">I",raw_bytes[20:24])[0]
        result["color_depth"] = raw_bytes[24]
        result["color_type"]  = raw_bytes[25]
        offset = 8
        while offset+12 <= len(raw_bytes):
            length = struct.unpack(">I",raw_bytes[offset:offset+4])[0]
            ctype  = raw_bytes[offset+4:offset+8]
            cdata  = raw_bytes[offset+8:offset+8+length]
            result["chunks"].append(ctype.decode("latin-1",errors="replace"))
            if ctype == b"tEXt":
                parts = cdata.split(b"\x00",1)
                if len(parts)==2:
                    k = parts[0].decode("latin-1",errors="replace").strip()
                    v = parts[1].decode("latin-1",errors="replace").strip()
                    result["metadata"][k] = v
                    if k.lower()=="software": result["software"]=v
            elif ctype == b"iTXt":
                parts = cdata.split(b"\x00",1)
                if len(parts)==2:
                    k = parts[0].decode("latin-1",errors="replace").strip()
                    rest = parts[1]
                    idx  = rest.find(b"\x00",2)
                    if idx>=0:
                        idx2 = rest.find(b"\x00",idx+1)
                        if idx2>=0:
                            v = rest[idx2+1:].decode("utf-8",errors="replace").strip()
                            result["metadata"][f"iTXt:{k}"] = v
                            if k.lower()=="software": result["software"]=v
            elif ctype==b"IEND": break
            offset += 12+length
    except (struct.error,IndexError): pass
    return result

def parse_jpeg_dimensions(raw_bytes):
    try:
        offset = 2
        while offset < len(raw_bytes)-9:
            if raw_bytes[offset]!=0xff: break
            marker = raw_bytes[offset+1]
            if marker in (0xc0,0xc1,0xc2):
                h = struct.unpack(">H",raw_bytes[offset+5:offset+7])[0]
                w = struct.unpack(">H",raw_bytes[offset+7:offset+9])[0]
                d = raw_bytes[offset+4]
                return w,h,d
            if offset+4>len(raw_bytes): break
            length = struct.unpack(">H",raw_bytes[offset+2:offset+4])[0]
            offset += 2+length
    except (struct.error,IndexError): pass
    return None,None,None

# ── ZIP scanner ────────────────────────────────────────────────────────────────

def _zip_entry_meta(info):
    creator_os_code = getattr(info,"create_system",0)
    creator_os      = ZIP_OS_MAP.get(creator_os_code,f"code_{creator_os_code}")
    creator_ver     = getattr(info,"create_version",0)
    try:
        dt = datetime(*info.date_time)
        ts = dt.strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError,TypeError):
        ts = None
    comp_map = {0:"stored",8:"deflate",12:"bzip2",14:"lzma"}
    comp     = comp_map.get(info.compress_type,f"method_{info.compress_type}")
    ratio    = 0.0
    if info.file_size and info.file_size>0:
        ratio = round(info.compress_size/info.file_size,4)
    return {
        "zip_timestamp":ts,"zip_creator_version":creator_ver,
        "zip_creator_os_code":creator_os_code,"zip_creator_os":creator_os,
        "compression_method":comp,"size_compressed":info.compress_size,
        "compression_ratio":ratio,"crc32":f"{info.CRC:08x}",
    }

def scan_zip_objects(filepath):
    objects = []; error = None
    try:
        with zipfile.ZipFile(filepath,"r") as z:
            zip_comment = z.comment.decode("utf-8",errors="replace").strip() if z.comment else None
            for info in z.infolist():
                if info.is_dir(): continue
                path   = info.filename
                fname  = Path(path).name
                parent = str(Path(path).parent) if "/" in path else ""
                depth  = path.count("/")
                ext    = Path(fname).suffix.lower() if "." in fname else "(none)"
                size   = info.file_size
                try:
                    raw = z.read(info.filename)
                except Exception as re_err:
                    raw = b""; error = str(re_err)
                sha256     = hashlib.sha256(raw).hexdigest()
                magic      = raw[:16].hex() if raw else ""
                fmt_det    = detect_format(raw)
                text_content= None; text_parseable=False; text_length=None
                try:
                    text_content  = raw.decode("utf-8")
                    text_parseable= True
                    text_length   = len(text_content)
                except (UnicodeDecodeError,AttributeError): pass
                is_xml=False; xml_root=None; xml_ns=[]; xml_fc=None
                if text_parseable and text_content:
                    stripped = text_content.lstrip()
                    if stripped.startswith("<?xml") or stripped.startswith("<"):
                        is_xml  = True
                        xml_root, xml_fc = parse_xml_root_info(text_content)
                        xml_ns  = parse_xml_namespaces(text_content)
                width=height=color_depth=None
                exif_present=False; exif_fields={}; software_tag=None
                if not text_parseable and raw:
                    if fmt_det=="jpeg":
                        width,height,color_depth = parse_jpeg_dimensions(raw)
                        exif_result  = parse_jpeg_exif(raw)
                        exif_present = exif_result["present"]
                        exif_fields  = exif_result["fields"]
                        software_tag = exif_fields.get("Software")
                        if exif_result["app_segments"]:
                            exif_fields["_app_segments"] = str(exif_result["app_segments"])
                    elif fmt_det=="png":
                        png_info     = parse_png_header(raw)
                        width        = png_info["width"]
                        height       = png_info["height"]
                        color_depth  = png_info["color_depth"]
                        software_tag = png_info["software"]
                        if png_info["metadata"]:
                            exif_fields = {f"PNG:{k}":v for k,v in png_info["metadata"].items()}
                        if png_info["chunks"]:
                            exif_fields["_png_chunks"] = " ".join(png_info["chunks"])
                meta = _zip_entry_meta(info)
                objects.append({
                    "path":path,"filename":fname,"parent_folder":parent,
                    "depth":depth,"extension":ext,
                    "sha256":sha256,"crc32":meta["crc32"],
                    "size_bytes":size,"size_compressed":meta["size_compressed"],
                    "zip_timestamp":meta["zip_timestamp"],
                    "zip_creator_version":meta["zip_creator_version"],
                    "zip_creator_os_code":meta["zip_creator_os_code"],
                    "zip_creator_os":meta["zip_creator_os"],
                    "compression_method":meta["compression_method"],
                    "compression_ratio":meta["compression_ratio"],
                    "magic_bytes":magic,"format_detected":fmt_det,
                    "text_parseable":text_parseable,"text_content":text_content,
                    "text_length":text_length,"is_xml":is_xml,
                    "xml_root_element":xml_root,"xml_namespaces":xml_ns,
                    "xml_field_count":xml_fc,
                    "width":width,"height":height,"color_depth":color_depth,
                    "exif_present":exif_present,"exif_fields":exif_fields,
                    "software_tag":software_tag,"is_empty":size==0,
                })
    except zipfile.BadZipFile:
        return [],"Not a valid ZIP/OOXML file",None
    except OSError as e:
        return [],str(e),None

    total_unc  = sum(o["size_bytes"] for o in objects)
    total_cmp  = sum(o["size_compressed"] for o in objects)
    extensions = sorted(set(o["extension"] for o in objects))
    xml_count  = sum(1 for o in objects if o["is_xml"])
    bin_count  = sum(1 for o in objects if not o["text_parseable"] and not o["is_empty"])
    emp_count  = sum(1 for o in objects if o["is_empty"])
    med_count  = sum(1 for o in objects if "media" in o["parent_folder"].lower())
    deepest    = max(objects,key=lambda o:o["depth"],default=None)
    timestamps = [o["zip_timestamp"] for o in objects if o["zip_timestamp"]]
    ts_unique  = len(set(timestamps))
    all_ns     = []; seen_ns=set()
    for o in objects:
        for ns in o.get("xml_namespaces",[]):
            if ns not in seen_ns: all_ns.append(ns); seen_ns.add(ns)
    software_tags = list(set(o["software_tag"] for o in objects if o.get("software_tag")))

    summary = {
        "total_objects":len(objects),
        "total_size_bytes_uncompressed":total_unc,
        "total_size_bytes_compressed":total_cmp,
        "unique_extensions":extensions,
        "xml_object_count":xml_count,"binary_object_count":bin_count,
        "empty_object_count":emp_count,"media_object_count":med_count,
        "deepest_path":deepest["path"] if deepest else None,
        "deepest_depth":deepest["depth"] if deepest else 0,
        "zip_comment":zip_comment,
        "zip_timestamp_unique_count":ts_unique,
        "zip_timestamp_all_identical":ts_unique<=1 and len(timestamps)>0,
        "all_xml_namespaces":all_ns,
        "software_tags_found":software_tags,
    }
    return objects, summary, error

# ════════════════════════════════════════════════════════════════════════════════
# CONFIG & DATABASE (Research Mode)
# ════════════════════════════════════════════════════════════════════════════════

def load_cfg():
    if CFG_PATH.exists():
        try:
            with open(CFG_PATH,"r",encoding="utf-8") as f: return json.load(f)
        except Exception: pass
    return {"active_database":None,"last_opened":None}

def save_cfg(cfg):
    try:
        with open(CFG_PATH,"w",encoding="utf-8") as f: json.dump(cfg,f,indent=2)
    except OSError: pass

def _empty_db():
    return {"meta":{"name":"","created":now_iso(),"last_updated":now_iso(),
                    "version":VERSION,"total_entries":0,"deletions":[]},"entries":[]}

def load_db(path):
    path = Path(path)
    if not path.exists(): return None
    try:
        with open(path,"r",encoding="utf-8") as f: db=json.load(f)
        if "entries" not in db or "meta" not in db: return None
        return db
    except Exception: return None

def save_db(db, path):
    """
    Save the database using an atomic write pattern (write temp, then rename).

    WHY ATOMIC: A direct write to the database file risks corruption if the
    process is killed mid-write (power loss, Ctrl+C, disk full). With the
    atomic pattern, the original .json is untouched until the .tmp is fully
    written — the rename is atomic at the filesystem level on all major OS.
    If the process dies during write, the .json is intact. If during rename,
    the OS completes or reverts it — either way the .json is consistent.
    """
    path = Path(path)
    db["meta"]["last_updated"]  = now_iso()
    db["meta"]["total_entries"] = len(db["entries"])
    tmp = path.with_suffix(".tmp")
    try:
        with open(tmp,"w",encoding="utf-8") as f: json.dump(db,f,indent=2,ensure_ascii=False)
        shutil.move(str(tmp),str(path))
    except OSError as e:
        print(f"\n  ⚠  Could not save database: {e}")
        if tmp.exists(): tmp.unlink()

def next_id(db):
    if not db["entries"]: return 1
    return max(e["id"] for e in db["entries"]) + 1

# ── Database startup ───────────────────────────────────────────────────────────

def startup_database():
    cfg    = load_cfg()
    active = cfg.get("active_database")
    if active:
        p = Path(active)
        if p.exists():
            db = load_db(p)
            if db is not None: return db, p
        print(f"\n  ⚠  Last database not found: {active}")
    return _no_database_prompt(cfg)

def _no_database_prompt(cfg):
    clear(); print(); print(HEAVY_SEP)
    print(f"  {TOOL_NAME} v{VERSION}  |  By {BRAND}")
    print(HEAVY_SEP); print()
    print("  No database loaded.\n")
    print("   [1] Create a new database")
    print("   [2] Load an existing database")
    print("   [Q] Quit"); print()
    while True:
        choice = prompt("Select").upper()
        if choice=="1": return _create_database(cfg)
        elif choice=="2":
            result = _load_database_prompt(cfg)
            if result: return result
            print("\n   [1] Create a new database\n   [2] Load an existing database\n   [Q] Quit\n")
        elif choice=="Q": print("\n  Goodbye.\n"); sys.exit(0)
        else: print("  Invalid selection.")

def _create_database(cfg):
    section("CREATE NEW DATABASE"); print()
    print("  Database will be saved as a .json file.\n")
    while True:
        name = prompt("Database name (use underscores for spaces)")
        name = name.strip().replace(" ","_")
        if not name: print("  Name cannot be empty."); continue
        safe = "".join(c for c in name if c.isalnum() or c in "_-.")
        if not safe: print("  Name contains no valid characters."); continue
        break
    if not safe.endswith(".json"): safe += ".json"
    path = SCRIPT_DIR / safe
    if path.exists():
        if not yn(f"  {safe} already exists. Load it instead?"): return _create_database(cfg)
        db = load_db(path)
        if db is None: print("  ⚠  Not a valid DocExaminer database."); return _create_database(cfg)
    else:
        db = _empty_db(); db["meta"]["name"] = name
        save_db(db, path)
    cfg["active_database"] = str(path); cfg["last_opened"] = now_iso()
    save_cfg(cfg)
    print(f"\n  ✓  Database created: {path.name}")
    input("  Press Enter to continue..."); return db, path

def _load_database_prompt(cfg):
    section("LOAD DATABASE"); print()
    print("  Enter the path to an existing DocExaminer .json database.\n")
    raw = prompt("Database path (0 to cancel)")
    if raw.strip()=="0" or not raw.strip(): return None
    raw  = raw.strip().strip("'\""); path = Path(raw)
    if not path.exists():
        print(f"\n  ⚠  File not found: {path}"); input("  Press Enter to continue..."); return None
    db = load_db(path)
    if db is None:
        print(f"\n  ⚠  Not a valid DocExaminer database: {path.name}")
        input("  Press Enter to continue..."); return None
    cfg["active_database"] = str(path); cfg["last_opened"] = now_iso()
    save_cfg(cfg)
    print(f"\n  ✓  Loaded: {db.get('meta',{}).get('name',path.stem)}  ({len(db.get('entries',[]))} entries)")
    input("  Press Enter to continue..."); return db, path

# ════════════════════════════════════════════════════════════════════════════════
# RESEARCH MODE — INTAKE
# ════════════════════════════════════════════════════════════════════════════════

def intake_file(filepath):
    path = Path(filepath).resolve()
    if not path.exists():
        print(f"\n  ⚠  File not found: {path}"); return None
    ext = path.suffix.lower()
    if ext not in ALL_SUPPORTED:
        print(f"\n  ⚠  Unsupported file type: {ext}")
        print(f"     Supported: {', '.join(sorted(ALL_SUPPORTED))}"); return None
    file_size = path.stat().st_size

    section("STEP 1 — FILE DETECTION")
    print(f"\n  File     : {path.name}")
    print(f"  Path     : {path.parent}")
    print(f"  Size     : {fmt_size(file_size)}")
    print(f"  Detected : {FORMAT_NAMES.get(ext,'Unknown')} ({ext})")

    fmt_options = {str(i+1):f"{v} ({k})" for i,(k,v) in enumerate(FORMAT_NAMES.items())}
    fmt_options[str(len(fmt_options)+1)] = "Other — not listed"
    fmt_choice = prompt_choice(fmt_options, title="\n  Confirm document category:", allow_back=False)
    fmt_keys = list(FORMAT_NAMES.keys())
    if fmt_choice and int(fmt_choice)<=len(fmt_keys):
        confirmed_ext  = fmt_keys[int(fmt_choice)-1]
        confirmed_type = FORMAT_NAMES[confirmed_ext]
    else:
        print("  Unsupported format."); return None

    section("STEP 2 — GENERATOR CATEGORY")
    gen_cat_key = prompt_choice(GENERATOR_CATEGORIES, title="How was this document generated?")
    if gen_cat_key is None: return None
    gen_category = GENERATOR_CATEGORIES[gen_cat_key]
    platform=vendor=version=None

    section("STEP 3 — PLATFORM / APPLICATION")
    if gen_cat_key in GENERATOR_PLATFORMS:
        platforms    = GENERATOR_PLATFORMS[gen_cat_key]
        display_opts = {k:("Other — I'll type it in" if v["platform"] is None else v["platform"])
                        for k,v in platforms.items()}
        plat_choice  = prompt_choice(display_opts, title=f"Which {gen_category} platform?")
        if plat_choice is None: return None
        chosen = platforms[plat_choice]
        if chosen["platform"] is None:
            platform = prompt("Enter platform name")
            vendor   = prompt("Enter vendor / developer name (optional)")
        else:
            platform = chosen["platform"]
            vendor   = chosen.get("vendor","")
            version  = chosen.get("version","")
    elif gen_cat_key=="6": platform="Unknown"; vendor="Unknown"
    elif gen_cat_key=="7":
        platform = prompt("Enter platform / application name")
        vendor   = prompt("Enter vendor name (optional)")

    section("STEP 4 — DOCUMENT STATE")
    state_key = prompt_choice(DOCUMENT_STATES,
        title="Has this file been opened or modified since originally generated?")
    if state_key is None: return None
    doc_state = DOCUMENT_STATES[state_key]

    opened_with=""
    if state_key in ("2","3","4","5"):
        section("STEP 5 — OPENED WITH")
        ow_choice = prompt_choice(dict(OPENED_WITH), title="Which application opened or modified it?")
        if ow_choice is None: return None
        opened_with = prompt("Enter application name") if ow_choice=="5" else OPENED_WITH[ow_choice]

    section("STEP 6 — NOTES (OPTIONAL)")
    print("  Add context — export method, build version, custody notes, etc.")
    notes = prompt("Notes (press Enter to skip)", default="")

    section("EXTRACTING METADATA")
    print(f"\n  Computing file SHA-256...")
    sha256 = sha256_file(str(path))
    print(f"  {sha256}")

    # docProps for OOXML; PDF metadata for PDF
    core_fields = {}; app_fields = {}; core_xml_raw = ""; app_xml_raw = ""
    zip_contents = []; zip_scan_data = {}

    if ext in SUPPORTED_OOXML:
        print(f"\n  Extracting docProps (core.xml + app.xml)...")
        props = extract_docprops(str(path))
        if props["error"]:
            print(f"\n  ⚠  docProps error: {props['error']}")
            if not yn("  Continue?", default="n"): return None
        core_fields  = props["core_fields"]
        app_fields   = props["app_fields"]
        core_xml_raw = props["core_xml_raw"] or ""
        app_xml_raw  = props["app_xml_raw"]  or ""
        zip_contents = props["zip_contents"]

        print(f"\n  Scanning ZIP objects...")
        objects, zip_summary, zip_error = scan_zip_objects(str(path))
        if zip_error and not objects:
            print(f"\n  ⚠  ZIP scan error: {zip_error}")
        else:
            print(f"  {zip_summary.get('total_objects',0)} objects  |  "
                  f"{zip_summary.get('xml_object_count',0)} XML  |  "
                  f"{zip_summary.get('binary_object_count',0)} binary")
            if zip_summary.get("software_tags_found"):
                print(f"  ⚑  Software tags: {', '.join(zip_summary['software_tags_found'])}")
            if zip_summary.get("zip_timestamp_all_identical") and zip_summary.get("total_objects",0)>3:
                print(f"  ⚑  All ZIP timestamps identical")
            if zip_summary.get("zip_comment"):
                print(f"  ⚑  ZIP comment: {zip_summary['zip_comment'][:80]}")
        zip_scan_data = {"scanned_at":now_iso(),"summary":zip_summary,"objects":objects}

    elif ext in SUPPORTED_PDF:
        print(f"\n  Extracting PDF metadata...")

    section("STEP 7 — REVIEW BEFORE SAVING")
    print(f"\n  File          : {path.name}")
    print(f"  Size          : {fmt_size(file_size)}")
    print(f"  Format        : {confirmed_type}")
    print(f"  SHA-256       : {sha256[:48]}...")
    print(f"  Category      : {gen_category}")
    print(f"  Platform      : {platform}")
    if vendor:       print(f"  Vendor        : {vendor}")
    if version:      print(f"  Version       : {version}")
    print(f"  State         : {doc_state}")
    if opened_with:  print(f"  Opened With   : {opened_with}")
    if notes:        print(f"  Notes         : {notes}")

    if ext in SUPPORTED_OOXML:
        print(f"\n  {'─'*62}\n  EXTRACTED — core.xml\n  {'─'*62}")
        if core_fields:
            for k,v in core_fields.items(): print(f"   {k:<35} {normalize_value(v)}")
        else: print(f"   {ABSENT}")
        print(f"\n  {'─'*62}\n  EXTRACTED — app.xml\n  {'─'*62}")
        if app_fields:
            for k,v in app_fields.items(): print(f"   {k:<35} {normalize_value(v)}")
        else: print(f"   {ABSENT}")
        print(f"\n  {'─'*62}\n  ZIP SCAN SUMMARY\n  {'─'*62}")
        zs = zip_scan_data.get("summary",{})
        print(f"   Total objects    {zs.get('total_objects',0)}")
        print(f"   Uncompressed     {fmt_size(zs.get('total_size_bytes_uncompressed',0))}")
        print(f"   XML objects      {zs.get('xml_object_count',0)}")
        print(f"   Binary objects   {zs.get('binary_object_count',0)}")
        exts = " ".join(zs.get("unique_extensions",[]))
        print(f"   Extensions       {exts if exts else NONE_VAL}")
        zc = zs.get("zip_comment","")
        print(f"   ZIP comment      {zc if zc else NONE_VAL}")
        ts_id = zs.get("zip_timestamp_all_identical",False)
        ts_u  = zs.get("zip_timestamp_unique_count",0)
        print(f"   ZIP timestamps   {'all identical ⚑' if ts_id else f'{ts_u} unique'}")
        st = zs.get("software_tags_found",[])
        if st: print(f"   Software tags    {', '.join(st)}")

    elif ext in SUPPORTED_PDF:
        print(f"\n  PDF metadata will be stored in database.")

    print()
    if not yn("  Save to database?"): print("  Intake cancelled."); return None

    return {
        "id":0,"submitted_at":now_iso(),
        "original_filename":path.name,"file_size_bytes":file_size,
        "sha256":sha256,"format":confirmed_type,"format_ext":confirmed_ext,
        "generator_category":gen_category,"platform":platform or "",
        "vendor":vendor or "","version":version or "",
        "document_state":doc_state,"opened_with":opened_with,"notes":notes,
        "core_fields":core_fields,"app_fields":app_fields,
        "core_xml_raw":core_xml_raw,"app_xml_raw":app_xml_raw,
        "zip_contents":zip_contents,"zip_scan":zip_scan_data,
    }

# ════════════════════════════════════════════════════════════════════════════════
# RESEARCH MODE — COMMANDS
# ════════════════════════════════════════════════════════════════════════════════

def cmd_add(db, db_path, filepath=None):
    header(db_path, db)
    print("  ADD DOCUMENT TO DATABASE\n")
    if not filepath:
        filepath = prompt("File path (drag & drop or type path)")
    filepath = filepath.strip().strip("'\"")
    if not filepath: print("  No file path provided."); return None
    try:
        sha = sha256_file(filepath)
        existing = [e for e in db["entries"] if e.get("sha256")==sha]
        if existing:
            e = existing[0]
            print(f"\n  ⚠  DUPLICATE DETECTED")
            print(f"     Matches entry #{e['id']}: {e['original_filename']}")
            print(f"     Platform: {e['platform']}  |  State: {state_short(e['document_state'])}")
            print(f"\n     [1] Skip\n     [2] Add as separate entry anyway")
            if prompt("Select",default="1")!="2":
                print("  Skipped."); return None
    except (OSError,FileNotFoundError): pass
    entry = intake_file(filepath)
    if entry is None: return None
    db = load_db(db_path) or db
    entry["id"] = next_id(db)
    db["entries"].append(entry)
    save_db(db, db_path)
    zobj = entry.get("zip_scan",{}).get("summary",{}).get("total_objects","?")
    print(f"\n  ✓  Saved as entry #{entry['id']}: {entry['original_filename']}")
    print(f"     Platform: {entry['platform']}  |  State: {state_short(entry['document_state'])}")
    if entry['format_ext'] in SUPPORTED_OOXML:
        print(f"     ZIP objects: {zobj}")
    input("\n  Press Enter to continue...")
    return load_db(db_path)

def cmd_list(db, db_path):
    header(db_path, db)
    print("  DATABASE ENTRIES\n")
    if not db["entries"]:
        print("  No entries yet. Use [A] to add a document.")
        input("\n  Press Enter to continue..."); return
    print(f"  {'ID':<5} {'Fmt':<5} {'Platform':<24} {'State':<16} {'Obj':>4}  {'File'}")
    print(f"  {SEPARATOR}")
    for e in db["entries"]:
        obj_count = e.get("zip_scan",{}).get("summary",{}).get("total_objects","")
        ext       = e.get("format_ext","")
        fmt_short = {"docx":"DOCX","xlsx":"XLSX","pptx":"PPTX","pdf":"PDF"}.get(ext.lstrip("."),"???")
        print(f"  #{e['id']:<4} {fmt_short:<5} "
              f"{truncate(e.get('platform','Unknown'),23):<24} "
              f"{truncate(state_short(e.get('document_state','')),15):<16} "
              f"{str(obj_count) if obj_count else '—':>4}  "
              f"{e.get('original_filename','')}")
    print(f"\n  Total: {len(db['entries'])} entries  |  Database: {db_path}")
    input("\n  Press Enter to continue...")

def cmd_delete(db, db_path):
    header(db_path, db)
    print("  DELETE ENTRY\n")
    if not db["entries"]:
        print("  No entries in database.")
        input("\n  Press Enter to continue..."); return db
    print(f"  {'ID':<5} {'Platform':<24} {'State':<16} {'File'}")
    print(f"  {SEPARATOR}")
    for e in db["entries"]:
        print(f"  #{e['id']:<4} "
              f"{truncate(e.get('platform','Unknown'),23):<24} "
              f"{truncate(state_short(e.get('document_state','')),15):<16} "
              f"{e.get('original_filename','')}")
    print()
    raw = prompt("Enter ID to delete (0 to cancel)", default="0")
    if raw.strip()=="0": return db
    try: del_id=int(raw.strip())
    except ValueError:
        print("  Invalid ID."); input("\n  Press Enter to continue..."); return db
    target = next((e for e in db["entries"] if e["id"]==del_id),None)
    if not target:
        print(f"\n  ⚠  No entry with ID #{del_id}.")
        input("  Press Enter to continue..."); return db
    section(f"ENTRY #{del_id} — FULL DETAIL")
    print_entry_detail(target)
    print()
    print(f"  ⚠  This action cannot be undone.")
    confirm = prompt(f"Type {del_id} to confirm, 0 to cancel")
    if confirm.strip()!=str(del_id):
        print("  Deletion cancelled."); input("\n  Press Enter to continue..."); return db
    if "deletions" not in db["meta"]: db["meta"]["deletions"]=[]
    db["meta"]["deletions"].append({
        "id":target["id"],"filename":target.get("original_filename",""),
        "platform":target.get("platform",""),"sha256":target.get("sha256",""),
        "deleted_at":now_iso(),
    })
    db["entries"] = [e for e in db["entries"] if e["id"]!=del_id]
    save_db(db, db_path)
    print(f"\n  ✓  Entry #{del_id} deleted and logged.")
    input("\n  Press Enter to continue..."); return load_db(db_path)

def cmd_new_database(cfg):
    clear(); header(); return _create_database(cfg)

def cmd_load_database(cfg):
    clear(); header(); return _load_database_prompt(cfg)

# ════════════════════════════════════════════════════════════════════════════════
# RESEARCH MODE — COMPARISON ENGINE
# ════════════════════════════════════════════════════════════════════════════════

def cmd_compare(db, db_path):
    header(db_path, db)
    print("  COMPARE DOCUMENTS\n")
    if len(db["entries"])<2:
        print("  Need at least 2 entries to compare.")
        input("\n  Press Enter to continue..."); return

    print(f"  {'ID':<5} {'Fmt':<5} {'Platform':<24} {'State':<16} {'File'}")
    print(f"  {SEPARATOR}")
    for e in db["entries"]:
        ext = e.get("format_ext","")
        fmt_short = {"docx":"DOCX","xlsx":"XLSX","pptx":"PPTX","pdf":"PDF"}.get(ext.lstrip("."),"???")
        print(f"  #{e['id']:<4} {fmt_short:<5} "
              f"{truncate(e.get('platform','Unknown'),23):<24} "
              f"{truncate(state_short(e.get('document_state','')),15):<16} "
              f"{e.get('original_filename','')}")

    print(f"\n  How would you like to select documents?\n")
    docx_c = sum(1 for e in db["entries"] if e.get("format_ext")==".docx")
    xlsx_c = sum(1 for e in db["entries"] if e.get("format_ext")==".xlsx")
    pptx_c = sum(1 for e in db["entries"] if e.get("format_ext")==".pptx")
    pdf_c  = sum(1 for e in db["entries"] if e.get("format_ext")==".pdf")
    total  = len(db["entries"])

    s1_opts = {}
    if docx_c: s1_opts["1"] = f"All DOCX  ({docx_c})"
    if xlsx_c: s1_opts["2"] = f"All XLSX  ({xlsx_c})"
    if pptx_c: s1_opts["3"] = f"All PPTX  ({pptx_c})"
    if pdf_c:  s1_opts["4"] = f"All PDF   ({pdf_c})"
    s1_opts["5"] = f"All entries  ({total})"
    s1_opts["6"] = "By generator / platform"
    s1_opts["7"] = "By document state"
    s1_opts["8"] = "Manual — enter IDs"

    s1 = prompt_choice(s1_opts, allow_back=True)
    if s1 is None: return

    ext_map = {"1":".docx","2":".xlsx","3":".pptx","4":".pdf"}
    if s1 in ext_map:
        pool = [e for e in db["entries"] if e.get("format_ext")==ext_map[s1]]
        filter_desc = {"1":"DOCX","2":"XLSX","3":"PPTX","4":"PDF"}[s1]
    elif s1=="5":
        pool = list(db["entries"]); filter_desc="All types"
    elif s1=="6":
        pool, filter_desc = _filter_by_generator(db["entries"])
        if pool is None: return
    elif s1=="7":
        pool, filter_desc = _filter_by_state(db["entries"])
        if pool is None: return
    elif s1=="8":
        pool, filter_desc = _filter_manual(db["entries"])
        if pool is None: return
    else:
        pool=list(db["entries"]); filter_desc="All"

    if not pool:
        print("  No entries match that filter.")
        input("\n  Press Enter to continue..."); return

    if len(pool)>1 and s1 in ext_map or s1=="5":
        print(f"\n  {len(pool)} entries found.\n  Refine further?\n")
        ref_opts={"1":f"No — use all {len(pool)}","2":"By generator / platform","3":"By document state"}
        r = prompt_choice(ref_opts, allow_back=False)
        if r=="2":
            pool, extra = _filter_by_generator(pool)
            if pool is None: return
            filter_desc += f" → {extra}"
        elif r=="3":
            pool, extra = _filter_by_state(pool)
            if pool is None: return
            filter_desc += f" → {extra}"

    if len(pool)<2:
        print("  Need at least 2 entries after filtering.")
        input("\n  Press Enter to continue..."); return

    n = len(pool)
    if   n<=SCALE_COLUMN_MAX: renderer_desc="Side-by-side columns"
    elif n<=SCALE_BATCH_MAX:  renderer_desc=f"Batched columns (groups of {BATCH_SIZE})"
    else:                     renderer_desc="Field-centric vertical"

    section("SELECTION SUMMARY")
    print(f"\n  Filter     : {filter_desc}")
    print(f"  Entries    : {n}")
    print(f"  Renderer   : {renderer_desc}")
    print()
    for e in pool:
        print(f"  #{e['id']:<4} "
              f"{truncate(e.get('platform','Unknown'),23):<24} "
              f"{truncate(state_short(e.get('document_state','')),15):<16} "
              f"{e.get('original_filename','')}")
    print()
    if not yn("  Proceed?"): return

    diff_only = False
    if n>DIFF_OFFER_ABOVE:
        print(f"\n  {n} entries — view mode:")
        print(f"   [1] All fields\n   [2] Differences only")
        diff_only = prompt("Select",default="1")=="2"

    if   n<=SCALE_COLUMN_MAX: _render_columns(pool, diff_only)
    elif n<=SCALE_BATCH_MAX:  _render_batched(pool, diff_only)
    else:                     _render_field_centric(pool, diff_only)

    _render_zip_terminal_summary(pool)

    print()
    if yn("  Export full comparison to CSV (includes all ZIP objects)?"):
        _export_csv(pool, db_path)
    input("\n  Press Enter to continue...")

def _filter_by_generator(pool):
    platforms = {}
    for e in pool:
        p = e.get("platform") or "Unknown"
        platforms[p] = platforms.get(p,0)+1
    opts = {str(i+1):f"{p}  ({c})" for i,(p,c) in enumerate(sorted(platforms.items()))}
    opts[str(len(opts)+1)] = f"All platforms  ({len(pool)})"
    choice = prompt_choice(opts, title="Select generator / platform:", allow_back=True)
    if choice is None: return None, None
    if int(choice)==len(opts): return pool,"All generators"
    chosen = list(sorted(platforms.keys()))[int(choice)-1]
    return [e for e in pool if (e.get("platform") or "Unknown")==chosen], chosen

def _filter_by_state(pool):
    states = {}
    for e in pool:
        s = state_short(e.get("document_state",""))
        states[s] = states.get(s,0)+1
    opts = {str(i+1):f"{s}  ({c})" for i,(s,c) in enumerate(sorted(states.items()))}
    opts[str(len(opts)+1)] = f"All states  ({len(pool)})"
    choice = prompt_choice(opts, title="Select document state:", allow_back=True)
    if choice is None: return None, None
    if int(choice)==len(opts): return pool,"All states"
    chosen = list(sorted(states.keys()))[int(choice)-1]
    return [e for e in pool if state_short(e.get("document_state",""))==chosen], chosen

def _filter_manual(entries):
    print(f"\n  {'ID':<5} {'Platform':<24} {'State':<16} {'File'}")
    print(f"  {SEPARATOR}")
    for e in entries:
        print(f"  #{e['id']:<4} "
              f"{truncate(e.get('platform','Unknown'),23):<24} "
              f"{truncate(state_short(e.get('document_state','')),15):<16} "
              f"{e.get('original_filename','')}")
    print(f"\n  Enter IDs (comma-separated  |  'all'):")
    raw = prompt("IDs").strip().lower()
    if raw=="all": return list(entries),"Manual — all"
    try:
        ids = [int(x.strip()) for x in raw.split(",") if x.strip()]
        return [e for e in entries if e["id"] in ids], f"Manual — IDs {ids}"
    except ValueError: print("  Invalid input."); return None, None

# ── Comparison renderers ───────────────────────────────────────────────────────

def _union_fields(entries):
    all_core,all_app=[],[];seen_c,seen_a=set(),set()
    for e in entries:
        for f in e.get("core_fields",{}):
            if f not in seen_c: all_core.append(f); seen_c.add(f)
        for f in e.get("app_fields",{}):
            if f not in seen_a: all_app.append(f); seen_a.add(f)
    return all_core, all_app

def _build_layout(n):
    fw=28; available=MAX_LINE-fw-2
    vw=max(12,min(24,available//n-3))
    return fw,vw

def _col_sep(fw,vw,n): return "  "+"─"*(fw+(vw+3)*n)

def _col_header_row(entries,fw,vw):
    line="  "+" "*fw
    for e in entries: line+=f" │ {truncate(e.get('platform') or 'Unknown',vw):<{vw}}"
    print(line); print(_col_sep(fw,vw,len(entries)))

def _col_data_row(field,source,entries,fw,vw,diff_only):
    vals=[]
    for e in entries:
        raw=e.get(f"{source}_fields",{}).get(field,ABSENT)
        vals.append(BLANK if (raw==BLANK or (raw!=ABSENT and str(raw).strip()=="")) else str(raw))
    if diff_only and len(set(vals))==1: return
    line="  "+f"{truncate(field,fw):<{fw}}"
    for val in vals: line+=f" │ {truncate(val,vw):<{vw}}"
    if len(set(vals))==1: line+="  ◈"
    print(line)

def _intake_row_col(label,key,entries,fw,vw,diff_only):
    vals=[]
    for e in entries:
        raw=e.get(key,"")
        val=(str(raw)[:24]+"...") if key=="sha256" and raw else normalize_value(raw)
        vals.append(val)
    if diff_only and len(set(vals))==1: return
    line="  "+f"{truncate(label,fw):<{fw}}"
    for val in vals: line+=f" │ {truncate(val,vw):<{vw}}"
    if len(set(vals))==1: line+="  ◈"
    print(line)

INTAKE_FIELDS = [
    ("Format","format"),("Generator Category","generator_category"),
    ("Platform","platform"),("Vendor","vendor"),("Version","version"),
    ("Document State","document_state"),("Opened With","opened_with"),
    ("File Size","file_size_bytes"),("SHA-256","sha256"),
    ("Notes","notes"),("Submitted","submitted_at"),
]

def _print_legend(n,diff_only):
    print(f"\n  Documents : {n}")
    if diff_only: print(f"  View mode : Differences only")
    print(f"  ◈ = identical across all selected entries\n")

def _render_notable_diffs(entries,all_core,all_app):
    print(f"\n  {'─'*66}\n  NOTABLE DIFFERENCES\n  {'─'*66}")
    diffs=[]
    for field,source in [(f,"core") for f in all_core]+[(f,"app") for f in all_app]:
        vals=[]
        for e in entries:
            raw=e.get(f"{source}_fields",{}).get(field,ABSENT)
            vals.append(BLANK if (raw==BLANK or (raw!=ABSENT and str(raw).strip()=="")) else str(raw))
        if len(set(vals))>1: diffs.append((field,source,vals))
    if not diffs:
        print(f"\n  All fields identical.")
    else:
        for field,source,vals in diffs:
            print(f"\n  {field}  ({source}.xml)")
            for e,v in zip(entries,vals):
                print(f"   #{e['id']:<4}  {truncate(e.get('platform','Unknown'),22):<24}  →  {v}")
        print(f"\n  {len(diffs)} field(s) differ.")

def _render_columns(entries,diff_only=False):
    n=len(entries); fw,vw=_build_layout(n)
    all_core,all_app=_union_fields(entries)
    section("COMPARISON RESULTS"); _print_legend(n,diff_only)
    sep=_col_sep(fw,vw,n)
    for title,src,fields in [
        ("INTAKE METADATA",None,None),
        ("core.xml  —  Document Information Properties","core",all_core),
        ("app.xml  —  Extended / Application Properties","app",all_app),
    ]:
        print(f"\n{sep}\n  {title}\n{sep}")
        _col_header_row(entries,fw,vw)
        if src is None:
            for label,key in INTAKE_FIELDS: _intake_row_col(label,key,entries,fw,vw,diff_only)
        elif fields:
            for f in fields: _col_data_row(f,src,entries,fw,vw,diff_only)
        else: print(f"  (no {src}.xml fields found)")
    _render_notable_diffs(entries,all_core,all_app)

def _render_batched(entries,diff_only=False):
    all_core,all_app=_union_fields(entries)
    batches=[entries[i:i+BATCH_SIZE] for i in range(0,len(entries),BATCH_SIZE)]
    section(f"COMPARISON RESULTS  (batched — {BATCH_SIZE} entries per group)")
    _print_legend(len(entries),diff_only)
    for b_idx,batch in enumerate(batches):
        fw,vw=_build_layout(len(batch))
        start=b_idx*BATCH_SIZE+1; end=start+len(batch)-1
        print(f"\n  {'━'*60}\n  Entries #{start}–#{end}\n  {'━'*60}")
        sep=_col_sep(fw,vw,len(batch))
        for title,src,fields in [
            ("INTAKE METADATA",None,None),
            ("core.xml","core",all_core),("app.xml","app",all_app),
        ]:
            print(f"\n  {title}\n{sep}"); _col_header_row(batch,fw,vw)
            if src is None:
                for label,key in INTAKE_FIELDS: _intake_row_col(label,key,batch,fw,vw,diff_only)
            elif fields:
                for f in fields: _col_data_row(f,src,batch,fw,vw,diff_only)
    _render_notable_diffs(entries,all_core,all_app)

def _render_field_centric(entries,diff_only=False):
    from collections import Counter
    all_core,all_app=_union_fields(entries)
    section(f"COMPARISON RESULTS  ({len(entries)} entries — field-centric view)")
    _print_legend(len(entries),diff_only)
    print(f"  ENTRY INDEX\n  {SEPARATOR}")
    for e in entries:
        print(f"  #{e['id']:<4}  {truncate(e.get('platform','Unknown'),22):<24}"
              f"  {truncate(e.get('format',''),14):<16}"
              f"  {truncate(state_short(e.get('document_state','')),14):<16}"
              f"  {e.get('original_filename','')}")
    def field_block(field,source):
        fkey=f"{source}_fields"; vals=[]
        for e in entries:
            raw=e.get(fkey,{}).get(field,ABSENT)
            vals.append(BLANK if (raw==BLANK or (raw!=ABSENT and str(raw).strip()=="")) else str(raw))
        if diff_only and len(set(vals))==1: return
        flag="  ◈ identical" if len(set(vals))==1 else ""
        print(f"\n  ── {field}  ({source}.xml){flag}\n  {'─'*62}")
        for e,val in zip(entries,vals):
            print(f"   #{e['id']:<4}  {truncate(e.get('platform','Unknown'),20):<22}  →  {val}")
        counts=Counter(vals)
        summary="  |  ".join(f"{v!r} ×{c}" for v,c in counts.most_common())
        print(f"  Unique values : {len(counts)}   {summary}")
    print(f"\n\n  {'═'*66}\n  core.xml\n  {'═'*66}")
    for f in all_core: field_block(f,"core")
    print(f"\n\n  {'═'*66}\n  app.xml\n  {'═'*66}")
    for f in all_app:  field_block(f,"app")
    _render_notable_diffs(entries,all_core,all_app)

def _render_zip_terminal_summary(entries):
    all_paths=[]; seen=set()
    for e in entries:
        for obj in e.get("zip_scan",{}).get("objects",[]):
            p=obj["path"]
            if p not in seen: all_paths.append(p); seen.add(p)
    if not all_paths: return
    present_all=present_some=present_one=0
    for p in all_paths:
        count=sum(1 for e in entries if any(o["path"]==p for o in e.get("zip_scan",{}).get("objects",[])))
        if count==len(entries): present_all+=1
        elif count==1:          present_one+=1
        else:                   present_some+=1
    print(f"\n  {'─'*66}")
    print(f"  ZIP SCAN SUMMARY  —  export CSV for full object comparison")
    print(f"  {'─'*66}")
    print(f"  Unique object paths across all documents : {len(all_paths)}")
    print(f"  Present in ALL documents                 : {present_all}")
    print(f"  Present in SOME documents                : {present_some}")
    print(f"  Present in only ONE document             : {present_one}")
    all_tags=[]
    for e in entries:
        for t in e.get("zip_scan",{}).get("summary",{}).get("software_tags_found",[]):
            if t not in all_tags: all_tags.append(t)
    if all_tags: print(f"  Software tags found                      : {', '.join(all_tags)}")
    print(f"\n  Full ZIP object matrix → export to CSV.")

def _find_zip_obj(entry, path):
    for obj in entry.get("zip_scan",{}).get("objects",[]):
        if obj["path"]==path: return obj
    return None

def _export_csv(entries, db_path):
    # Write directly to the current working directory — wherever the examiner
    # launched the script from. No subdirectory. The database may live anywhere
    # (network share, case drive, USB) — cwd is always the correct output location.
    ts    = run_timestamp()
    fname = Path(os.getcwd()) / f"Research_Mode_Report_{ts}.csv"
    all_core,all_app = _union_fields(entries)
    all_zip_paths=[]; seen_paths=set()
    for e in entries:
        for obj in e.get("zip_scan",{}).get("objects",[]):
            p=obj["path"]
            if p not in seen_paths: all_zip_paths.append(p); seen_paths.add(p)
    OBJ_FIELDS = [
        "sha256","crc32","size_bytes","size_compressed","extension",
        "zip_timestamp","zip_creator_version","zip_creator_os",
        "compression_method","compression_ratio",
        "magic_bytes","format_detected",
        "text_parseable","text_length","is_xml",
        "xml_root_element","xml_namespaces","xml_field_count",
        "width","height","color_depth",
        "exif_present","exif_fields","software_tag","is_empty",
    ]
    ZIP_SUMMARY_FIELDS = [
        "total_objects","total_size_bytes_uncompressed","total_size_bytes_compressed",
        "unique_extensions","xml_object_count","binary_object_count",
        "empty_object_count","media_object_count","deepest_path","deepest_depth",
        "zip_comment","zip_timestamp_unique_count","zip_timestamp_all_identical",
        "software_tags_found","all_xml_namespaces",
    ]
    intake_keys = [
        "original_filename","format","format_ext","generator_category","platform",
        "vendor","version","document_state","opened_with",
        "file_size_bytes","sha256","notes","submitted_at",
    ]
    col_headers = ["Field","Source"]+[f"#{e['id']} {e.get('platform','Unknown')}" for e in entries]
    with open(fname,"w",newline="",encoding="utf-8") as csvf:
        writer = csv.writer(csvf)
        writer.writerow(col_headers)
        writer.writerow(["--- INTAKE METADATA ---",""])
        for key in intake_keys:
            writer.writerow([key,"intake"]+[normalize_value(e.get(key,"")) for e in entries])
        writer.writerow(["--- core.xml ---",""])
        for field in all_core:
            writer.writerow([field,"core.xml"]+[e.get("core_fields",{}).get(field,ABSENT) or BLANK for e in entries])
        writer.writerow(["--- app.xml ---",""])
        for field in all_app:
            writer.writerow([field,"app.xml"]+[e.get("app_fields",{}).get(field,ABSENT) or BLANK for e in entries])
        writer.writerow(["--- ZIP SCAN SUMMARY ---",""])
        for field in ZIP_SUMMARY_FIELDS:
            row=[field,"zip_summary"]
            for e in entries:
                val=e.get("zip_scan",{}).get("summary",{}).get(field,ABSENT)
                if isinstance(val,list): val=" | ".join(str(x) for x in val) if val else BLANK
                row.append(normalize_value(val))
            writer.writerow(row)
        writer.writerow(["--- ZIP OBJECTS (sha256 if present / (absent) if not) ---",""])
        for path in all_zip_paths:
            writer.writerow([path,"zip_object:sha256"]+[
                (_find_zip_obj(e,path) or {}).get("sha256",ABSENT) for e in entries
            ])
        writer.writerow(["--- ZIP OBJECTS DETAIL ---",""])
        for path in all_zip_paths:
            for field in OBJ_FIELDS:
                row=[f"{path} :: {field}","zip_object"]
                for e in entries:
                    obj=_find_zip_obj(e,path)
                    if obj is None: row.append(ABSENT)
                    else:
                        val=obj.get(field)
                        if isinstance(val,list): val=" | ".join(str(x) for x in val) if val else BLANK
                        elif isinstance(val,dict): val=json.dumps(val) if val else BLANK
                        row.append(normalize_value(val))
                writer.writerow(row)
        writer.writerow(["--- XML CONTENT (text_content for XML objects) ---",""])
        xml_paths=[p for p in all_zip_paths if any(
            _find_zip_obj(e,p) and _find_zip_obj(e,p).get("is_xml") for e in entries
        )]
        for path in xml_paths:
            row=[f"{path} :: text_content","zip_xml_content"]
            for e in entries:
                obj=_find_zip_obj(e,path)
                if obj is None: row.append(ABSENT)
                else:
                    content=obj.get("text_content") or BLANK
                    if len(content)>8000: content=content[:8000]+"... [truncated]"
                    row.append(content)
            writer.writerow(row)
    print(f"\n  ✓  Exported to: {fname}")
    return fname

# ════════════════════════════════════════════════════════════════════════════════
# FORENSIC EXAMINATION MODE
# ════════════════════════════════════════════════════════════════════════════════

def empty_scan_row(file_path):
    row = {h:"" for h in SCAN_HEADERS}
    row["file_path"] = file_path
    row["file_name"] = os.path.basename(file_path)
    row["extension"] = Path(file_path).suffix.lower()
    return row

def scan_file(file_path, ts_utc, ts_local):
    ext    = Path(file_path).suffix.lower()
    fname  = os.path.basename(file_path)
    sha256 = ""
    exc_base = {
        "file_path":file_path,"file_name":fname,"extension":ext,"sha256":"",
        "error_type":"","error_message":"",
        "scan_timestamp_utc":ts_utc,"scan_timestamp_local":ts_local,
    }
    try:
        sha256 = sha256_file(file_path)
    except Exception as e:
        exc_base["error_type"]="HashError"; exc_base["error_message"]=f"Hash failed: {e}"
        return None, exc_base
    exc_base["sha256"] = sha256
    if ext not in ALL_SUPPORTED:
        exc_base["error_type"]="UnsupportedFileType"
        exc_base["error_message"]=f"Extension '{ext}' not supported. Supported: {sorted(ALL_SUPPORTED)}"
        return None, exc_base
    row = empty_scan_row(file_path)
    row["sha256"] = sha256
    try:
        row.update(get_fs_times(file_path))
    except Exception as e:
        exc_base["error_type"]="FilesystemError"; exc_base["error_message"]=f"Stat failed: {e}"
        return None, exc_base
    try:
        row.update(get_zone_identifier(file_path))
    except Exception as e:
        row["ads_present"]="Error"; row["zone_id_label"]=f"ADS read error: {e}"
    try:
        if ext in SUPPORTED_OOXML:
            row.update(get_ooxml_metadata(file_path))
            row.update(get_zip_summary(file_path))
        elif ext in SUPPORTED_PDF:
            row.update(get_pdf_metadata(file_path))
    except Exception as e:
        exc_base["error_type"]="MetadataError"; exc_base["error_message"]=f"Metadata failed: {e}"
        return None, exc_base

    # ── Normalized cross-type fields ──────────────────────────────────────────
    row["normalized_author"] = (
        row.get("dc_creator") or row.get("pdf_author") or ""
    )
    row["normalized_created_utc"] = (
        row.get("doc_created_utc") or row.get("pdf_created_utc") or ""
    )
    row["normalized_application"] = (
        row.get("application") or row.get("pdf_producer") or ""
    )

    # ── Derived: timestamp delta and created_equals_modified ──────────────────
    created_str  = row.get("doc_created_utc") or row.get("pdf_created_utc") or ""
    modified_str = row.get("doc_modified_utc") or row.get("pdf_modified_utc") or ""
    delta_secs   = ""
    created_eq   = ""
    if created_str and modified_str:
        try:
            fmt  = "%Y-%m-%d %H:%M:%S"
            c_dt = datetime.strptime(created_str,  fmt).replace(tzinfo=timezone.utc)
            m_dt = datetime.strptime(modified_str, fmt).replace(tzinfo=timezone.utc)
            delta      = int(abs((m_dt - c_dt).total_seconds()))
            delta_secs = str(delta)
            created_eq = "True" if delta <= 2 else "False"
        except (ValueError, TypeError):
            pass
    # threshold: 2 seconds (not 0) accounts for generators that may have a
    # small clock difference between setting the two timestamps, and for the
    # edge case where a document is created and immediately saved by a human.
    # This is the primary single-column AI triage field — sort descending
    # in Excel to float all likely AI-generated documents to the top.
    row["timestamp_delta_seconds"] = delta_secs
    row["created_equals_modified"] = created_eq

    return row, None

def run_forensic_scan(scan_dir, output_dir):
    ts       = run_timestamp()
    ts_utc   = fmt_dt(now_utc())
    ts_local = fmt_dt(to_local(now_utc()))
    scan_csv = os.path.join(output_dir, f"Forensic_Mode_Scan_Report_{ts}.csv")
    exc_csv  = os.path.join(output_dir, f"Forensic_Mode_Exceptions_Report_{ts}.csv")
    total_found=total_success=total_exc=0

    print(f"\n  Scan directory : {scan_dir}")
    print(f"  Target types   : {sorted(ALL_SUPPORTED)}")
    print(f"  Output folder  : {output_dir}")
    print(f"\n  Scanning", end="", flush=True)

    with (open(scan_csv,"w",newline="",encoding="utf-8") as sf,
          open(exc_csv, "w",newline="",encoding="utf-8") as ef):
        scan_writer = csv.DictWriter(sf, fieldnames=SCAN_HEADERS)
        exc_writer  = csv.DictWriter(ef, fieldnames=EXCEPTION_HEADERS)
        scan_writer.writeheader()
        exc_writer.writeheader()
        for dirpath, _dirs, files in os.walk(scan_dir):
            for fname in sorted(files):
                ext = Path(fname).suffix.lower()
                if ext not in ALL_SUPPORTED: continue
                total_found += 1
                file_path    = os.path.join(dirpath, fname)
                row, exc     = scan_file(file_path, ts_utc, ts_local)
                if row:  scan_writer.writerow(row); total_success+=1
                if exc:  exc_writer.writerow(exc);  total_exc+=1
                if total_found % 10 == 0: print(".", end="", flush=True)

    print()
    print()
    print("=" * 56)
    print(f"  SCAN COMPLETE  |  {TOOL_NAME} v{VERSION}")
    print("=" * 56)
    print(f"  Directory   : {scan_dir}")
    print(f"  Found       : {total_found}")
    print(f"  Succeeded   : {total_success}")
    print(f"  Exceptions  : {total_exc}")
    print(f"  Output      : {output_dir}")
    print("=" * 56)
    print()
    if total_exc:
        print(f"  ⚠  {total_exc} file(s) could not be fully processed.")
        print(f"     See: {exc_csv}")
    print()

def create_output_dir():
    """
    Create a timestamped output directory in the current working directory
    (the directory the examiner ran the script from).

    WHY NOT THE SCAN DIRECTORY:
    Writing output into the directory being scanned is forensically incorrect.
    It modifies the evidence directory — adding files that were not there
    before the examination began. On a live system this changes filesystem
    timestamps on the parent directory. On a read-only or write-protected
    evidence mount it would fail entirely. Output belongs in the examiner's
    working directory, not in the evidence.

    os.getcwd() returns the directory the examiner launched the script from,
    not the directory the script file lives in — so if the examiner runs
    the tool from their desktop or case folder, output lands there.
    The timestamp prevents overwriting results from previous scans.
    """
    ts      = run_timestamp()
    dirname = f"DocExaminer_{ts}"
    out     = os.path.join(os.getcwd(), dirname)
    os.makedirs(out, exist_ok=True)
    return out

def forensic_menu():
    section("FORENSIC EXAMINATION MODE")
    print()
    print("  Recursively scans a directory for documents.")
    print(f"  Targets: {', '.join(sorted(ALL_SUPPORTED))}")
    print("  Produces: scan_report.csv + exceptions_report.csv")
    print()

    scan_dir = ""
    while True:
        print(f"  Scan directory : {scan_dir if scan_dir else '(not set)'}")
        print()
        print("   [1] Set scan directory")
        print("   [2] Run scan")
        print("   [0] Back to main menu")
        print()
        choice = prompt("Select").strip()
        if choice=="1":
            val = prompt("Enter scan directory path").strip().strip('"').strip("'")
            if not os.path.isdir(val):
                print(f"\n  ⚠  Directory not found: {val}\n")
            else:
                scan_dir=val; print(f"\n  ✓  Scan directory set.\n")
        elif choice=="2":
            if not scan_dir:
                print("\n  ⚠  Please set a scan directory first.\n"); continue
            output_dir = create_output_dir()
            run_forensic_scan(scan_dir, output_dir)
            input("  Press Enter to continue...")
            return
        elif choice=="0":
            return
        else:
            print("  Invalid selection.\n")

# ════════════════════════════════════════════════════════════════════════════════
# MAIN MENU
# ════════════════════════════════════════════════════════════════════════════════

def main_menu(db, db_path):
    cfg = load_cfg()
    while True:
        clear(); header(db_path, db)
        print(f"  ── Document Research ────────────────────────────")
        print(f"  [A]  Add a document")
        print(f"  [C]  Compare documents")
        print(f"  [L]  List all entries")
        print(f"  [D]  Delete an entry")
        print(f"  [N]  New database")
        print(f"  [O]  Load a database")
        print()
        print(f"  ── Forensic Examination ─────────────────────────")
        print(f"  [F]  Forensic directory scan")
        print()
        print(f"  [Q]  Quit")
        print()

        choice = prompt("Command").upper()

        if choice=="A":
            result=cmd_add(db,db_path)
            if result: db=result
        elif choice=="C":
            db=load_db(db_path) or db; cmd_compare(db,db_path)
        elif choice=="L":
            db=load_db(db_path) or db; cmd_list(db,db_path)
        elif choice=="D":
            db=load_db(db_path) or db
            result=cmd_delete(db,db_path)
            if result: db=result
        elif choice=="N":
            result=cmd_new_database(cfg)
            if result: db,db_path=result; cfg=load_cfg()
        elif choice=="O":
            result=cmd_load_database(cfg)
            if result: db,db_path=result; cfg=load_cfg()
        elif choice=="F":
            forensic_menu()
        elif choice=="Q":
            print("\n  DocExaminer closed.\n"); sys.exit(0)
        else:
            print("  Invalid command."); input("  Press Enter to continue...")

# ── CLI interface ──────────────────────────────────────────────────────────────

def cli_forensic(args):
    import argparse
    parser = argparse.ArgumentParser(
        prog="docexaminer",
        description=f"{TOOL_NAME} v{VERSION} — Forensic Scan Mode",
    )
    parser.add_argument("--dir", required=True, metavar="PATH",
                        help="Directory to scan recursively")
    parsed = parser.parse_args(args)
    if not os.path.isdir(parsed.dir):
        print(f"  ⚠  Directory not found: {parsed.dir}"); sys.exit(1)
    output_dir = create_output_dir()
    print()
    print(f"  {TOOL_NAME} v{VERSION}  |  {BRAND}")
    run_forensic_scan(parsed.dir, output_dir)

# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    """
    Application entry point.

    Interactive mode flow:
    1. Show disclaimer (full text on first launch, brief reminder after)
    2. Load or create database
    3. Enter main menu loop

    CLI mode (--dir or --disclaimer flag): skip menus entirely.
    """
    # CLI mode: --dir or --disclaimer flag skips the interactive flow.
    if "--dir" in sys.argv or "--disclaimer" in sys.argv:
        cli_forensic(sys.argv[1:])
        return

    # Interactive mode: disclaimer → database → menu.
    # show_disclaimer() must run before startup_database() so the examiner
    # acknowledges terms before any work begins. It reads and updates cfg
    # so acceptance is stored persistently in docexaminer.cfg.
    cfg = load_cfg()
    cfg = show_disclaimer(cfg)

    db, db_path = startup_database()
    main_menu(db, db_path)

if __name__ == "__main__":
    main()
