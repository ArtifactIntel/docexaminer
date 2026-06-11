# DocExaminer v2.1
**By Artifact Intel | [artifactintel.com](https://artifactintel.com)**

Forensic document metadata extraction and analysis tool for DFIR practitioners.
Detect AI-generated documents through forensic analysis of OOXML and PDF
metadata. Zero third-party dependencies.

Note: Expected SHA-256 for docexaminer.py:
856f5cc0b92ecd7506f32dbaf1d4715d7bd9489063d6107c07666a2639a16cbb

---

## Modes

**Document Research Mode** — Guided 7-step intake into named JSON databases.
Full docProps extraction (all fields, no whitelist), ZIP object inventory with
per-object SHA-256/CRC32/EXIF, scale-aware comparison engine, and a
comprehensive CSV export with full ZIP object detail.

**Forensic Examination Mode** — Recursive directory scan producing a 57-column
scan report and exceptions log. Captures filesystem timestamps, NTFS
Zone.Identifier ADS (Mark of the Web), OOXML metadata, PDF metadata, ZIP
structural summary, and derived AI-indicator fields. Evidence directory is
never modified — all output goes to your working directory.

---

## Supported Formats

| Format | Extension | Parser |
|--------|-----------|--------|
| Word Processing | `.docx` | OOXML / ZIP |
| Spreadsheet | `.xlsx` | OOXML / ZIP |
| Presentation | `.pptx` | OOXML / ZIP |
| PDF Document | `.pdf` | Info Dict + XMP |

---

## Requirements

- Python 3.8 or higher
- No third-party packages — pure stdlib only
- Windows, Linux, macOS

---

## Usage

```bash
# Interactive mode — Research + Forensic menus
python docexaminer.py

# CLI forensic scan — output goes to your current working directory
python docexaminer.py --dir "D:\Evidence\Documents"

# View full disclaimer
python docexaminer.py --disclaimer
```

---

## Output

All reports are written to the directory you launched the script from.
Evidence directories are never modified.

```
cwd/
  ├── Research_Mode_Report_2026-06-10_143022.csv
  │     Research Mode — exported after comparison
  │
  └── DocExaminer_2026-06-10_143055/
        Forensic_Mode_Scan_Report_2026-06-10_143055.csv
        Forensic_Mode_Exceptions_Report_2026-06-10_143055.csv
```

---

## Key Forensic Fields (Scan Report — 57 columns)

| Field | Description |
|-------|-------------|
| `created_equals_modified` | `True` if timestamp delta ≤ 2 seconds — primary AI triage signal |
| `timestamp_delta_seconds` | Seconds between created and modified timestamps |
| `zip_timestamps_identical` | All ZIP entry timestamps identical — single-pass generation indicator |
| `thumbnail_present` | `False` means document was never rendered in a real application |
| `total_time` | `0` editing minutes — strong programmatic generation indicator |
| `software_tags_found` | Software tags from EXIF/PNG metadata in embedded images |
| `normalized_application` | Generator tool — single column across DOCX and PDF formats |
| `ads_present` | NTFS Zone.Identifier ADS — Mark of the Web (Windows only) |
| `pdf_producer` | PDF generator library (ReportLab, fpdf2, WeasyPrint, Skia/PDF, etc.) |

---

## Disclaimer

> ⚠ **Never run this tool against original evidence.**
> Files should be write-blocked or placed into read-only mode before scanning.
> When scanning documents from untrusted sources, use an air-gapped or isolated
> forensic workstation.

Results must be manually verified and independently tested before being relied
upon for any investigative, legal, or operational purpose. This tool is provided
"as is" without warranty of any kind. Full disclaimer is displayed on first launch
and can be reviewed at any time with `python docexaminer.py --disclaimer`.

---

## License

MIT License — see [LICENSE](LICENSE)

---

*DocExaminer is part of the [Artifact Intel](https://artifactintel.com) free DFIR education platform.*
