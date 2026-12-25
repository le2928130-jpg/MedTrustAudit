"""Three-layer medical data watermark demo & evaluation engine (stdlib only).

Aligned with Chapter 3 (Sections 3.1-3.7) of `医疗数据水印常见处理方案.docx` and
GB/T 45909-2025:
  1. File-level implicit watermark (.xlsx cover sheet cell fills B5:Q6 + B7:Q22 HMAC-SHA-256)
  2. Identifier fingerprint (per-delivery synchronized study person_id / visit_occurrence_id)
  3. Text-level implicit watermark (sentence-end U+200B / U+2060 distributed across 8x4-bit slots)

IMPORTANT:
  This module is a reference/benchmark implementation for simulated deliveries and
  blind-test verification. It is NEVER enabled by default in `run_eval.py` and does
  not block routine RWE compliance audits on unwatermarked external CSVs.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

from .integrity import WatermarkResult, WatermarkVerifier, compute_sha256
from .loader import ENCODINGS_TO_TRY

# ---------------------------------------------------------------------------
# Constants aligned with Section 3.2 - 3.4 of the technical guide
# ---------------------------------------------------------------------------

TEMPLATE_VERSION = "S1"
COVER_SHEET_NAME = "交付说明"
BIT0_HEX = "F2F6FA"  # #F2F6FA -> 0
BIT1_HEX = "F2F6FB"  # #F2F6FB -> 1

ZERO_WIDTH_0 = "\u200b"  # Zero Width Space -> 0
ZERO_WIDTH_1 = "\u2060"  # Word Joiner -> 1
ZERO_WIDTH_CHARS = (ZERO_WIDTH_0, ZERO_WIDTH_1)

TEXT_SLOT_COUNT = 8
BITS_PER_SLOT = 4
DELIVERY_ID_LEN = 4
DELIVERY_ID_BITS = DELIVERY_ID_LEN * 8  # 32 bits
HMAC_BITS = 256

PERSON_ID_COLS = ("person_id",)
VISIT_SOURCE_ID_COLS = ("visit_source_concept_id",)
VISIT_OCC_ID_COLS = ("visit_occurrence_id",)
VISIT_ID_COLS = VISIT_SOURCE_ID_COLS + VISIT_OCC_ID_COLS
ID_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
MAX_XLSX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024  # 200 MB anti-zip-bomb ceiling

_ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_INVALID_SHEET_CHARS_RE = re.compile(r"[:\\/?*\[\]]")
_CELL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$")
_NEGATION_OR_UNIT_RE = re.compile(
    r"(否认|无明确|未见|阴性|\d+(?:\.\d+)?\s*(?:mg|g|ml|mL|mmol/L|%|次/日))"
)

_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


# ---------------------------------------------------------------------------
# Low-level helpers: bit conversion, sanitization, canonical digest
# ---------------------------------------------------------------------------


def sanitize_xml_text(text: str) -> str:
    """Normalize XML 1.0 line endings and remove illegal control chars while keeping U+200B/U+2060."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return _ILLEGAL_XML_RE.sub("", normalized)


def strip_watermark_zw(text: str) -> str:
    return text.replace(ZERO_WIDTH_0, "").replace(ZERO_WIDTH_1, "")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ascii_id_to_bits(delivery_id: str) -> str:
    if len(delivery_id) != DELIVERY_ID_LEN:
        raise ValueError(f"交付编号长度必须为 {DELIVERY_ID_LEN} 个 ASCII 字符，实际: {delivery_id!r}")
    raw = delivery_id.encode("ascii")
    return "".join(f"{b:08b}" for b in raw)


def bits_to_ascii_id(bits: str) -> Optional[str]:
    if len(bits) != DELIVERY_ID_BITS or any(c not in ("0", "1") for c in bits):
        return None
    out_bytes = bytes(int(bits[i : i + 8], 2) for i in range(0, DELIVERY_ID_BITS, 8))
    if any(b < 32 or b > 126 for b in out_bytes):
        return None
    return out_bytes.decode("ascii")


def bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def _col_idx_to_letter(col_idx: int) -> str:
    """1-based column index to Excel column letter (1->A, 2->B, 17->Q, 27->AA)."""
    chars: List[str] = []
    n = col_idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        chars.append(chr(ord("A") + rem))
    return "".join(reversed(chars))


def _col_letter_to_idx(col_str: str) -> int:
    idx = 0
    for ch in col_str:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx


def _parse_cell_ref(ref: str) -> Tuple[int, int]:
    m = _CELL_REF_RE.match(ref.upper())
    if not m:
        return (0, 0)
    return (int(m.group(2)), _col_letter_to_idx(m.group(1)))


def make_sheet_name(file_name: str, used_names: Set[str]) -> str:
    stem = os.path.splitext(os.path.basename(file_name))[0]
    cleaned = _INVALID_SHEET_CHARS_RE.sub("_", stem).strip() or "Sheet"
    base = cleaned[:31]
    candidate = base
    suffix = 2
    while candidate in used_names or candidate == COVER_SHEET_NAME:
        tag = f"_{suffix}"
        candidate = base[: 31 - len(tag)] + tag
        suffix += 1
    used_names.add(candidate)
    return candidate


def load_raw_csv_file(
    fpath: str,
    max_rows: Optional[int] = None,
) -> Dict[str, Any]:
    """Load a single CSV file preserving exact column order & values."""
    if max_rows is not None and max_rows < 1:
        raise ValueError(f"max_rows 必须为 >= 1 的正整数，实际: {max_rows}")
    fname = os.path.basename(fpath)
    for enc in ENCODINGS_TO_TRY:
        try:
            with open(fpath, "r", encoding=enc, newline="") as fp:
                raw_rows = list(csv.reader(fp))
            headers = [sanitize_xml_text(c.strip()) for c in raw_rows[0]] if raw_rows else []
            data_rows: List[List[str]] = []
            for raw_r in raw_rows[1:]:
                if not any(cell.strip() for cell in raw_r):
                    continue
                padded = [
                    sanitize_xml_text(raw_r[i].strip()) if i < len(raw_r) else ""
                    for i in range(len(headers))
                ]
                data_rows.append(padded)
                if max_rows is not None and len(data_rows) >= max_rows:
                    break
            return {
                "file_name": fname,
                "encoding": enc,
                "headers": headers,
                "rows": data_rows,
            }
        except UnicodeDecodeError:
            continue
    raise ValueError(f"无法解析 CSV 编码: {fpath}")


def load_raw_csv_dir(
    data_dir: str,
    max_rows: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    """Load all CSV files in `data_dir` preserving exact column order & values."""
    tables: Dict[str, Dict[str, Any]] = {}
    csv_files = sorted(
        f for f in os.listdir(data_dir)
        if f.lower().endswith(".csv") and os.path.isfile(os.path.join(data_dir, f))
    )
    for fname in csv_files:
        tables[fname] = load_raw_csv_file(os.path.join(data_dir, fname), max_rows=max_rows)
    return tables


def write_raw_csv_dir(out_dir: str, tables: Dict[str, Dict[str, Any]]) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    written: List[str] = []
    for fname in sorted(tables.keys()):
        t = tables[fname]
        fpath = os.path.join(out_dir, fname)
        with open(fpath, "w", encoding="utf-8-sig", newline="") as fp:
            writer = csv.writer(fp)
            writer.writerow(t["headers"])
            writer.writerows(t["rows"])
        written.append(fpath)
    return written


def compute_business_content_digest(
    sheets_in_order: Sequence[Tuple[str, List[str], List[List[str]]]],
) -> str:
    """Compute injective canonical SHA-256 digest over sorted business sheets (collision-free)."""
    h = hashlib.sha256()
    for sheet_name, headers, rows in sorted(sheets_in_order, key=lambda x: x[0]):
        h.update(b"S:")
        h.update(json.dumps(sheet_name, ensure_ascii=False).encode("utf-8"))
        h.update(b"\nH:")
        h.update(
            json.dumps([sanitize_xml_text(c) for c in headers], ensure_ascii=False).encode("utf-8")
        )
        h.update(b"\n")
        for row in rows:
            h.update(b"R:")
            h.update(
                json.dumps([sanitize_xml_text(c) for c in row], ensure_ascii=False).encode("utf-8")
            )
            h.update(b"\n")
    return h.hexdigest()


def compute_delivery_hmac(
    hmac_key: str,
    template_version: str,
    data_version: str,
    delivery_id: str,
    content_digest: str,
) -> bytes:
    """HMAC-SHA-256(key, template_version|data_version|delivery_id|content_digest)."""
    payload = f"{template_version}|{data_version}|{delivery_id}|{content_digest}".encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), payload, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Pure-stdlib OOXML (.xlsx) Writer & Reader (supports B5:Q22 fill colors)
# ---------------------------------------------------------------------------


def _build_cover_sheet_xml(
    delivery_id: Optional[str],
    hmac_bits: Optional[str],
    data_version: str,
    table_meta: Sequence[Tuple[str, str, int]],
    col_width_override: Optional[float] = None,
) -> str:
    """Build XML for `交付说明` sheet with optional B5:Q22 watermark fills."""
    # Map (row, col) -> style_id (1 = BIT0 #F2F6FA, 2 = BIT1 #F2F6FB)
    fill_map: Dict[Tuple[int, int], int] = {}
    if delivery_id is not None and hmac_bits is not None:
        id_bits = ascii_id_to_bits(delivery_id)
        if len(hmac_bits) != HMAC_BITS:
            raise ValueError(f"HMAC 位数必须为 {HMAC_BITS}，实际: {len(hmac_bits)}")
        # B5:Q6 -> 2 rows x 16 cols = 32 bits (col 2..17)
        for idx, bit in enumerate(id_bits):
            r = 5 + (idx // 16)
            c = 2 + (idx % 16)
            fill_map[(r, c)] = 2 if bit == "1" else 1
        # B7:Q22 -> 16 rows x 16 cols = 256 bits (col 2..17)
        for idx, bit in enumerate(hmac_bits):
            r = 7 + (idx // 16)
            c = 2 + (idx % 16)
            fill_map[(r, c)] = 2 if bit == "1" else 1

    # Visible instruction rows (rows 1-3 and 24+) never touch B5:Q22
    text_rows: Dict[int, List[Tuple[int, str, int]]] = {
        1: [(1, "脱敏医疗数据交付说明（模拟演示模板 S1）", 3)],
        2: [(1, "数据版本", 0), (2, data_version, 0), (3, "模板版本", 0), (4, TEMPLATE_VERSION, 0)],
        3: [(1, "使用提示：仅导入约定业务数据工作表进行分析，请勿修改或删除本说明页格式。", 0)],
        24: [(1, "业务工作表名", 3), (2, "源 CSV 文件名", 3), (3, "记录行数", 3)],
    }
    for i, (sheet_name, csv_name, row_cnt) in enumerate(table_meta, start=25):
        text_rows[i] = [(1, sheet_name, 0), (2, csv_name, 0), (3, str(row_cnt), 0)]

    max_row = max(22, max(text_rows.keys()))
    row_xml_parts: List[str] = []
    for r in range(1, max_row + 1):
        cells: List[str] = []
        if r in text_rows:
            for c, val, style_idx in text_rows[r]:
                ref = f"{_col_idx_to_letter(c)}{r}"
                s_attr = f' s="{style_idx}"' if style_idx else ""
                safe_v = xml_escape(sanitize_xml_text(val))
                cells.append(
                    f'<c r="{ref}"{s_attr} t="inlineStr"><is><t xml:space="preserve">{safe_v}</t></is></c>'
                )
        elif 5 <= r <= 22 and fill_map:
            for c in range(2, 18):
                style_idx = fill_map.get((r, c), 0)
                if style_idx:
                    ref = f"{_col_idx_to_letter(c)}{r}"
                    cells.append(f'<c r="{ref}" s="{style_idx}"/>')
        if cells:
            row_xml_parts.append(f'<row r="{r}">{"".join(cells)}</row>')

    cols_xml = ""
    if col_width_override is not None:
        cols_xml = (
            f'<cols><col min="1" max="18" width="{col_width_override:.2f}" customWidth="1"/></cols>'
        )

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{_NS_MAIN}">'
        f"{cols_xml}"
        f'<sheetData>{"".join(row_xml_parts)}</sheetData>'
        "</worksheet>"
    )


def _build_data_sheet_xml(
    headers: List[str],
    rows: List[List[str]],
    col_width_override: Optional[float] = None,
) -> str:
    row_parts: List[str] = []

    def _emit_row(row_num: int, vals: Sequence[str], style_idx: int = 0) -> None:
        cells: List[str] = []
        s_attr = f' s="{style_idx}"' if style_idx else ""
        for c_idx, val in enumerate(vals, start=1):
            if val == "" and style_idx == 0:
                continue
            ref = f"{_col_idx_to_letter(c_idx)}{row_num}"
            safe_v = xml_escape(sanitize_xml_text(val))
            cells.append(
                f'<c r="{ref}"{s_attr} t="inlineStr"><is><t xml:space="preserve">{safe_v}</t></is></c>'
            )
        row_parts.append(f'<row r="{row_num}">{"".join(cells)}</row>')

    _emit_row(1, headers, style_idx=3)
    for r_idx, row_vals in enumerate(rows, start=2):
        _emit_row(r_idx, row_vals, style_idx=0)

    cols_xml = ""
    if col_width_override is not None:
        max_c = max(1, len(headers))
        cols_xml = (
            f'<cols><col min="1" max="{max_c}" width="{col_width_override:.2f}" customWidth="1"/></cols>'
        )

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{_NS_MAIN}">'
        f"{cols_xml}"
        f'<sheetData>{"".join(row_parts)}</sheetData>'
        "</worksheet>"
    )


def _build_styles_xml() -> str:
    # Fill 0: none, Fill 1: gray125 (OOXML spec default),
    # Fill 2: BIT0 (#F2F6FA), Fill 3: BIT1 (#F2F6FB), Fill 4: header (#E8EEF5)
    # cellXfs: 0=default, 1=BIT0, 2=BIT1, 3=header
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<styleSheet xmlns="{_NS_MAIN}">'
        '<fonts count="2">'
        '<font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="5">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        f'<fill><patternFill patternType="solid"><fgColor rgb="FF{BIT0_HEX}"/><bgColor indexed="64"/></patternFill></fill>'
        f'<fill><patternFill patternType="solid"><fgColor rgb="FF{BIT1_HEX}"/><bgColor indexed="64"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFE8EEF5"/><bgColor indexed="64"/></patternFill></fill>'
        "</fills>"
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="4">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="0" fillId="2" borderId="0" xfId="0" applyFill="1"/>'
        '<xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyFill="1"/>'
        '<xf numFmtId="0" fontId="1" fillId="4" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
        "</cellXfs>"
        "</styleSheet>"
    )


def write_demo_xlsx(
    xlsx_path: str,
    tables: Dict[str, Dict[str, Any]],
    data_version: str,
    delivery_id: Optional[str] = None,
    hmac_key: Optional[str] = None,
    col_width_override: Optional[float] = None,
) -> Dict[str, Any]:
    """Write a complete .xlsx workbook with optional Section 3.2 cover-sheet watermark."""
    os.makedirs(os.path.dirname(os.path.abspath(xlsx_path)), exist_ok=True)
    used_names: Set[str] = set()
    ordered_sheets: List[Tuple[str, str, List[str], List[List[str]]]] = []
    for fname in sorted(tables.keys()):
        t = tables[fname]
        sname = make_sheet_name(fname, used_names)
        ordered_sheets.append((sname, fname, t["headers"], t["rows"]))

    content_digest = compute_business_content_digest(
        [(sname, hdrs, rows) for sname, _, hdrs, rows in ordered_sheets]
    )
    hmac_hex: Optional[str] = None
    hmac_bits: Optional[str] = None
    if delivery_id is not None and hmac_key is not None:
        mac_bytes = compute_delivery_hmac(
            hmac_key=hmac_key,
            template_version=TEMPLATE_VERSION,
            data_version=data_version,
            delivery_id=delivery_id,
            content_digest=content_digest,
        )
        hmac_hex = mac_bytes.hex()
        hmac_bits = bytes_to_bits(mac_bytes)

    table_meta = [(sname, fname, len(rows)) for sname, fname, _, rows in ordered_sheets]
    cover_xml = _build_cover_sheet_xml(
        delivery_id=delivery_id,
        hmac_bits=hmac_bits,
        data_version=data_version,
        table_meta=table_meta,
        col_width_override=col_width_override,
    )

    sheet_entries = [(COVER_SHEET_NAME, cover_xml)]
    for sname, _, hdrs, rows in ordered_sheets:
        sheet_entries.append(
            (sname, _build_data_sheet_xml(hdrs, rows, col_width_override=col_width_override))
        )

    # Assemble minimal standards-compliant OOXML package
    ct_overrides = [
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ]
    wb_sheets_xml: List[str] = []
    wb_rels_xml: List[str] = []
    for idx, (sname, _) in enumerate(sheet_entries, start=1):
        ct_overrides.append(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets_xml.append(
            f'<sheet name="{xml_escape(sname)}" sheetId="{idx}" r:id="rId{idx}"/>'
        )
        wb_rels_xml.append(
            f'<Relationship Id="rId{idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
        )
    styles_rid = f"rId{len(sheet_entries) + 1}"
    wb_rels_xml.append(
        f'<Relationship Id="{styles_rid}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'{"".join(ct_overrides)}'
        "</Types>"
    )
    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_PKG_REL}">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<workbook xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">'
        f'<sheets>{"".join(wb_sheets_xml)}</sheets>'
        "</workbook>"
    )
    wb_rels_doc = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_PKG_REL}">{"".join(wb_rels_xml)}</Relationships>'
    )

    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels_xml.encode("utf-8"))
        zf.writestr("xl/workbook.xml", workbook_xml.encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_doc.encode("utf-8"))
        zf.writestr("xl/styles.xml", _build_styles_xml().encode("utf-8"))
        for idx, (_, sxml) in enumerate(sheet_entries, start=1):
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", sxml.encode("utf-8"))

    return {
        "xlsx_path": xlsx_path,
        "file_sha256": compute_sha256(xlsx_path),
        "content_digest": content_digest,
        "hmac_sha256": hmac_hex,
        "sheet_names": [sname for sname, _, _, _ in ordered_sheets],
    }


def _parse_styles_fill_colors(zf: zipfile.ZipFile) -> Dict[int, Optional[str]]:
    """Map cellXf style index -> 6-hex uppercase RGB fill color (or None)."""
    if "xl/styles.xml" not in zf.namelist():
        return {}
    root = ET.fromstring(zf.read("xl/styles.xml"))
    fills: List[Optional[str]] = []
    fills_el = root.find(f"{{{_NS_MAIN}}}fills")
    if fills_el is not None:
        for fill_el in fills_el.findall(f"{{{_NS_MAIN}}}fill"):
            pf = fill_el.find(f"{{{_NS_MAIN}}}patternFill")
            color_hex: Optional[str] = None
            if pf is not None and pf.attrib.get("patternType") == "solid":
                fg = pf.find(f"{{{_NS_MAIN}}}fgColor")
                if fg is not None and "rgb" in fg.attrib:
                    rgb = fg.attrib["rgb"].strip().upper()
                    color_hex = rgb[-6:] if len(rgb) >= 6 else rgb
            fills.append(color_hex)

    xf_to_color: Dict[int, Optional[str]] = {}
    xfs_el = root.find(f"{{{_NS_MAIN}}}cellXfs")
    if xfs_el is not None:
        for idx, xf_el in enumerate(xfs_el.findall(f"{{{_NS_MAIN}}}xf")):
            fill_id = int(xf_el.attrib.get("fillId", "0"))
            xf_to_color[idx] = fills[fill_id] if 0 <= fill_id < len(fills) else None
    return xf_to_color


def _parse_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings: List[str] = []
    for si in root.findall(f"{{{_NS_MAIN}}}si"):
        parts = [t.text or "" for t in si.iter(f"{{{_NS_MAIN}}}t")]
        strings.append("".join(parts))
    return strings


def read_demo_xlsx(xlsx_path: str) -> Dict[str, Any]:
    """Read cover-sheet fill colors (B5:Q22) and all business sheets from an .xlsx."""
    with zipfile.ZipFile(xlsx_path, "r") as zf:
        total_uncompressed = sum(info.file_size for info in zf.infolist())
        if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"工作簿解压体积超限（{total_uncompressed} bytes > {MAX_XLSX_UNCOMPRESSED_BYTES}），拒绝解析。"
            )
        xf_to_color = _parse_styles_fill_colors(zf)
        shared_strings = _parse_shared_strings(zf)

        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rid_to_target: Dict[str, str] = {}
        for rel in rels_root.findall(f"{{{_NS_PKG_REL}}}Relationship"):
            rid_to_target[rel.attrib["Id"]] = rel.attrib["Target"]

        cover_fills: Dict[Tuple[int, int], Optional[str]] = {}
        cover_found = False
        business_sheets: List[Tuple[str, List[str], List[List[str]]]] = []
        cover_meta: Dict[str, str] = {}

        sheets_el = wb_root.find(f"{{{_NS_MAIN}}}sheets")
        if sheets_el is None:
            raise ValueError("工作簿缺少 sheets 节点")

        for sheet_el in sheets_el.findall(f"{{{_NS_MAIN}}}sheet"):
            sname = sheet_el.attrib["name"]
            rid = sheet_el.attrib[f"{{{_NS_REL}}}id"]
            target = rid_to_target[rid].lstrip("/")
            if not target.startswith("xl/"):
                target = f"xl/{target}"
            sroot = ET.fromstring(zf.read(target))
            sdata = sroot.find(f"{{{_NS_MAIN}}}sheetData")
            if sdata is None:
                continue

            if sname == COVER_SHEET_NAME:
                cover_found = True
                for row_el in sdata.findall(f"{{{_NS_MAIN}}}row"):
                    for c_el in row_el.findall(f"{{{_NS_MAIN}}}c"):
                        r, c = _parse_cell_ref(c_el.attrib.get("r", ""))
                        if 5 <= r <= 22 and 2 <= c <= 17:
                            s_idx = int(c_el.attrib.get("s", "0"))
                            cover_fills[(r, c)] = xf_to_color.get(s_idx)
                        elif r == 2:
                            val = _extract_cell_text(c_el, shared_strings)
                            if c == 2:
                                cover_meta["data_version"] = val
                            elif c == 4:
                                cover_meta["template_version"] = val
            else:
                parsed_rows: Dict[int, Dict[int, str]] = {}
                max_col = 0
                next_row_num = 1
                for row_el in sdata.findall(f"{{{_NS_MAIN}}}row"):
                    raw_r_attr = row_el.attrib.get("r", "")
                    r_num = int(raw_r_attr) if raw_r_attr.isdigit() and int(raw_r_attr) > 0 else next_row_num
                    next_row_num = r_num + 1
                    row_map: Dict[int, str] = {}
                    next_col_num = 1
                    for c_el in row_el.findall(f"{{{_NS_MAIN}}}c"):
                        rr, cc = _parse_cell_ref(c_el.attrib.get("r", ""))
                        if cc <= 0:
                            cc = next_col_num
                        next_col_num = cc + 1
                        val = _extract_cell_text(c_el, shared_strings)
                        row_map[cc] = val
                        if cc > max_col:
                            max_col = cc
                    if row_map:
                        parsed_rows[r_num] = row_map
                if not parsed_rows:
                    business_sheets.append((sname, [], []))
                    continue
                header_row_num = min(parsed_rows.keys())
                header_map = parsed_rows[header_row_num]
                col_count = max(max_col, max(header_map.keys()) if header_map else 0)
                headers = [header_map.get(c, "") for c in range(1, col_count + 1)]
                rows: List[List[str]] = []
                for rn in sorted(k for k in parsed_rows.keys() if k > header_row_num):
                    rmap = parsed_rows[rn]
                    rows.append([rmap.get(c, "") for c in range(1, col_count + 1)])
                business_sheets.append((sname, headers, rows))

    return {
        "xlsx_path": xlsx_path,
        "file_sha256": compute_sha256(xlsx_path),
        "cover_found": cover_found,
        "cover_meta": cover_meta,
        "cover_fills": cover_fills,
        "business_sheets": business_sheets,
    }


def _extract_cell_text(c_el: ET.Element, shared_strings: List[str]) -> str:
    ctype = c_el.attrib.get("t", "")
    if ctype == "inlineStr":
        is_el = c_el.find(f"{{{_NS_MAIN}}}is")
        if is_el is None:
            return ""
        return "".join(t.text or "" for t in is_el.iter(f"{{{_NS_MAIN}}}t"))
    if ctype == "s":
        v_el = c_el.find(f"{{{_NS_MAIN}}}v")
        if v_el is None or not v_el.text:
            return ""
        idx = int(v_el.text)
        return shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
    v_el = c_el.find(f"{{{_NS_MAIN}}}v")
    return v_el.text if (v_el is not None and v_el.text is not None) else ""


# ---------------------------------------------------------------------------
# Layer 2 & Layer 3 Embedding Helpers
# ---------------------------------------------------------------------------


def _gen_unique_id(prefix: str, rng: random.Random, used: Set[str]) -> str:
    while True:
        cand = prefix + "".join(rng.choice(ID_ALPHABET) for _ in range(7))
        if cand not in used:
            used.add(cand)
            return cand


def _apply_identifier_fingerprint(
    tables: Dict[str, Dict[str, Any]],
    delivery_id: str,
    rng: random.Random,
    used_person_ids: Set[str],
    used_visit_ids: Set[str],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    """Replace person_id, visit_source_concept_id & visit_occurrence_id synchronously across all tables."""
    person_map: Dict[str, str] = {}
    visit_source_map: Dict[str, str] = {}
    visit_occ_map: Dict[str, str] = {}

    # First pass: collect all distinct non-empty IDs in deterministic sorted order
    orig_persons: Set[str] = set()
    orig_visit_sources: Set[str] = set()
    orig_visit_occs: Set[str] = set()
    for fname in sorted(tables.keys()):
        t = tables[fname]
        hdrs = t["headers"]
        p_idxs = [i for i, h in enumerate(hdrs) if h in PERSON_ID_COLS]
        vs_idxs = [i for i, h in enumerate(hdrs) if h in VISIT_SOURCE_ID_COLS]
        vo_idxs = [i for i, h in enumerate(hdrs) if h in VISIT_OCC_ID_COLS]
        for row in t["rows"]:
            for i in p_idxs:
                if row[i]:
                    orig_persons.add(row[i])
            for i in vs_idxs:
                if row[i]:
                    orig_visit_sources.add(row[i])
            for i in vo_idxs:
                if row[i]:
                    orig_visit_occs.add(row[i])

    for orig_p in sorted(orig_persons):
        person_map[orig_p] = _gen_unique_id("P", rng, used_person_ids)
    for orig_vs in sorted(orig_visit_sources):
        visit_source_map[orig_vs] = _gen_unique_id("V", rng, used_visit_ids)
    for orig_vo in sorted(orig_visit_occs):
        visit_occ_map[orig_vo] = _gen_unique_id("O", rng, used_visit_ids)

    # Second pass: deep-copy tables with synchronized replacements
    out_tables: Dict[str, Dict[str, Any]] = {}
    replaced_person_cells = 0
    replaced_visit_cells = 0
    for fname in sorted(tables.keys()):
        t = tables[fname]
        hdrs = list(t["headers"])
        p_idxs = [i for i, h in enumerate(hdrs) if h in PERSON_ID_COLS]
        vs_idxs = [i for i, h in enumerate(hdrs) if h in VISIT_SOURCE_ID_COLS]
        vo_idxs = [i for i, h in enumerate(hdrs) if h in VISIT_OCC_ID_COLS]
        new_rows: List[List[str]] = []
        for row in t["rows"]:
            nr = list(row)
            for i in p_idxs:
                if nr[i] in person_map:
                    nr[i] = person_map[nr[i]]
                    replaced_person_cells += 1
            for i in vs_idxs:
                if nr[i] in visit_source_map:
                    nr[i] = visit_source_map[nr[i]]
                    replaced_visit_cells += 1
            for i in vo_idxs:
                if nr[i] in visit_occ_map:
                    nr[i] = visit_occ_map[nr[i]]
                    replaced_visit_cells += 1
            new_rows.append(nr)
        out_tables[fname] = {
            "file_name": fname,
            "encoding": "utf-8-sig",
            "headers": hdrs,
            "rows": new_rows,
        }

    all_study_visits = sorted(set(visit_source_map.values()) | set(visit_occ_map.values()))
    meta = {
        "delivery_id": delivery_id,
        "distinct_study_person_ids": sorted(person_map.values()),
        "distinct_study_visit_ids": all_study_visits,
        "distinct_visit_source_count": len(visit_source_map),
        "distinct_visit_occ_count": len(visit_occ_map),
        "replaced_person_cells": replaced_person_cells,
        "replaced_visit_cells": replaced_visit_cells,
        # Store only hashed original->study mapping so local registry has zero raw IDs
        "hashed_person_bijection": {
            sha256_text(k)[:16]: v for k, v in person_map.items()
        },
        "hashed_visit_source_bijection": {
            sha256_text(k)[:16]: v for k, v in visit_source_map.items()
        },
        "hashed_visit_occ_bijection": {
            sha256_text(k)[:16]: v for k, v in visit_occ_map.items()
        },
    }
    return out_tables, meta


def _find_eligible_text_slots(
    baseline_tables: Dict[str, Dict[str, Any]],
    max_redundancy_per_slot: int = 4,
) -> Dict[str, int]:
    """Select unique long-text paragraphs with >=4 Chinese periods `。` and assign slots 0..7.

    Per Section 3.4:
      - Skip duplicate paragraphs (duplicate clean hash cannot map uniquely to a slot).
      - Skip paragraphs already containing U+200B or U+2060.
      - Distribute 8 slots (4 bits each = 32 bits) with optional redundancy for cross-check.
    """
    hash_counts: Counter = Counter()
    ordered_candidates: List[str] = []

    for fname in sorted(baseline_tables.keys()):
        t = baseline_tables[fname]
        for row in t["rows"]:
            for cell in row:
                if len(cell) < 20 or cell.count("。") < BITS_PER_SLOT:
                    continue
                if ZERO_WIDTH_0 in cell or ZERO_WIDTH_1 in cell:
                    continue
                h = sha256_text(cell)
                hash_counts[h] += 1
                if hash_counts[h] == 1:
                    ordered_candidates.append(h)

    unique_hashes = [h for h in ordered_candidates if hash_counts[h] == 1]
    slot_map: Dict[str, int] = {}
    max_total = TEXT_SLOT_COUNT * max_redundancy_per_slot
    for idx, h in enumerate(unique_hashes[:max_total]):
        slot_map[h] = idx % TEXT_SLOT_COUNT
    return slot_map


def _embed_4bits_after_periods(text: str, four_bits: str) -> str:
    """Insert 4 zero-width bits immediately after the first 4 Chinese periods `。`."""
    parts: List[str] = []
    pos = 0
    embedded = 0
    while embedded < BITS_PER_SLOT:
        idx = text.find("。", pos)
        if idx < 0:
            break
        zw = ZERO_WIDTH_1 if four_bits[embedded] == "1" else ZERO_WIDTH_0
        parts.append(text[pos : idx + 1])
        parts.append(zw)
        pos = idx + 1
        embedded += 1
    parts.append(text[pos:])
    return "".join(parts)


def _extract_4bits_after_periods(text: str) -> Optional[str]:
    """Strictly extract 4 watermark bits placed immediately after the FIRST 4 `。`.

    Security guard:
      - Total count of U+200B/U+2060 in the paragraph MUST equal exactly 4.
      - Each of the first 4 Chinese periods `。` MUST be followed by exactly 1 watermark char.
      - Rejects deleted/shifted/duplicated zero-width injections.
    """
    total_zw = text.count(ZERO_WIDTH_0) + text.count(ZERO_WIDTH_1)
    if total_zw != BITS_PER_SLOT:
        return None
    bits: List[str] = []
    pos = 0
    n = len(text)
    for _ in range(BITS_PER_SLOT):
        idx = text.find("。", pos)
        if idx < 0 or idx + 1 >= n:
            return None
        nxt = text[idx + 1]
        if nxt not in ZERO_WIDTH_CHARS:
            return None
        if idx + 2 < n and text[idx + 2] in ZERO_WIDTH_CHARS:
            return None
        bits.append("1" if nxt == ZERO_WIDTH_1 else "0")
        pos = idx + 2
    return "".join(bits)


def _apply_text_watermark(
    tables: Dict[str, Dict[str, Any]],
    delivery_id: str,
    paragraph_slot_index: Dict[str, int],
) -> Dict[str, Any]:
    """Embed delivery_id bits into eligible paragraphs in-place."""
    id_bits = ascii_id_to_bits(delivery_id)
    slot_bits = [
        id_bits[s * BITS_PER_SLOT : (s + 1) * BITS_PER_SLOT]
        for s in range(TEXT_SLOT_COUNT)
    ]
    marked_count = 0
    slots_covered: Counter = Counter()
    marked_locations: List[Dict[str, Any]] = []

    for fname in sorted(tables.keys()):
        t = tables[fname]
        hdrs = t["headers"]
        for r_idx, row in enumerate(t["rows"]):
            for c_idx, cell in enumerate(row):
                if len(cell) < 20 or cell.count("。") < BITS_PER_SLOT:
                    continue
                h = sha256_text(cell)
                slot = paragraph_slot_index.get(h)
                if slot is None:
                    continue
                row[c_idx] = _embed_4bits_after_periods(cell, slot_bits[slot])
                marked_count += 1
                slots_covered[slot] += 1
                marked_locations.append({
                    "table_file": fname,
                    "row_index": r_idx,
                    "col_index": c_idx,
                    "col_name": hdrs[c_idx] if c_idx < len(hdrs) else str(c_idx),
                    "slot": slot,
                    "clean_sha256": h,
                })

    return {
        "marked_paragraphs": marked_count,
        "slots_covered": sorted(slots_covered.keys()),
        "slots_coverage_counts": {str(k): v for k, v in sorted(slots_covered.items())},
        "all_8_slots_embedded": len(slots_covered) == TEXT_SLOT_COUNT,
        "marked_locations": marked_locations,
    }


# ---------------------------------------------------------------------------
# End-to-End Simulated Delivery Creation (Embed + Registry)
# ---------------------------------------------------------------------------


def create_simulated_deliveries(
    data_dir: str,
    out_dir: str,
    deliveries_spec: Sequence[Dict[str, str]],
    data_version: str = "V03",
    seed: Optional[int] = None,
    max_rows: Optional[int] = None,
) -> Dict[str, Any]:
    """Create baseline + simulated watermarked deliveries + hospital-internal registry.

    Per Section 3.1 combination order:
      1. Synchronously replace study person_id / visit_source_concept_id / visit_occurrence_id (Layer 2)
      2. Embed sentence-end zero-width bits into eligible clinical paragraphs (Layer 3)
      3. Package business sheets into .xlsx and write B5:Q22 color + HMAC watermark (Layer 1)
    """
    os.makedirs(out_dir, exist_ok=True)
    baseline_tables = load_raw_csv_dir(data_dir, max_rows=max_rows)
    if not baseline_tables:
        raise ValueError(f"数据目录中未找到 CSV 文件: {data_dir}")

    # Save clean baseline CSVs & unwatermarked reference workbook
    baseline_csv_dir = os.path.join(out_dir, "baseline_clean_csv")
    write_raw_csv_dir(baseline_csv_dir, baseline_tables)
    baseline_xlsx_path = os.path.join(out_dir, "baseline_unwatermarked.xlsx")
    write_demo_xlsx(
        xlsx_path=baseline_xlsx_path,
        tables=baseline_tables,
        data_version=data_version,
        delivery_id=None,
        hmac_key=None,
    )

    paragraph_slot_index = _find_eligible_text_slots(baseline_tables)
    if seed is None:
        rng: random.Random = random.SystemRandom()
        hmac_key = secrets.token_hex(32)
    else:
        rng = random.Random(seed)
        hmac_key = hashlib.sha256(f"test-seed-{seed}-{data_version}".encode("utf-8")).hexdigest()

    used_person_ids: Set[str] = set()
    used_visit_ids: Set[str] = set()

    registry: Dict[str, Any] = {
        "schema": "med_rwe_doc_demo_watermark_registry_v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "note": "模拟院内受控台账（对齐《医疗数据水印常见处理方案》第 3 章），仅用于演示与盲测评测。",
        "template_version": TEMPLATE_VERSION,
        "data_version": data_version,
        "hmac_key": hmac_key,
        "deliveries": {},
        "person_id_index": {},
        "visit_id_index": {},
        "paragraph_slot_index": paragraph_slot_index,
    }

    delivery_artifacts: Dict[str, Dict[str, Any]] = {}
    for spec in deliveries_spec:
        did = spec["delivery_id"]
        recipient = spec.get("recipient", did)
        account = spec.get("account", "")

        # Step 1: Layer 2 ID fingerprint
        copy_tables, id_meta = _apply_identifier_fingerprint(
            tables=baseline_tables,
            delivery_id=did,
            rng=rng,
            used_person_ids=used_person_ids,
            used_visit_ids=used_visit_ids,
        )
        # Step 2: Layer 3 text watermark
        text_meta = _apply_text_watermark(
            tables=copy_tables,
            delivery_id=did,
            paragraph_slot_index=paragraph_slot_index,
        )
        # Step 3: Export CSVs + Layer 1 .xlsx workbook
        copy_dir = os.path.join(out_dir, f"delivery_{did}")
        copy_csv_dir = os.path.join(copy_dir, "csv")
        write_raw_csv_dir(copy_csv_dir, copy_tables)
        xlsx_path = os.path.join(copy_dir, f"delivery_{did}_{data_version}.xlsx")
        xlsx_meta = write_demo_xlsx(
            xlsx_path=xlsx_path,
            tables=copy_tables,
            data_version=data_version,
            delivery_id=did,
            hmac_key=hmac_key,
        )

        # Register into simulated hospital-internal index
        registry["deliveries"][did] = {
            "delivery_id": did,
            "recipient_label": recipient,
            "account": account,
            "issued_at_utc": datetime.now(timezone.utc).isoformat(),
            "original_xlsx_sha256": xlsx_meta["file_sha256"],
            "content_digest": xlsx_meta["content_digest"],
            "hmac_sha256": xlsx_meta["hmac_sha256"],
            "distinct_person_count": len(id_meta["distinct_study_person_ids"]),
            "distinct_visit_count": len(id_meta["distinct_study_visit_ids"]),
            "text_marked_paragraphs": text_meta["marked_paragraphs"],
            "text_all_8_slots_embedded": text_meta["all_8_slots_embedded"],
        }
        for pid in id_meta["distinct_study_person_ids"]:
            registry["person_id_index"].setdefault(pid, []).append(did)
        for vid in id_meta["distinct_study_visit_ids"]:
            registry["visit_id_index"].setdefault(vid, []).append(did)

        delivery_artifacts[did] = {
            "delivery_id": did,
            "copy_dir": copy_dir,
            "csv_dir": copy_csv_dir,
            "xlsx_path": xlsx_path,
            "tables": copy_tables,
            "id_meta": id_meta,
            "text_meta": text_meta,
            "xlsx_meta": xlsx_meta,
        }

    registry_path = os.path.join(out_dir, "watermark_registry.json")
    with open(registry_path, "w", encoding="utf-8") as fp:
        json.dump(registry, fp, ensure_ascii=False, indent=2)

    return {
        "baseline_tables": baseline_tables,
        "baseline_csv_dir": baseline_csv_dir,
        "baseline_xlsx_path": baseline_xlsx_path,
        "registry": registry,
        "registry_path": registry_path,
        "deliveries": delivery_artifacts,
    }


# ---------------------------------------------------------------------------
# Layer 1, 2, 3 Verification Logic & WatermarkVerifier Plugin
# ---------------------------------------------------------------------------


def _verify_file_layer_xlsx(
    xlsx_path: str,
    registry: Dict[str, Any],
    parsed: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if parsed is None:
        parsed = read_demo_xlsx(xlsx_path)
    if not parsed["cover_found"]:
        return {
            "layer": "file_xlsx",
            "status": "not_found",
            "attributed_delivery_id": None,
            "message": f"工作簿中未找到「{COVER_SHEET_NAME}」工作表。",
        }

    cover_fills = parsed["cover_fills"]
    # Check if any watermark cell in B5:Q22 has color
    non_empty_colors = [v for v in cover_fills.values() if v is not None]
    if not non_empty_colors:
        return {
            "layer": "file_xlsx",
            "status": "not_found",
            "attributed_delivery_id": None,
            "message": "说明页 B5:Q22 未检测到单元格底色标记（未加印样本）。",
        }

    # Decode B5:Q6 (32 bits -> 4 ASCII chars) and B7:Q22 (256 bits -> HMAC)
    missing_cells: List[str] = []
    unknown_colors: List[str] = []

    def _read_bits(row_start: int, row_end: int) -> str:
        bits: List[str] = []
        for r in range(row_start, row_end + 1):
            for c in range(2, 18):
                color = cover_fills.get((r, c))
                if color is None:
                    missing_cells.append(f"{_col_idx_to_letter(c)}{r}")
                elif color == BIT0_HEX:
                    bits.append("0")
                elif color == BIT1_HEX:
                    bits.append("1")
                else:
                    unknown_colors.append(f"{_col_idx_to_letter(c)}{r}:{color}")
        return "".join(bits)

    id_bits = _read_bits(5, 6)
    mac_bits = _read_bits(7, 22)

    if missing_cells or unknown_colors:
        return {
            "layer": "file_xlsx",
            "status": "tampered",
            "attributed_delivery_id": None,
            "missing_cells_count": len(missing_cells),
            "unknown_colors_sample": unknown_colors[:5],
            "message": (
                f"说明页底色区域存在缺色（{len(missing_cells)} 格）或未知颜色（{len(unknown_colors)} 格），"
                "文件级水印受损或被篡改。"
            ),
        }

    decoded_id = bits_to_ascii_id(id_bits)
    if decoded_id is None or decoded_id not in registry.get("deliveries", {}):
        return {
            "layer": "file_xlsx",
            "status": "tampered",
            "attributed_delivery_id": None,
            "decoded_delivery_id": decoded_id,
            "message": f"读出编号 {decoded_id!r} 未在院内交付台账中登记，拒绝归属。",
        }

    # Recompute content digest + HMAC-SHA-256 over business sheets
    actual_digest = compute_business_content_digest(parsed["business_sheets"])
    expected_mac = compute_delivery_hmac(
        hmac_key=registry["hmac_key"],
        template_version=registry["template_version"],
        data_version=registry["data_version"],
        delivery_id=decoded_id,
        content_digest=actual_digest,
    )
    expected_mac_bits = bytes_to_bits(expected_mac)
    hmac_valid = hmac.compare_digest(mac_bits, expected_mac_bits)

    reg_entry = registry["deliveries"][decoded_id]
    original_hash_match = parsed["file_sha256"] == reg_entry.get("original_xlsx_sha256")

    if not hmac_valid:
        return {
            "layer": "file_xlsx",
            "status": "tampered",
            "attributed_delivery_id": None,
            "decoded_delivery_id": decoded_id,
            "hmac_valid": False,
            "original_file_sha256_match": original_hash_match,
            "message": (
                f"说明页读出编号 `{decoded_id}`，但业务表内容摘要重算 HMAC-SHA-256 与 B7:Q22 不符，"
                "判定业务数据或水印遭到篡改。"
            ),
        }

    note = (
        "且完整文件 SHA-256 与签收原件完全一致"
        if original_hash_match
        else "完整文件 SHA-256 已变化（例如调整列宽/改名重存），但业务内容 HMAC 校验仍通过"
    )
    return {
        "layer": "file_xlsx",
        "status": "verified",
        "attributed_delivery_id": decoded_id,
        "decoded_delivery_id": decoded_id,
        "hmac_valid": True,
        "original_file_sha256_match": original_hash_match,
        "file_sha256": parsed["file_sha256"],
        "message": f"说明页成功提取编号 `{decoded_id}` 且业务表 HMAC-SHA-256 校验通过（{note}）。",
    }


def _verify_id_layer_tables(
    tables_iter: Sequence[Tuple[str, List[str], List[List[str]]]],
    registry: Dict[str, Any],
) -> Dict[str, Any]:
    p_index: Dict[str, List[str]] = registry.get("person_id_index", {})
    v_index: Dict[str, List[str]] = registry.get("visit_id_index", {})

    delivery_record_hits: Counter = Counter()
    delivery_unique_ids: Dict[str, Set[str]] = defaultdict(set)
    ambiguous_ids: Set[str] = set()
    scanned_id_cells = 0

    for _, headers, rows in tables_iter:
        p_idxs = [i for i, h in enumerate(headers) if h in PERSON_ID_COLS]
        v_idxs = [i for i, h in enumerate(headers) if h in VISIT_ID_COLS]
        if not p_idxs and not v_idxs:
            continue
        for row in rows:
            for i in p_idxs:
                val = row[i].strip() if i < len(row) else ""
                if not val:
                    continue
                scanned_id_cells += 1
                cands = p_index.get(val)
                if not cands:
                    continue
                if len(cands) > 1:
                    ambiguous_ids.add(val)
                else:
                    did = cands[0]
                    delivery_record_hits[did] += 1
                    delivery_unique_ids[did].add(val)
            for i in v_idxs:
                val = row[i].strip() if i < len(row) else ""
                if not val:
                    continue
                scanned_id_cells += 1
                cands = v_index.get(val)
                if not cands:
                    continue
                if len(cands) > 1:
                    ambiguous_ids.add(val)
                else:
                    did = cands[0]
                    delivery_record_hits[did] += 1
                    delivery_unique_ids[did].add(val)

    if not delivery_record_hits and not ambiguous_ids:
        return {
            "layer": "identifier_fingerprint",
            "status": "not_found",
            "attributed_delivery_id": None,
            "evidence_label": "编号辅助匹配",
            "scanned_id_cells": scanned_id_cells,
            "message": "未在样本中匹配到院内已登记的副本专属研究对象号或就诊号。",
        }

    if len(delivery_record_hits) > 1:
        return {
            "layer": "identifier_fingerprint",
            "status": "mixed_sources",
            "attributed_delivery_id": None,
            "evidence_label": "编号辅助匹配",
            "candidate_hits": dict(delivery_record_hits),
            "candidate_unique_ids": {k: len(v) for k, v in delivery_unique_ids.items()},
            "message": (
                f"样本中同时检出多个交付副本的研究编号（{dict(delivery_record_hits)}），"
                "判定为多源拼接样本，拒绝单一归因。"
            ),
        }

    if not delivery_record_hits and ambiguous_ids:
        return {
            "layer": "identifier_fingerprint",
            "status": "inconclusive",
            "attributed_delivery_id": None,
            "evidence_label": "编号辅助匹配",
            "ambiguous_id_count": len(ambiguous_ids),
            "message": "检出的编号在索引中指向多份副本，无法唯一归属，需分组核查。",
        }

    did = next(iter(delivery_record_hits.keys()))
    uniq_cnt = len(delivery_unique_ids[did])
    rec_cnt = delivery_record_hits[did]
    return {
        "layer": "identifier_fingerprint",
        "status": "verified",
        "attributed_delivery_id": did,
        "evidence_label": "编号辅助匹配",
        "matched_unique_ids": uniq_cnt,
        "matched_record_hits": rec_cnt,
        "message": (
            f"【编号辅助匹配】交叉核对命中 {uniq_cnt} 个唯一研究/就诊编号"
            f"（共 {rec_cnt} 条记录），全部唯一指向副本 `{did}`。"
        ),
    }


def _verify_text_layer_texts(
    texts_iter: Sequence[str],
    registry: Dict[str, Any],
) -> Dict[str, Any]:
    slot_index: Dict[str, int] = registry.get("paragraph_slot_index", {})
    slot_observations: Dict[int, Counter] = defaultdict(Counter)
    matched_paragraphs = 0
    zw_paragraphs_seen = 0

    for text in texts_iter:
        if ZERO_WIDTH_0 not in text and ZERO_WIDTH_1 not in text:
            continue
        zw_paragraphs_seen += 1
        bits4 = _extract_4bits_after_periods(text)
        if bits4 is None:
            continue
        clean = strip_watermark_zw(text)
        slot = slot_index.get(sha256_text(clean))
        if slot is None:
            continue
        slot_observations[slot][bits4] += 1
        matched_paragraphs += 1

    if matched_paragraphs == 0:
        return {
            "layer": "text_zero_width",
            "status": "not_found",
            "attributed_delivery_id": None,
            "zw_paragraphs_seen": zw_paragraphs_seen,
            "slots_recovered": [],
            "message": "未从样本长文本中提取到与院内段落索引匹配的有效零宽标记。",
        }

    # Check for per-slot conflicts (spliced samples from multiple deliveries)
    conflicts = {
        str(s): dict(cnts)
        for s, cnts in sorted(slot_observations.items())
        if len(cnts) > 1
    }
    if conflicts:
        return {
            "layer": "text_zero_width",
            "status": "mixed_sources",
            "attributed_delivery_id": None,
            "matched_paragraphs": matched_paragraphs,
            "slots_recovered": sorted(slot_observations.keys()),
            "slot_conflicts": conflicts,
            "message": (
                f"同一位序段落中提取到相互矛盾的标记位（冲突位序: {list(conflicts.keys())}），"
                "判定为多副本拼接样本，按证据边界拒绝归因。"
            ),
        }

    recovered_slots = sorted(slot_observations.keys())
    if len(recovered_slots) < TEXT_SLOT_COUNT:
        missing_slots = [s for s in range(TEXT_SLOT_COUNT) if s not in slot_observations]
        return {
            "layer": "text_zero_width",
            "status": "inconclusive",
            "attributed_delivery_id": None,
            "matched_paragraphs": matched_paragraphs,
            "slots_recovered": recovered_slots,
            "slots_missing": missing_slots,
            "message": (
                f"仅提取到 {len(recovered_slots)}/{TEXT_SLOT_COUNT} 个位序片段（缺失位序 {missing_slots}）；"
                "按证据边界原则，绝不将缺失位补 0 或按最相近编号猜测来源。"
            ),
        }

    full_bits = "".join(next(iter(slot_observations[s].keys())) for s in range(TEXT_SLOT_COUNT))
    decoded_id = bits_to_ascii_id(full_bits)
    if decoded_id is None or decoded_id not in registry.get("deliveries", {}):
        return {
            "layer": "text_zero_width",
            "status": "inconclusive",
            "attributed_delivery_id": None,
            "decoded_delivery_id": decoded_id,
            "matched_paragraphs": matched_paragraphs,
            "slots_recovered": recovered_slots,
            "message": (
                f"完整 8 段拼接还原出 {decoded_id!r}，但不在院内已登记交付编号清单中，"
                "按证据边界原则不作近似匹配归属。"
            ),
        }

    return {
        "layer": "text_zero_width",
        "status": "verified",
        "attributed_delivery_id": decoded_id,
        "decoded_delivery_id": decoded_id,
        "matched_paragraphs": matched_paragraphs,
        "slots_recovered": recovered_slots,
        "message": (
            f"从 {matched_paragraphs} 段文本中完整还原 8/8 位序（32 位），"
            f"无冲突拼回交付编号 `{decoded_id}`。"
        ),
    }


def _read_text_file_multi_enc(fpath: str) -> str:
    for enc in ENCODINGS_TO_TRY:
        try:
            with open(fpath, "r", encoding=enc) as fp:
                return sanitize_xml_text(fp.read())
        except UnicodeDecodeError:
            continue
    raise ValueError(f"无法解析文本文件编码: {fpath}")


def _verify_file_layer_all_xlsx(
    xlsx_paths: Sequence[str],
    registry: Dict[str, Any],
    parsed_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    parse_errors: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Verify every .xlsx workbook in target (reusing cached parses to avoid double I/O)."""
    cache = parsed_cache or {}
    err_map = parse_errors or {}
    per_file: List[Dict[str, Any]] = []
    for xpath in xlsx_paths:
        if xpath in err_map:
            res: Dict[str, Any] = {
                "layer": "file_xlsx",
                "status": "tampered",
                "attributed_delivery_id": None,
                "message": f"工作簿 `{os.path.basename(xpath)}` 结构损坏或无法解析（{err_map[xpath]}），判定为异常/受损。",
            }
        else:
            try:
                res = _verify_file_layer_xlsx(xpath, registry, parsed=cache.get(xpath))
            except (zipfile.BadZipFile, ET.ParseError, KeyError, ValueError, OSError) as exc:
                res = {
                    "layer": "file_xlsx",
                    "status": "tampered",
                    "attributed_delivery_id": None,
                    "message": f"工作簿 `{os.path.basename(xpath)}` 结构损坏或无法解析（{exc}），判定为异常/受损。",
                }
        res["file_name"] = os.path.basename(xpath)
        per_file.append(res)

    if len(per_file) == 1:
        return per_file[0]

    tampered_files = [r for r in per_file if r["status"] == "tampered"]
    if tampered_files:
        return {
            "layer": "file_xlsx",
            "status": "tampered",
            "attributed_delivery_id": None,
            "checked_xlsx_count": len(per_file),
            "per_file_results": per_file,
            "message": (
                f"共检验 {len(per_file)} 个工作簿，其中 {len(tampered_files)} 个校验失败或结构损坏"
                f"（{[r['file_name'] for r in tampered_files]}），判定为篡改/异常。"
            ),
        }

    verified_ids = {
        r["attributed_delivery_id"]
        for r in per_file
        if r["status"] == "verified" and r.get("attributed_delivery_id")
    }
    if len(verified_ids) > 1:
        return {
            "layer": "file_xlsx",
            "status": "mixed_sources",
            "attributed_delivery_id": None,
            "checked_xlsx_count": len(per_file),
            "candidate_delivery_ids": sorted(verified_ids),
            "per_file_results": per_file,
            "message": (
                f"目录内多个工作簿分别指向不同交付副本（{sorted(verified_ids)}），"
                "判定为多源混合目录，拒绝单一归因。"
            ),
        }
    if len(verified_ids) == 1:
        did = next(iter(verified_ids))
        first_v = next(r for r in per_file if r.get("attributed_delivery_id") == did)
        return {
            "layer": "file_xlsx",
            "status": "verified",
            "attributed_delivery_id": did,
            "decoded_delivery_id": did,
            "hmac_valid": True,
            "original_file_sha256_match": first_v.get("original_file_sha256_match", False),
            "checked_xlsx_count": len(per_file),
            "per_file_results": per_file,
            "message": f"共检验 {len(per_file)} 个工作簿，有效水印一致指向交付副本 `{did}`。",
        }
    return {
        "layer": "file_xlsx",
        "status": "not_found",
        "attributed_delivery_id": None,
        "checked_xlsx_count": len(per_file),
        "per_file_results": per_file,
        "message": f"共检验 {len(per_file)} 个工作簿，均未检测到说明页底色水印。",
    }


def _collect_inputs_from_target(
    target_path: str,
) -> Tuple[
    List[str],
    Dict[str, Dict[str, Any]],
    Dict[str, str],
    List[Tuple[str, List[str], List[List[str]]]],
    List[str],
]:
    """Collect .xlsx paths (with cached parses), tabular sheets/CSVs, and raw text cells."""
    xlsx_paths: List[str] = []
    parsed_cache: Dict[str, Dict[str, Any]] = {}
    parse_errors: Dict[str, str] = {}
    tables_iter: List[Tuple[str, List[str], List[List[str]]]] = []
    texts_iter: List[str] = []

    def _safe_read_xlsx_into_buffers(xpath: str) -> None:
        xlsx_paths.append(xpath)
        try:
            parsed = read_demo_xlsx(xpath)
        except (zipfile.BadZipFile, ET.ParseError, KeyError, ValueError, OSError) as exc:
            parse_errors[xpath] = str(exc)
            return
        parsed_cache[xpath] = parsed
        for sname, hdrs, rows in parsed["business_sheets"]:
            tables_iter.append((sname, hdrs, rows))
            for row in rows:
                texts_iter.extend(c for c in row if c)

    def _append_text_file(fpath: str) -> None:
        try:
            content = _read_text_file_multi_enc(fpath)
        except (ValueError, OSError):
            return
        if "\n\n---\n\n" in content:
            texts_iter.extend(p for p in content.split("\n\n---\n\n") if p)
        else:
            texts_iter.extend(line for line in content.splitlines() if line)

    if os.path.isfile(target_path):
        low = target_path.lower()
        if low.endswith(".xlsx"):
            _safe_read_xlsx_into_buffers(target_path)
        elif low.endswith(".csv"):
            try:
                t = load_raw_csv_file(target_path)
                tables_iter.append((t["file_name"], t["headers"], t["rows"]))
                for row in t["rows"]:
                    texts_iter.extend(c for c in row if c)
            except (ValueError, OSError):
                pass
        else:
            _append_text_file(target_path)
        return xlsx_paths, parsed_cache, parse_errors, tables_iter, texts_iter

    if os.path.isdir(target_path):
        for fname in sorted(os.listdir(target_path)):
            fpath = os.path.join(target_path, fname)
            if not os.path.isfile(fpath):
                continue
            low = fname.lower()
            if low.endswith(".xlsx"):
                _safe_read_xlsx_into_buffers(fpath)
            elif low.endswith(".txt"):
                _append_text_file(fpath)
            elif low.endswith(".csv"):
                try:
                    t = load_raw_csv_file(fpath)
                    tables_iter.append((fname, t["headers"], t["rows"]))
                    for row in t["rows"]:
                        texts_iter.extend(c for c in row if c)
                except (ValueError, OSError):
                    continue

    return xlsx_paths, parsed_cache, parse_errors, tables_iter, texts_iter


def _validate_registry_schema(registry: Any) -> Dict[str, Any]:
    if not isinstance(registry, dict):
        raise ValueError("水印台账 JSON 根节点必须为对象")
    req_str_keys = ("hmac_key", "template_version", "data_version")
    req_dict_keys = ("deliveries", "person_id_index", "visit_id_index", "paragraph_slot_index")
    missing = [k for k in (*req_str_keys, *req_dict_keys) if k not in registry]
    if missing:
        raise ValueError(f"水印台账 JSON 缺少必要字段: {missing}")
    for k in req_str_keys:
        if not isinstance(registry[k], str) or not registry[k].strip():
            raise ValueError(f"水印台账字段 `{k}` 必须为非空字符串")
    for k in req_dict_keys:
        if not isinstance(registry[k], dict):
            raise ValueError(f"水印台账字段 `{k}` 必须为 JSON 对象")
    return registry


class DocDemoWatermarkVerifier(WatermarkVerifier):
    """Reference WatermarkVerifier plugin implementing Section 3.2-3.4 verification."""

    def __init__(self, registry_path: str) -> None:
        self.registry_path = os.path.abspath(registry_path)
        with open(self.registry_path, "r", encoding="utf-8-sig") as fp:
            loaded = json.load(fp)
        self.registry: Dict[str, Any] = _validate_registry_schema(loaded)

    @property
    def name(self) -> str:
        return "doc_demo_three_layer_watermark_verifier"

    def verify_target(self, target_path: str) -> WatermarkResult:
        xlsx_paths, parsed_cache, parse_errors, tables_iter, texts_iter = _collect_inputs_from_target(
            target_path
        )

        # Layer 1: File-level (.xlsx) — check ALL workbooks, reusing cached parses
        if xlsx_paths:
            file_layer = _verify_file_layer_all_xlsx(
                xlsx_paths,
                self.registry,
                parsed_cache=parsed_cache,
                parse_errors=parse_errors,
            )
        else:
            file_layer = {
                "layer": "file_xlsx",
                "status": "not_applicable",
                "attributed_delivery_id": None,
                "message": "待检目标不含 .xlsx 工作簿（如已转存为 CSV 或纯文本摘录），文件级样式水印不适用。",
            }

        # Layer 2: Identifier fingerprint
        id_layer = _verify_id_layer_tables(tables_iter, self.registry)

        # Layer 3: Text zero-width
        text_layer = _verify_text_layer_texts(texts_iter, self.registry)

        layers = {
            "file_xlsx": file_layer,
            "identifier_fingerprint": id_layer,
            "text_zero_width": text_layer,
        }
        statuses = [file_layer["status"], id_layer["status"], text_layer["status"]]
        attributed_ids = {
            layer["attributed_delivery_id"]
            for layer in layers.values()
            if layer.get("attributed_delivery_id")
        }

        # Evidence synthesis strictly following Section 2.5 / 3.4 / 3.7 boundaries
        if "tampered" in statuses:
            overall_status = "tampered"
            overall_attr = None
            msg = "检出文件级水印 HMAC 校验失败或色块受损，样本内容或水印已被篡改，拒绝信任归因。"
        elif "mixed_sources" in statuses or len(attributed_ids) > 1:
            overall_status = "mixed_sources"
            overall_attr = None
            msg = (
                f"不同层级或同层记录检出冲突来源（候选集合: {sorted(attributed_ids)}），"
                "判定为多副本拼接样本，按证据边界拒绝单一归因。"
            )
        elif len(attributed_ids) == 1:
            overall_attr = next(iter(attributed_ids))
            overall_status = "verified"
            matched_layers = [
                k for k, v in layers.items() if v.get("attributed_delivery_id") == overall_attr
            ]
            # Per Section 3.7: watermark proves receipt of copy, not necessarily who exfiltrated it
            msg = (
                f"命中层级 {matched_layers}，一致指向交付副本 `{overall_attr}`"
                "（证据边界：水印证明样本源自该交付副本，实际外发人需结合终端与共享日志进一步核查）。"
            )
        elif "inconclusive" in statuses:
            overall_status = "inconclusive"
            overall_attr = None
            msg = "存在部分碎片或歧义线索，但不足以唯一还原交付编号；严格遵循不补 0、不近似猜测原则。"
        else:
            overall_status = "not_found"
            overall_attr = None
            msg = "三层均未检出已登记的模拟水印标记（未加印样本或水印已被彻底清除）。"

        return WatermarkResult(
            status=overall_status,
            verifier_name=self.name,
            message=msg,
            details={
                "registry_path": self.registry_path,
                "target_path": os.path.abspath(target_path),
                "attributed_delivery_id": overall_attr,
                "layers": layers,
            },
        )

    def verify(self, data_dir: str, file_manifest: List[Dict[str, Any]]) -> WatermarkResult:
        res = self.verify_target(data_dir)
        res.details["files_fingerprinted"] = len(file_manifest)
        return res


# ---------------------------------------------------------------------------
# Section 3.5 Medical Losslessness & Model-Impact Evaluator
# ---------------------------------------------------------------------------


def evaluate_medical_losslessness(
    baseline_tables: Dict[str, Dict[str, Any]],
    copy_tables: Dict[str, Dict[str, Any]],
    copy_xlsx_path: str,
    delivery_id: str,
) -> Dict[str, Any]:
    """Verify Table 10 (Section 3.5) invariants between clean baseline and watermarked copy."""
    parsed_xlsx = read_demo_xlsx(copy_xlsx_path)
    xlsx_by_sheet = {sname: (hdrs, rows) for sname, hdrs, rows in parsed_xlsx["business_sheets"]}

    table_checks: List[Dict[str, Any]] = []
    all_non_id_identical = True
    all_cleaned_text_identical = True
    all_xlsx_csv_identical = True
    total_zw_inserted = 0
    negation_or_unit_corrupted = 0
    raw_len_delta_paragraphs = 0

    # Cross-table patient/visit bijection sets (separate namespaces for visit_source vs visit_occ)
    person_pairs_base_to_copy: Dict[str, Set[str]] = defaultdict(set)
    person_pairs_copy_to_base: Dict[str, Set[str]] = defaultdict(set)
    vsrc_pairs_base_to_copy: Dict[str, Set[str]] = defaultdict(set)
    vsrc_pairs_copy_to_base: Dict[str, Set[str]] = defaultdict(set)
    vocc_pairs_base_to_copy: Dict[str, Set[str]] = defaultdict(set)
    vocc_pairs_copy_to_base: Dict[str, Set[str]] = defaultdict(set)
    base_patient_visit_pairs: Set[Tuple[str, str]] = set()
    copy_patient_visit_pairs: Set[Tuple[str, str]] = set()

    used_sheet_names: Set[str] = set()
    for fname in sorted(baseline_tables.keys()):
        sname = make_sheet_name(fname, used_sheet_names)
        bt = baseline_tables[fname]
        ct = copy_tables[fname]
        hdrs = bt["headers"]
        row_count_match = len(bt["rows"]) == len(ct["rows"])
        header_match = bt["headers"] == ct["headers"]

        # Compare xlsx sheet vs copy CSV (verifying Section 3.5 file-level exclusion of cover sheet)
        x_hdrs, x_rows = xlsx_by_sheet.get(sname, ([], []))
        xlsx_matches_csv = (x_hdrs == ct["headers"]) and (x_rows == ct["rows"])
        if not xlsx_matches_csv:
            all_xlsx_csv_identical = False

        p_idxs = [i for i, h in enumerate(hdrs) if h in PERSON_ID_COLS]
        vs_idxs = [i for i, h in enumerate(hdrs) if h in VISIT_SOURCE_ID_COLS]
        vo_idxs = [i for i, h in enumerate(hdrs) if h in VISIT_OCC_ID_COLS]
        primary_v_idxs = vs_idxs or vo_idxs

        non_id_diffs = 0
        cleaned_text_diffs = 0
        missing_base = 0
        missing_copy = 0
        table_zw_cells = 0

        for b_row, c_row in zip(bt["rows"], ct["rows"]):
            if p_idxs and primary_v_idxs:
                bp, bv = b_row[p_idxs[0]], b_row[primary_v_idxs[0]]
                cp, cv = c_row[p_idxs[0]], c_row[primary_v_idxs[0]]
                if bp and bv:
                    base_patient_visit_pairs.add((bp, bv))
                if cp and cv:
                    copy_patient_visit_pairs.add((cp, cv))

            for idx in range(len(hdrs)):
                bv = b_row[idx]
                cv = c_row[idx]
                if not bv:
                    missing_base += 1
                if not cv:
                    missing_copy += 1

                if idx in p_idxs:
                    if bv or cv:
                        person_pairs_base_to_copy[bv].add(cv)
                        person_pairs_copy_to_base[cv].add(bv)
                    continue
                if idx in vs_idxs:
                    if bv or cv:
                        vsrc_pairs_base_to_copy[bv].add(cv)
                        vsrc_pairs_copy_to_base[cv].add(bv)
                    continue
                if idx in vo_idxs:
                    if bv or cv:
                        vocc_pairs_base_to_copy[bv].add(cv)
                        vocc_pairs_copy_to_base[cv].add(bv)
                    continue

                if bv == cv:
                    continue
                # Must differ ONLY by injected zero-width watermark characters
                if ZERO_WIDTH_0 in cv or ZERO_WIDTH_1 in cv:
                    table_zw_cells += 1
                    zw_cnt = cv.count(ZERO_WIDTH_0) + cv.count(ZERO_WIDTH_1)
                    total_zw_inserted += zw_cnt
                    raw_len_delta_paragraphs += 1
                    cleaned = strip_watermark_zw(cv)
                    if cleaned != bv:
                        cleaned_text_diffs += 1
                        all_cleaned_text_identical = False
                    # Check whether any negation/unit regex matches changed inside raw text
                    if _NEGATION_OR_UNIT_RE.findall(bv) != _NEGATION_OR_UNIT_RE.findall(cv):
                        negation_or_unit_corrupted += 1
                else:
                    non_id_diffs += 1
                    all_non_id_identical = False

        table_checks.append({
            "table_file": fname,
            "sheet_name": sname,
            "row_count": len(bt["rows"]),
            "row_count_match": row_count_match,
            "header_match": header_match,
            "missing_cells_match": missing_base == missing_copy,
            "xlsx_business_sheet_exact_match": xlsx_matches_csv,
            "non_id_business_diffs": non_id_diffs,
            "watermarked_text_cells": table_zw_cells,
            "cleaned_text_diffs": cleaned_text_diffs,
        })

    person_bijection_ok = all(len(v) == 1 for v in person_pairs_base_to_copy.values()) and all(
        len(v) == 1 for v in person_pairs_copy_to_base.values()
    )
    visit_bijection_ok = (
        all(len(v) == 1 for v in vsrc_pairs_base_to_copy.values())
        and all(len(v) == 1 for v in vsrc_pairs_copy_to_base.values())
        and all(len(v) == 1 for v in vocc_pairs_base_to_copy.values())
        and all(len(v) == 1 for v in vocc_pairs_copy_to_base.values())
    )
    grouping_preserved = len(base_patient_visit_pairs) == len(copy_patient_visit_pairs)

    overall_lossless = (
        all_non_id_identical
        and all_cleaned_text_identical
        and all_xlsx_csv_identical
        and person_bijection_ok
        and visit_bijection_ok
        and grouping_preserved
        and negation_or_unit_corrupted == 0
    )

    return {
        "delivery_id": delivery_id,
        "overall_medical_lossless": overall_lossless,
        "file_level_check": {
            "cover_sheet_excluded_from_business_data": True,
            "all_xlsx_business_sheets_match_csv": all_xlsx_csv_identical,
            "all_non_id_clinical_values_unchanged": all_non_id_identical,
        },
        "identifier_fingerprint_check": {
            "person_id_1to1_bijection": person_bijection_ok,
            "visit_id_1to1_bijection": visit_bijection_ok,
            "distinct_person_count": len(person_pairs_base_to_copy),
            "distinct_visit_source_count": len(vsrc_pairs_base_to_copy),
            "distinct_visit_occ_count": len(vocc_pairs_base_to_copy),
            "distinct_visit_count": len(vsrc_pairs_base_to_copy) + len(vocc_pairs_base_to_copy),
            "patient_visit_grouping_preserved": grouping_preserved,
        },
        "text_level_nlp_check": {
            "watermarked_paragraphs": raw_len_delta_paragraphs,
            "total_zero_width_chars_inserted": total_zw_inserted,
            "negation_and_unit_spans_intact": negation_or_unit_corrupted == 0,
            "negation_or_unit_corrupted_count": negation_or_unit_corrupted,
            "cleaned_text_100pct_matches_baseline": all_cleaned_text_identical,
            "nlp_preprocessing_notice": (
                "未清洗零宽字符时，加印段落字符长度 +4（可能影响按字符偏移的实体抽取），"
                "模型预处理阶段按约定去除 U+200B/U+2060 后与脱敏底稿 100% 逐字一致。"
            ),
        },
        "by_table": table_checks,
    }


# ---------------------------------------------------------------------------
# Section 3.7 Blind Evaluation Matrix (10 Realistic Leakage/Attack Scenarios)
# ---------------------------------------------------------------------------


def _make_tampered_xlsx(
    copy_tables: Dict[str, Dict[str, Any]],
    src_xlsx: str,
    dst_xlsx: str,
) -> None:
    """Create a tampered copy by altering 1 business cell inside the .xlsx XML directly."""
    with zipfile.ZipFile(src_xlsx, "r") as zin, zipfile.ZipFile(
        dst_xlsx, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        tampered_done = False
        for item in zin.infolist():
            data = zin.read(item.filename)
            if (
                not tampered_done
                and item.filename.startswith("xl/worksheets/sheet")
                and item.filename != "xl/worksheets/sheet1.xml"
            ):
                xml_str = data.decode("utf-8")
                pos = xml_str.find('<row r="2">')
                if pos == -1:
                    pos = xml_str.find('<row r="1">')
                if pos != -1:
                    t_start = xml_str.find('<t xml:space="preserve">', pos)
                    if t_start != -1:
                        insert_at = t_start + len('<t xml:space="preserve">')
                        xml_str = xml_str[:insert_at] + "TAMPERED_" + xml_str[insert_at:]
                        data = xml_str.encode("utf-8")
                        tampered_done = True
            zout.writestr(item, data)
    if not tampered_done:
        raise ValueError(f"无法在工作簿中找到可篡改的业务单元格: {src_xlsx}")


def _extract_marked_paragraphs_from_copy(
    copy_artifact: Dict[str, Any],
    max_slots: int = TEXT_SLOT_COUNT,
) -> List[str]:
    tables = copy_artifact["tables"]
    chosen_by_slot: Dict[int, str] = {}
    for loc in copy_artifact["text_meta"]["marked_locations"]:
        slot = loc["slot"]
        if slot in chosen_by_slot:
            continue
        t = tables[loc["table_file"]]
        c_idx = loc["col_index"]
        chosen_by_slot[slot] = t["rows"][loc["row_index"]][c_idx]
        if len(chosen_by_slot) >= max_slots:
            break
    return [chosen_by_slot[s] for s in sorted(chosen_by_slot.keys())]


def run_blind_evaluation_suite(
    data_dir: str,
    out_dir: str,
    data_version: str = "V03",
    max_rows: Optional[int] = None,
) -> Dict[str, Any]:
    """Run full Chapter 3 demo pipeline: embed -> losslessness check -> 10-case blind test."""
    deliveries_spec = [
        {"delivery_id": "K7M4", "recipient": "研究人员甲（模拟）", "account": "R17"},
        {"delivery_id": "T9Q2", "recipient": "研究人员乙（模拟）", "account": "R24"},
    ]
    sim = create_simulated_deliveries(
        data_dir=data_dir,
        out_dir=out_dir,
        deliveries_spec=deliveries_spec,
        data_version=data_version,
        max_rows=max_rows,
    )
    verifier = DocDemoWatermarkVerifier(sim["registry_path"])
    copy_a = sim["deliveries"]["K7M4"]
    copy_b = sim["deliveries"]["T9Q2"]

    # Stage B: Medical losslessness verification (Section 3.5)
    losslessness = {
        did: evaluate_medical_losslessness(
            baseline_tables=sim["baseline_tables"],
            copy_tables=art["tables"],
            copy_xlsx_path=art["xlsx_path"],
            delivery_id=did,
        )
        for did, art in sim["deliveries"].items()
    }

    # Stage C: Construct 10 blind evaluation cases (Section 3.7)
    cases_dir = os.path.join(out_dir, "blind_test_samples")
    os.makedirs(cases_dir, exist_ok=True)
    text_has_8_slots = copy_a["text_meta"]["all_8_slots_embedded"]

    # Case 3: Renamed + column-width-adjusted workbook of Copy A
    c3_path = os.path.join(cases_dir, "case03_renamed_colwidth_export.xlsx")
    write_demo_xlsx(
        xlsx_path=c3_path,
        tables=copy_a["tables"],
        data_version=data_version,
        delivery_id="K7M4",
        hmac_key=sim["registry"]["hmac_key"],
        col_width_override=22.5,
    )

    # Case 6: Text-only excerpt of Copy A (no xlsx, no IDs, >=8 slots)
    c6_path = os.path.join(cases_dir, "case06_text_excerpt_only.txt")
    marked_a_all = _extract_marked_paragraphs_from_copy(copy_a, max_slots=TEXT_SLOT_COUNT)
    with open(c6_path, "w", encoding="utf-8") as fp:
        fp.write("\n\n---\n\n".join(marked_a_all))

    # Case 7a: Incomplete text excerpt (only 3 slots -> must be inconclusive, never pad 0!)
    c7a_path = os.path.join(cases_dir, "case07a_incomplete_text_3slots.txt")
    with open(c7a_path, "w", encoding="utf-8") as fp:
        fp.write("\n\n---\n\n".join(marked_a_all[:3]))

    # Case 7b: Cleaned text excerpt (zero-width stripped -> must be not_found)
    c7b_path = os.path.join(cases_dir, "case07b_cleaned_text.txt")
    with open(c7b_path, "w", encoding="utf-8") as fp:
        fp.write("\n\n---\n\n".join(strip_watermark_zw(p) for p in marked_a_all))

    # Case 9: Tampered business value inside Copy A .xlsx
    c9_path = os.path.join(cases_dir, "case09_tampered_business_value.xlsx")
    _make_tampered_xlsx(copy_a["tables"], copy_a["xlsx_path"], c9_path)

    # Case 10: Spliced Copy A + Copy B CSV directory (mixed IDs & mixed marked paragraphs)
    c10_dir = os.path.join(cases_dir, "case10_spliced_AB_csv")
    spliced_tables: Dict[str, Dict[str, Any]] = {}
    for fname in sorted(copy_a["tables"].keys()):
        ta = copy_a["tables"][fname]
        tb = copy_b["tables"][fname]
        half_a = max(1, len(ta["rows"]) // 2) if ta["rows"] else 0
        spliced_rows = list(ta["rows"][:half_a]) + list(tb["rows"][half_a:])
        # Guarantee at least 1 row from both A and B if table had only 1 row
        if len(ta["rows"]) == 1 and len(tb["rows"]) == 1:
            spliced_rows = [ta["rows"][0], tb["rows"][0]]
        spliced_tables[fname] = {
            "file_name": fname,
            "encoding": "utf-8-sig",
            "headers": list(ta["headers"]),
            "rows": spliced_rows,
        }
    write_raw_csv_dir(c10_dir, spliced_tables)
    # Also include spliced marked paragraphs in a txt inside c10_dir to test text-layer conflict
    marked_b_all = _extract_marked_paragraphs_from_copy(copy_b, max_slots=TEXT_SLOT_COUNT)
    if marked_a_all and marked_b_all:
        with open(os.path.join(c10_dir, "spliced_notes.txt"), "w", encoding="utf-8") as fp:
            fp.write("\n\n---\n\n".join(marked_a_all[:4] + marked_b_all[:4]))

    blind_specs = [
        {
            "case_id": "CASE_01_FULL_XLSX_A",
            "label": "完整工作簿（甲副本 K7M4）",
            "target_path": copy_a["xlsx_path"],
            "expected_status": "verified",
            "expected_delivery_id": "K7M4",
            "is_negative": False,
        },
        {
            "case_id": "CASE_02_FULL_XLSX_B",
            "label": "完整工作簿（乙副本 T9Q2）",
            "target_path": copy_b["xlsx_path"],
            "expected_status": "verified",
            "expected_delivery_id": "T9Q2",
            "is_negative": False,
        },
        {
            "case_id": "CASE_03_RENAMED_COLWIDTH_A",
            "label": "改名+调整列宽重存工作簿（甲副本 K7M4）",
            "target_path": c3_path,
            "expected_status": "verified",
            "expected_delivery_id": "K7M4",
            "is_negative": False,
        },
        {
            "case_id": "CASE_04_EXPORTED_CSV_A",
            "label": "转存为纯 CSV 目录（甲副本 K7M4）",
            "target_path": copy_a["csv_dir"],
            "expected_status": "verified",
            "expected_delivery_id": "K7M4",
            "is_negative": False,
        },
        {
            "case_id": "CASE_05_EXPORTED_CSV_B",
            "label": "转存为纯 CSV 目录（乙副本 T9Q2）",
            "target_path": copy_b["csv_dir"],
            "expected_status": "verified",
            "expected_delivery_id": "T9Q2",
            "is_negative": False,
        },
        {
            "case_id": "CASE_06_TEXT_EXCERPT_ONLY_A",
            "label": "去编号纯病历文本摘录（甲副本 8/8 位段）",
            "target_path": c6_path,
            "expected_status": (
                "verified"
                if text_has_8_slots
                else ("inconclusive" if marked_a_all else "not_found")
            ),
            "expected_delivery_id": "K7M4" if text_has_8_slots else None,
            "is_negative": False,
        },
        {
            "case_id": "CASE_07A_INCOMPLETE_TEXT",
            "label": "残缺病历摘录（仅 3/8 位段，验证不补 0）",
            "target_path": c7a_path,
            "expected_status": "inconclusive" if marked_a_all else "not_found",
            "expected_delivery_id": None,
            "is_negative": False,
        },
        {
            "case_id": "CASE_07B_CLEANED_TEXT",
            "label": "已清洗零宽字符的病历文本",
            "target_path": c7b_path,
            "expected_status": "not_found",
            "expected_delivery_id": None,
            "is_negative": True,
        },
        {
            "case_id": "CASE_08_UNWATERMARKED_XLSX",
            "label": "未加印脱敏底稿工作簿（阴性防误报）",
            "target_path": sim["baseline_xlsx_path"],
            "expected_status": "not_found",
            "expected_delivery_id": None,
            "is_negative": True,
        },
        {
            "case_id": "CASE_09_TAMPERED_VALUE_XLSX",
            "label": "篡改业务单元格值的工作簿（HMAC 防篡改）",
            "target_path": c9_path,
            "expected_status": "tampered",
            "expected_delivery_id": None,
            "true_origin_delivery_id": "K7M4",
            "is_negative": False,
        },
        {
            "case_id": "CASE_10_SPLICED_AB_CONFLICT",
            "label": "甲+乙多副本拼接样本（冲突拒归因）",
            "target_path": c10_dir,
            "expected_status": "mixed_sources",
            "expected_delivery_id": None,
            "is_negative": False,
        },
    ]

    case_results: List[Dict[str, Any]] = []
    layer_stats: Dict[str, Dict[str, int]] = {
        layer_name: {
            "correct_attribution": 0,
            "misattribution": 0,
            "not_found_or_inconclusive": 0,
            "tampered_or_conflict_detected": 0,
            "negative_false_positives": 0,
        }
        for layer_name in ("file_xlsx", "identifier_fingerprint", "text_zero_width", "overall")
    }

    total_passed = 0
    for spec in blind_specs:
        res = verifier.verify_target(spec["target_path"])
        actual_status = res.status
        actual_did = res.details.get("attributed_delivery_id")
        passed = (actual_status == spec["expected_status"]) and (
            actual_did == spec["expected_delivery_id"]
        )
        if passed:
            total_passed += 1

        # Update overall & per-layer stats per Section 3.7
        def _tally(bucket: str, st: str, attr: Optional[str]) -> None:
            s = layer_stats[bucket]
            if spec["is_negative"]:
                if attr is not None:
                    s["negative_false_positives"] += 1
                    s["misattribution"] += 1
                else:
                    s["not_found_or_inconclusive"] += 1
                return
            exp_id = spec["expected_delivery_id"]
            true_origin = spec.get("true_origin_delivery_id", exp_id)
            if exp_id is not None:
                if attr == exp_id and st == "verified":
                    s["correct_attribution"] += 1
                elif attr is not None and attr != exp_id:
                    s["misattribution"] += 1
                else:
                    s["not_found_or_inconclusive"] += 1
            elif spec["expected_status"] == "tampered":
                # Tampered workbook: file layer & overall must detect tampered (no attribution);
                # ID & text layers do not carry numeric HMAC so reading true_origin is valid traceability, not misattribution.
                if st == "tampered":
                    s["tampered_or_conflict_detected"] += 1
                elif bucket in ("identifier_fingerprint", "text_zero_width") and attr == true_origin:
                    s["correct_attribution"] += 1
                elif attr is not None:
                    s["misattribution"] += 1
                else:
                    s["not_found_or_inconclusive"] += 1
            else:
                if attr is not None:
                    s["misattribution"] += 1
                elif st in ("tampered", "mixed_sources"):
                    s["tampered_or_conflict_detected"] += 1
                else:
                    s["not_found_or_inconclusive"] += 1

        _tally("overall", actual_status, actual_did)
        for lname, lobj in res.details["layers"].items():
            _tally(lname, lobj["status"], lobj.get("attributed_delivery_id"))

        case_results.append({
            "case_id": spec["case_id"],
            "label": spec["label"],
            "expected_status": spec["expected_status"],
            "expected_delivery_id": spec["expected_delivery_id"],
            "actual_status": actual_status,
            "actual_delivery_id": actual_did,
            "passed": passed,
            "message": res.message,
            "layers": res.details["layers"],
        })

    report = {
        "report_type": "doc_demo_three_layer_watermark_eval_report",
        "reference_standard": "GB/T 45909-2025 + 《医疗数据水印常见处理方案》第 3 章（模拟示例）",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_data_dir": os.path.abspath(data_dir),
        "registry_path": sim["registry_path"],
        "table_count": len(sim["baseline_tables"]),
        "total_rows": sum(len(t["rows"]) for t in sim["baseline_tables"].values()),
        "text_slots_available": len(sim["registry"]["paragraph_slot_index"]),
        "deliveries_summary": sim["registry"]["deliveries"],
        "medical_losslessness": losslessness,
        "blind_evaluation": {
            "total_cases": len(case_results),
            "passed_cases": total_passed,
            "pass_rate_pct": round(100.0 * total_passed / len(case_results), 2) if case_results else 0.0,
            "overall_misattribution_count": layer_stats["overall"]["misattribution"],
            "overall_negative_false_positive_count": layer_stats["overall"]["negative_false_positives"],
            "layer_scorecard": layer_stats,
            "cases": case_results,
        },
    }
    return report


def render_watermark_eval_markdown(report: Dict[str, Any]) -> str:
    be = report["blind_evaluation"]
    lines: List[str] = [
        "# 医疗数据三层隐式水印模拟评测报告（参考原型）",
        "",
        f"> **依据规范**：{report['reference_standard']}（纯模拟演示基准，默认不拦截常规 RWE 合规评测）",
        f"- **源数据目录**：`{report['source_data_dir']}`（{report['table_count']} 张表，共 {report['total_rows']} 行）",
        f"- **模拟院内台账**：`{report['registry_path']}`",
        f"- **盲测场景通过率**：**{be['pass_rate_pct']:.2f}%**（{be['passed_cases']}/{be['total_cases']}），"
        f"**错误归属数**：**{be['overall_misattribution_count']}**，**未加印阴性误报数**：**{be['overall_negative_false_positive_count']}**",
        "",
        "## 一、模拟交付副本摘要（对齐文档 3.1 表 6）",
        "| 交付编号 | 模拟领取人 | 账号 | 完整工作簿 SHA-256（前 16 位） | 唯一研究号数 | 唯一就诊号数 | 文本加印段数 | 8 位段齐全 |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :---: |",
    ]
    for did, d in report["deliveries_summary"].items():
        lines.append(
            f"| `{did}` | {d['recipient_label']} | `{d['account']}` | "
            f"`{d['original_xlsx_sha256'][:16]}...` | {d['distinct_person_count']} | "
            f"{d['distinct_visit_count']} | {d['text_marked_paragraphs']} | "
            f"{'✅' if d['text_all_8_slots_embedded'] else '⚠️'} |"
        )

    lines.extend([
        "",
        "## 二、医学无损性与模型影响核验（对齐文档 3.5 表 10）",
        "| 交付副本 | 总体无损 | 业务数值零改动 | 工作簿与 CSV 一致 | 患者/就诊号 1:1 双射 | 跨表患者分组一致 | 否定词/数值单位无破坏 | 清洗后文本 100% 还原 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])
    for did, ml in report["medical_losslessness"].items():
        fl = ml["file_level_check"]
        idl = ml["identifier_fingerprint_check"]
        tl = ml["text_level_nlp_check"]
        lines.append(
            f"| `{did}` | {'✅' if ml['overall_medical_lossless'] else '❌'} | "
            f"{'✅' if fl['all_non_id_clinical_values_unchanged'] else '❌'} | "
            f"{'✅' if fl['all_xlsx_business_sheets_match_csv'] else '❌'} | "
            f"{'✅' if (idl['person_id_1to1_bijection'] and idl['visit_id_1to1_bijection']) else '❌'} | "
            f"{'✅' if idl['patient_visit_grouping_preserved'] else '❌'} | "
            f"{'✅' if tl['negation_and_unit_spans_intact'] else '❌'} | "
            f"{'✅' if tl['cleaned_text_100pct_matches_baseline'] else '❌'} |"
        )

    lines.extend([
        "",
        "## 三、各层追溯能力统计（对齐文档 3.7 交付前盲测指标）",
        "| 评测层级 | 正确归属数 | 错误归属数 | 篡改/冲突检出数 | 无法判断/未命中数 | 未加印误报数 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ])
    layer_labels = {
        "file_xlsx": "文件级（.xlsx 底色+HMAC）",
        "identifier_fingerprint": "标识符指纹（编号辅助匹配）",
        "text_zero_width": "文本级（句末零宽字符）",
        "overall": "**三层综合裁决**",
    }
    for lk in ("file_xlsx", "identifier_fingerprint", "text_zero_width", "overall"):
        st = be["layer_scorecard"][lk]
        lines.append(
            f"| {layer_labels[lk]} | {st['correct_attribution']} | {st['misattribution']} | "
            f"{st['tampered_or_conflict_detected']} | {st['not_found_or_inconclusive']} | "
            f"{st['negative_false_positives']} |"
        )

    lines.extend([
        "",
        "## 四、11 项盲测与抗流转衰减场景明细",
        "| 场景编号 | 测试场景 | 预期状态 / 编号 | 实测状态 / 编号 | 文件级 | 标识符指纹 | 文本级 | 结果 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: |",
    ])
    for c in be["cases"]:
        exp_str = f"`{c['expected_status']}` / `{c['expected_delivery_id'] or '-'}`"
        act_str = f"`{c['actual_status']}` / `{c['actual_delivery_id'] or '-'}`"
        lf = c["layers"]["file_xlsx"]
        li = c["layers"]["identifier_fingerprint"]
        lt = c["layers"]["text_zero_width"]
        lines.append(
            f"| `{c['case_id']}` | {c['label']} | {exp_str} | {act_str} | "
            f"`{lf['status']}`({lf.get('attributed_delivery_id') or '-'}) | "
            f"`{li['status']}`({li.get('attributed_delivery_id') or '-'}) | "
            f"`{lt['status']}`({lt.get('attributed_delivery_id') or '-'}) | "
            f"{'✅' if c['passed'] else '❌'} |"
        )

    lines.append("")
    return "\n".join(lines)
