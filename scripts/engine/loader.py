"""Multi-table CSV loader with automatic encoding detection and duplicate-column preservation."""

from __future__ import annotations

import csv
import os
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


ENCODINGS_TO_TRY = ("utf-8-sig", "utf-8", "gb18030", "gbk")


@dataclass
class LoadedTable:
    table_key: str
    file_name: str
    exists: bool
    encoding: Optional[str] = None
    raw_headers: List[str] = field(default_factory=list)
    unique_headers: List[str] = field(default_factory=list)
    duplicate_headers: Dict[str, int] = field(default_factory=dict)
    rows: List[Dict[str, str]] = field(default_factory=list)
    raw_row_count: int = 0
    malformed_row_count: int = 0
    load_error: Optional[str] = None


def _deduplicate_headers(raw_headers: List[str]) -> Tuple[List[str], Dict[str, int]]:
    counts = Counter(raw_headers)
    dup_map = {h: c for h, c in counts.items() if c > 1}
    seen: Dict[str, int] = {}
    unique_headers: List[str] = []
    for h in raw_headers:
        clean_h = h.strip()
        if clean_h not in seen:
            seen[clean_h] = 1
            unique_headers.append(clean_h)
        else:
            seen[clean_h] += 1
            unique_headers.append(f"{clean_h}__dup{seen[clean_h]}")
    return unique_headers, dup_map


def load_csv_table(table_key: str, data_dir: str, file_name: str) -> LoadedTable:
    fpath = os.path.join(data_dir, file_name)
    if not os.path.isfile(fpath):
        return LoadedTable(table_key=table_key, file_name=file_name, exists=False)

    last_err: Optional[str] = None
    for enc in ENCODINGS_TO_TRY:
        try:
            with open(fpath, "r", encoding=enc, newline="") as fp:
                reader = list(csv.reader(fp))
            if not reader:
                return LoadedTable(
                    table_key=table_key,
                    file_name=file_name,
                    exists=True,
                    encoding=enc,
                )
            raw_headers = [c.strip() for c in reader[0]]
            unique_headers, dup_map = _deduplicate_headers(raw_headers)
            rows: List[Dict[str, str]] = []
            malformed = 0
            for raw_r in reader[1:]:
                if not any(cell.strip() for cell in raw_r):
                    continue
                if len(raw_r) != len(unique_headers):
                    malformed += 1
                row_dict: Dict[str, str] = {}
                for i, col in enumerate(unique_headers):
                    row_dict[col] = raw_r[i].strip() if i < len(raw_r) else ""
                rows.append(row_dict)
            return LoadedTable(
                table_key=table_key,
                file_name=file_name,
                exists=True,
                encoding=enc,
                raw_headers=raw_headers,
                unique_headers=unique_headers,
                duplicate_headers=dup_map,
                rows=rows,
                raw_row_count=len(rows),
                malformed_row_count=malformed,
            )
        except UnicodeDecodeError as exc:
            last_err = str(exc)
            continue
        except Exception as exc:
            return LoadedTable(
                table_key=table_key,
                file_name=file_name,
                exists=True,
                load_error=str(exc),
            )

    return LoadedTable(
        table_key=table_key,
        file_name=file_name,
        exists=True,
        load_error=f"Unsupported encoding: {last_err}",
    )


def load_mapped_tables(data_dir: str, mapping_config: Dict) -> Dict[str, LoadedTable]:
    tables: Dict[str, LoadedTable] = {}
    for table_key, tcfg in mapping_config.get("tables", {}).items():
        tables[table_key] = load_csv_table(table_key, data_dir, tcfg["file_name"])
    return tables
