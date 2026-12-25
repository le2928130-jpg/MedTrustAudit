"""Shared deterministic parsing, percentage, and PII-pattern utilities (pure Python stdlib)."""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Optional


DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%Y.%m.%d",
    "%Y%m%d",
)

# Shared PII detection & redaction patterns (used by both security_gate and llm_reviewer firewall)
RE_IDCARD = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
RE_PHONE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
RE_HOSPITAL_NAME = re.compile(
    r"[\u4e00-\u9fa5]{2,16}(?:医学院附属|大学附属)?[\u4e00-\u9fa5]{0,10}(?:医院|医学中心|妇幼保健院)"
)
RE_LEADING_VERB = re.compile(r"^(?:就诊于|就诊|转至|至|于|到|在)")
RE_STAFF_NAME = re.compile(
    r"(手术医生|I助|II助|一助|二助|巡回护士|协助护士|器械护士|麻醉师|麻醉医师)[:：]\s*([\u4e00-\u9fa5]{2,4})"
)

GENERIC_HOSPITAL_PHRASES = {
    "当地医院", "上级医院", "下级医院", "附近医院", "其他医院", "外地医院",
    "切换医院", "专科医院", "综合医院", "三级医院", "二级医院", "一级医院",
    "基层医院", "定点医院", "首诊医院", "所在医院", "相关医院", "医疗机构",
}


def parse_dt(raw: str) -> Optional[datetime]:
    """Parse common Chinese clinical date/datetime strings into datetime."""
    s = (raw or "").strip()
    if not s:
        return None
    if "." in s and len(s) > 19 and s[4] in ("-", "/"):
        s = s.split(".")[0]
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def parse_float(raw: str) -> Optional[float]:
    """Parse finite float value cleanly; returns None on empty/non-numeric/NaN/Inf strings."""
    s = (raw or "").strip()
    if not s:
        return None
    try:
        v = float(s)
        return None if (math.isnan(v) or math.isinf(v)) else v
    except ValueError:
        return None


def pct(passed: int, checked: int) -> Optional[float]:
    """Return rounded percentage (0-100) or None if checked == 0."""
    return round(passed * 100.0 / checked, 2) if checked > 0 else None
