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
_RE_HOSPITAL_CLAUSE_SPLIT = re.compile(r"(?:选择|前往|转入|转出|就诊于|就诊|来院|到院|至|于|到|在|或|及|与|由|经)")
RE_STAFF_NAME = re.compile(
    r"(手术医生|I助|II助|一助|二助|巡回护士|协助护士|器械护士|麻醉师|麻醉医师)[:：]\s*([\u4e00-\u9fa5]{2,4})"
)

GENERIC_HOSPITAL_PHRASES = {
    "当地医院", "上级医院", "下级医院", "附近医院", "其他医院", "外地医院",
    "切换医院", "专科医院", "综合医院", "三级医院", "二级医院", "一级医院",
    "基层医院", "定点医院", "首诊医院", "所在医院", "相关医院", "医疗机构",
    "互联网医院", "线上医院", "网络医院", "公立医院", "私立医院", "民营医院",
}


def clean_hospital_mention(raw: str) -> str:
    """Strip leading Chinese clause prepositions/verbs to isolate the actual institution name."""
    s = (raw or "").strip()
    parts = _RE_HOSPITAL_CLAUSE_SPLIT.split(s)
    return parts[-1].strip() if parts else s

_DEID_SUBSTR_MARKERS = ("脱敏", "已隐匿", "隐匿", "masked", "redacted", "anonymized")
_MEDICAL_DESENSITIZE_TERMS = ("脱敏治疗", "脱敏疗法", "脱敏针", "脱敏药物")
_RE_PARTIAL_STAR_MASK = re.compile(r"\*{2,}")


def has_time_component(raw: str) -> bool:
    """Return True if raw date/datetime string explicitly includes a clock time (HH:MM)."""
    return ":" in (raw or "")


def is_deidentified_placeholder(val: str, mask_tokens: set) -> bool:
    """Return True if val is a recognized short de-identification placeholder/mask (and leaks no full ID/phone)."""
    v = (val or "").strip()
    if not v:
        return False
    if RE_IDCARD.search(v) or RE_PHONE.search(v):
        return False
    if v in mask_tokens or set(v) <= {"*", "-"}:
        return True
    # Only treat short scalar values (<=20 chars) as de-id placeholders; long clinical narratives
    # containing '**' for patient name or medical terms like '脱敏治疗' are real clinical content.
    if len(v) > 20 or any(term in v for term in _MEDICAL_DESENSITIZE_TERMS):
        return False
    low = v.lower()
    if any(m in low for m in _DEID_SUBSTR_MARKERS):
        return True
    if _RE_PARTIAL_STAR_MASK.search(v):
        return True
    return False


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
