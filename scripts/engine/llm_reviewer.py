"""Optional OpenAI-compatible LLM clinical note semantic reviewer with mandatory PII redaction firewall."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from .common import RE_HOSPITAL_NAME, RE_IDCARD, RE_PHONE
from .loader import LoadedTable


# Mandatory secondary de-identification firewall before sending any clinical text to an LLM
_RE_STAFF_NAME = re.compile(
    r"(手术医生|I助|II助|一助|二助|巡回护士|协助护士|器械护士|麻醉师|麻醉医师|记录医师|主治医师|主任医师|住院医师|签名)[:：]\s*([\u4e00-\u9fa5]{2,4})"
)
_RE_DOCTOR_ID = re.compile(r"(医生工号|工号)[:：\s]*\d{3,10}")


def redact_clinical_text(text: str) -> str:
    """Apply secondary PII firewall redaction before external/local LLM inference."""
    if not text:
        return ""
    s = RE_IDCARD.sub("[ID_REDACTED]", text)
    s = RE_PHONE.sub("[PHONE_REDACTED]", s)
    s = RE_HOSPITAL_NAME.sub("[HOSPITAL_REDACTED]", s)
    s = _RE_STAFF_NAME.sub(r"\1：[STAFF_REDACTED]", s)
    s = _RE_DOCTOR_ID.sub(r"\1：[DOCID_REDACTED]", s)
    return s


SYSTEM_PROMPT = """你是中国医院《病历书写基本规范》与电子病历内涵质控专家。
请仅基于提供的已脱敏病历片段，客观检查以下4类内涵合规问题（不做主观总分，只列出有明确原文依据的问题）：
1. 人口学与病历内容冲突（如男性出现月经史/妇科查体、年龄与病史矛盾）；
2. 模板套用失真或临床明显不合理（如病历内容明显违背患者年龄/性别/主诉，或出现与当前诊疗毫不相关的疾病模板）；
3. 机械复读与空洞占位（如整段重复粘贴两遍、主诉为“-”、核心内容为“暂无更新”）；
4. 同一就诊内入院/病程/出院诊断或核心处置存在明显前后脱节。

严格输出 JSON 对象，格式如下：
{
  "findings": [
    {
      "category": "模板套用失真|人口学冲突|机械复读空洞|前后逻辑脱节",
      "standard_ref": "《病历书写基本规范》具体条款或要求",
      "evidence_quote": "问题原文短摘录（<=60字）",
      "detail": "客观问题描述"
    }
  ]
}
若无明确内涵违规，输出 {"findings": []}。禁止输出任何额外解释文本。"""


def _collect_visit_bundles(tables: Dict[str, LoadedTable], max_chars_per_visit: int = 3500) -> List[Dict[str, str]]:
    """Aggregate clinical note texts per visit_id for semantic review."""
    visit_meta: Dict[str, str] = {}
    for tkey in ("inpatient_basic", "outpatient_basic"):
        t = tables.get(tkey)
        if t and t.exists:
            for r in t.rows:
                vid = r.get("visit_source_concept_id", "")
                if vid:
                    visit_meta[vid] = f"性别={r.get('gender_source_value','')}, 出生日期={r.get('birthday','')}"

    visit_texts: Dict[str, List[str]] = {}

    def append_line(vid: str, label: str, txt: str) -> None:
        if not vid or not txt.strip():
            return
        visit_texts.setdefault(vid, []).append(f"[{label}] {txt.strip()[:900]}")

    for tkey, label_col, text_col in [
        ("admission_note", "section_name", "section_text"),
        ("outpatient_emr", "section_name", "section_text"),
        ("course_note", "note_title", "note_text"),
        ("first_course_note", "note_title", "note_text"),
    ]:
        t = tables.get(tkey)
        if not t or not t.exists:
            continue
        for r in t.rows:
            vid = r.get("visit_source_concept_id", "")
            append_line(vid, f"{t.file_name}:{r.get(label_col,'')}", r.get(text_col, ""))

    dn = tables.get("discharge_note")
    if dn and dn.exists:
        for r in dn.rows:
            vid = r.get("visit_source_concept_id", "")
            summary = f"入院诊断:{r.get('admission_diagnosis','')} | 出院诊断:{r.get('discharge_diagnosis','')} | 诊疗经过:{r.get('treatment_process','')[:600]}"
            append_line(vid, dn.file_name, summary)

    bundles: List[Dict[str, str]] = []
    for vid in sorted(visit_texts.keys()):
        raw_joined = "\n".join(visit_texts[vid])
        redacted = redact_clinical_text(raw_joined)[:max_chars_per_visit]
        bundles.append({
            "visit_id": vid,
            "demographics": visit_meta.get(vid, "未知"),
            "redacted_text": redacted,
        })
    return bundles


def _call_openai_compatible(
    base_url: str,
    api_key: str,
    model: str,
    user_prompt: str,
    timeout_sec: int = 90,
) -> Dict[str, Any]:
    url = base_url.strip().rstrip("/")
    parsed_url = urllib.parse.urlparse(url)
    if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.netloc:
        raise ValueError(
            f"不支持的 LLM 接口地址或协议: {parsed_url.scheme!r}（仅允许 http/https 且需包含有效主机名）"
        )
    if not url.endswith("/chat/completions"):
        url = f"{url}/chat/completions"

    payload = {
        "model": model,
        "temperature": 0.0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        body = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(body)
    content = parsed["choices"][0]["message"]["content"]
    # Extract JSON block cleanly
    m = re.search(r"\{.*\}", content, re.DOTALL)
    if not m:
        return {"findings": [], "raw_response": content[:500]}
    return json.loads(m.group(0))


def run_optional_llm_review(
    tables: Dict[str, LoadedTable],
    enabled: bool = False,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    max_visits: int = 20,
) -> Dict[str, Any]:
    if not enabled:
        return {
            "status": "skipped",
            "message": "未开启 --enable-llm 开关；当前仅执行零依赖确定性国标规则引擎。",
            "firewall_enabled": True,
            "reviewed_visits": 0,
            "findings": [],
        }

    eff_url = base_url or os.environ.get("LLM_BASE_URL", "")
    eff_key = api_key or os.environ.get("LLM_API_KEY", "")
    eff_model = model or os.environ.get("LLM_MODEL", "")
    if not eff_url or not eff_model:
        return {
            "status": "configuration_missing",
            "message": "已开启 --enable-llm，但缺少 LLM_BASE_URL 或 LLM_MODEL 配置（支持 OpenAI 兼容接口及本地 Ollama/vLLM）。",
            "firewall_enabled": True,
            "reviewed_visits": 0,
            "findings": [],
        }

    bundles = _collect_visit_bundles(tables)[:max_visits]
    all_findings: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []

    for b in bundles:
        user_msg = f"就诊号：{b['visit_id']}\n基础人口学：{b['demographics']}\n\n已脱敏病历摘录：\n{b['redacted_text']}"
        try:
            res = _call_openai_compatible(eff_url, eff_key, eff_model, user_msg)
            for f in res.get("findings", []):
                item = dict(f)
                item["visit_id"] = b["visit_id"]
                all_findings.append(item)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            errors.append({"visit_id": b["visit_id"], "error": str(exc)})

    return {
        "status": "completed" if not errors else "completed_with_errors",
        "model": eff_model,
        "base_url": eff_url,
        "firewall_enabled": True,
        "reviewed_visits": len(bundles),
        "finding_count": len(all_findings),
        "findings": all_findings,
        "errors": errors,
    }
