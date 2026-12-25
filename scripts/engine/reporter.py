"""RWE-Calibrated Three-Layer National Standard Compliance Report Generator (JSON + Markdown + Optional CSV)."""

from __future__ import annotations

import csv
import json
import os
from typing import Any, Dict, List, Optional

from .rule_checker import ViolationRecord


_IMPACT_LABELS = {
    "rwe_critical": "🔴 RWE 核心",
    "etl_mappable": "🟡 ETL 可映射",
    "admin_reference": "⚪ 医院行政参考",
}

_TIER_LABELS = {
    "P0_PATIENT_VETO": "🔴 P0 患者直识一票否决",
    "P1_STAFF_REMEDIATION": "🟠 P1 医护标识整改项",
    "P2_QUASI_ID_NOTICE": "⚪ P2 准标识符与关联一致性提示",
}


def _fmt_pct(v: Any) -> str:
    return "-" if v is None else f"{v:.2f}%"


def write_reports(
    out_dir: str,
    integrity: Dict[str, Any],
    security_gate: Dict[str, Any],
    rule_results: Dict[str, Any],
    llm_review: Dict[str, Any],
    all_violations: List[ViolationRecord],
    export_csv: bool = False,
    rwe_extensions: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    report_obj = {
        "report_type": "rwe_calibrated_national_standard_compliance_report",
        "standards_aligned": [
            "GB/T 39725-2020 (健康医疗数据安全指南)",
            "GB/T 37964-2019 / GB/T 42460-2023 (去标识化与效果评估)",
            "GB/T 36344-2018 (数据质量评价指标六维度)",
            "WS 445-2014 (电子病历基本数据集九大核心子集) & WS/T 364 (临床核心值域)",
            "卫健委《医疗机构诊疗科目名录》（卫医发〔1994〕27号及增补）",
            "互联互通医嘱-报告闭环行标",
            "GB/T 2261.1 / 2261.2 / 3304 / 14396 & ICD-9-CM-3",
            "NMPA 真实世界数据适用性审计通用口径（不含甲方特定入排方案）",
        ],
        "integrity_and_watermark": integrity,
        "layer1_security_veto_gate": security_gate,
        "layer2_and_3_compliance_results": rule_results,
        "national_standard_rwe_extensions": rwe_extensions or {},
        "optional_llm_semantic_review": llm_review,
    }

    json_path = os.path.join(out_dir, "compliance_report.json")
    with open(json_path, "w", encoding="utf-8") as fp:
        json.dump(report_obj, fp, ensure_ascii=False, indent=2)

    md_path = os.path.join(out_dir, "compliance_report.md")
    md_content = _render_markdown(
        integrity, security_gate, rule_results, llm_review, rwe_extensions=rwe_extensions
    )
    with open(md_path, "w", encoding="utf-8") as fp:
        fp.write(md_content)

    outputs = {"json": json_path, "markdown": md_path}
    if export_csv:
        csv_path = os.path.join(out_dir, "violations.csv")
        rule_impacts = {
            r["rule_id"]: r.get("rwe_impact", "rwe_critical")
            for r in rule_results.get("rules", [])
        }
        with open(csv_path, "w", encoding="utf-8-sig", newline="") as fp:
            writer = csv.writer(fp)
            writer.writerow([
                "layer", "rwe_impact_or_tier", "rule_id", "standard_ref", "category", "severity",
                "table_file", "visit_id", "field_name", "observed_value_redacted", "detail",
            ])
            for sf in security_gate.get("all_findings", []):
                writer.writerow([
                    "L1_SECURITY_GATE",
                    sf.get("tier", ""),
                    sf["finding_type"],
                    sf["standard_ref"],
                    "安全与脱敏门禁",
                    "blocking_reject" if sf["blocking"] else "remediation_or_notice",
                    sf["table_file"],
                    sf["visit_id"],
                    sf["field_name"],
                    sf["redacted_evidence"],
                    sf["detail"],
                ])
            for v in all_violations:
                writer.writerow([
                    "L2_L3_COMPLIANCE",
                    rule_impacts.get(v.rule_id, "rwe_critical"),
                    v.rule_id, v.standard_ref, v.category, v.severity,
                    v.table_file, v.visit_id, v.field_name, v.observed_value, v.detail,
                ])
        outputs["violations_csv"] = csv_path
    return outputs


def _render_integrity_section(integrity: Dict[str, Any]) -> List[str]:
    wm = integrity["watermark_verification"]
    lines = [
        "## 零、数据完整性指纹与防篡改校验",
        f"- **评测数据目录**：`{integrity['data_dir']}`（共 {integrity['file_count']} 个 CSV 数据文件）",
        f"- **数据包文件级聚合 SHA-256**：`{integrity['bundle_sha256']}`",
        f"- **水印防篡改接口状态**：`{wm['status']}` — {wm['message']}",
    ]
    details = wm.get("details") or {}
    layers = details.get("layers")
    if isinstance(layers, dict) and layers:
        attr_did = details.get("attributed_delivery_id")
        lines.extend([
            f"- **水印核验插件**：`{wm.get('verifier_name')}`"
            + (f"（归属交付副本：`{attr_did}`）" if attr_did else ""),
            "",
            "| 水印层级 | 核验状态 | 归属编号 | 核验详情 |",
            "| :--- | :--- | :--- | :--- |",
        ])
        layer_titles = {
            "file_xlsx": "文件级（.xlsx 底色+HMAC）",
            "identifier_fingerprint": "标识符指纹（编号辅助匹配）",
            "text_zero_width": "文本级（句末零宽字符）",
        }
        for lk in ("file_xlsx", "identifier_fingerprint", "text_zero_width"):
            lo = layers.get(lk)
            if not lo:
                continue
            lines.append(
                f"| {layer_titles.get(lk, lk)} | `{lo.get('status')}` | "
                f"`{lo.get('attributed_delivery_id') or '-'}` | {lo.get('message', '')} |"
            )
    lines.append("")
    return lines


def _render_security_section(sg: Dict[str, Any]) -> List[str]:
    badge = "🔴 驳回（REJECT）" if sg["decision"] == "REJECT" else "🟢 通过（PASS）"
    id_cons = sg["cross_table_identity_consistency"]
    rel_t = sg["relative_time_preservation"]
    hosp_preview = ", ".join(sg["hospital_quasi_identifiers_detected"][:5])

    lines = [
        "## 一、安全与脱敏分级门禁（GB/T 39725 + GB/T 37964 / 42460）",
        "> **阅读提示**：下方证据中的 `*` 号均由**本报告在展示时主动二次打码**以防泄密；**原始 CSV 文件中对应内容为完全未脱敏明文**。",
        "",
        f"- **门禁裁决**：**{badge}** — {sg['gate_action']}",
        (
            f"- **🔴 P0 患者直接标识符与串号（一票否决硬红线）**：**{sg['p0_patient_veto_count']}** 处"
            + (f"（{'；'.join(sg['blocking_reasons'])}）" if sg["blocking_reasons"] else "（无）")
        ),
        (
            f"- **🟠 P1 医护人员标识未脱敏（按伦理批件限期整改）**：**{sg['p1_staff_remediation_count']}** 处"
            + (f"（{'；'.join(sg['p1_remediation_reasons'])}）" if sg["p1_remediation_reasons"] else "（无）")
        ),
        (
            f"- **⚪ P2 准标识符与关联一致性提示（非拦截）**：**{sg['p2_quasi_id_notice_count']}** 处"
            + (f"（含医疗机构 `{hosp_preview}`）" if hosp_preview else "")
        ),
        f"- **NER 扫描器**：`{sg['ner_scanner']}`",
        (
            f"- **跨表去标识化 `person_id` 一致率**：**{_fmt_pct(id_cons['visit_person_id_consistency_pct'])}** "
            f"({id_cons['visit_person_id_consistent']}/{id_cons['visit_person_id_checked']}；"
            f"17表中含 `person_id` 列 {id_cons['tables_with_person_id']} 张、不含 {id_cons['tables_without_person_id']} 张)"
        ),
        (
            f"- **日期偏移相对时间间隔保留率**：**{_fmt_pct(rel_t['consistency_pct'])}** "
            f"({rel_t['narrative_anchors_consistent']}/{rel_t['narrative_anchors_checked']} 处病历正文相对年限与记录日期吻合)"
        ),
        "",
    ]

    grouped_samples = sg.get("samples_by_tier_and_type") or sg.get("samples_by_type") or {}
    grouped_counts = sg.get("counts_by_tier_and_type") or sg.get("counts_by_type") or {}
    if grouped_samples:
        lines.append("### 安全与脱敏门禁检出明细（原表均为明文，报告二次打码展示）")
        tier_order = {"P0_PATIENT_VETO": 0, "P1_STAFF_REMEDIATION": 1, "P2_QUASI_ID_NOTICE": 2}
        ordered_groups = sorted(
            grouped_samples.items(),
            key=lambda kv: (tier_order.get(kv[1][0].get("tier", "P2_QUASI_ID_NOTICE"), 9), kv[0]),
        )
        for gkey, samples in ordered_groups:
            tier_code = samples[0].get("tier", "")
            ftype = samples[0].get("finding_type", gkey)
            total_c = grouped_counts.get(gkey, len(samples))
            t_lbl = _TIER_LABELS.get(tier_code, "提示")
            lines.append(f"#### [{t_lbl}] `{ftype}`（共 {total_c} 处，展示前 {len(samples)} 条）")
            for s in samples:
                lines.append(
                    f"- `{s['table_file']}` | 就诊号 `{s['visit_id']}` | 字段 `{s['field_name']}` "
                    f"| 二次打码回显 `{s['redacted_evidence']}`：{s['detail']}"
                )
        lines.append("")
    return lines


def _render_rwe_fitness_section(rr: Dict[str, Any]) -> List[str]:
    rwe = rr["rwe_audit_fitness"]
    conc = rwe["source_to_extract_concordance"]
    loop = rwe.get("interop_order_result_loop", {})
    exp = rwe["drug_exposure_calculability"]
    lon = rwe["longitudinal_traceability"]
    proto = rwe["study_protocol_criteria"]

    lines = [
        "## 二、RWE 审计通用适用性核查（NMPA 源数据对账、互联互通闭环与暴露/纵向能力）",
        "| RWE 审计维度 | 核心核查项 | 实测结果 |",
        "| :--- | :--- | :--- |",
        (
            f"| **源数据漏抽对账（手术）** | 病案首页收手术费 → 手术记录表有记录 | "
            f"**{_fmt_pct(conc['surgery_fee_vs_record_pct'])}**（共 {conc['surgery_fee_checked']} 例产生手术费） |"
        ),
        (
            f"| **源数据漏抽对账（检验）** | 出院小结引化验 → 住院检验表有记录 | "
            f"**{_fmt_pct(conc['discharge_lab_vs_table_pct'])}**（共 {conc['discharge_lab_checked']} 例出院提及化验） |"
        ),
        (
            f"| **互联互通检查闭环（行标）** | 门诊检查医嘱开单 → 检查报告回传闭环 | "
            f"**{_fmt_pct(loop.get('exam_visit_loop_rate_pct'))}**"
            f"（{loop.get('exam_visits_closed_loop', 0)}/{loop.get('exam_visits_checked', 0)} 例闭环；"
            f"共开单 {loop.get('exam_orders_raw_total', 0)} 条/去重 {loop.get('exam_orders_unique_total', 0)} 项，"
            f"回传报告 {loop.get('exam_reports_total', 0)} 条） |"
        ),
        (
            f"| **互联互通检验闭环（行标）** | 门诊化验医嘱开单 → 检验报告回传闭环 | "
            f"**{_fmt_pct(loop.get('lab_visit_loop_rate_pct'))}**"
            f"（{loop.get('lab_visits_closed_loop', 0)}/{loop.get('lab_visits_checked', 0)} 例有回传；"
            "项目级 `order_record_id` 外键均缺失） |"
        ),
        (
            f"| **住院临床实体文书完备率** | 同时具备入院/病程/出院三类核心文书 | "
            f"**{_fmt_pct(conc['inpatient_core_doc_entity_coverage_pct'])}**"
            f"（共 {conc['inpatient_entities_checked']} 例住院实体） |"
        ),
        (
            f"| **药物暴露四要素可计算率** | `药名 + 剂量单位 + 频次 + 起止时间/疗程天数` | "
            f"**{_fmt_pct(exp['overall_rate_pct'])}**（{exp['overall_calculable']}/{exp['overall_checked']} 条药品医嘱） |"
        ),
        (
            f"| **纵向随访与门住连通性** | 门住 `person_id` 交集率 / 户均就诊次数 | "
            f"**{_fmt_pct(lon['inpatient_outpatient_linkage_pct'])}** "
            f"({lon['inpatient_outpatient_overlap_persons']}/{lon['unique_total_persons']}) / "
            f"**{lon['avg_visits_per_person']} 次**（{lon['cohort_pattern']}） |"
        ),
        f"| **甲方特定 RWE 方案入排** | 性别/年龄/目标病种等方案细则扩展槽 | `{proto['status']}`（{proto['message']}） |",
        "",
    ]

    if exp.get("by_table"):
        lines.extend([
            "### 药物暴露四要素可计算率（分表）",
            "| 药品医嘱表 | 总医嘱条数 | 四要素可计算条数 | 可计算率 |",
            "| :--- | ---: | ---: | ---: |",
        ])
        for fn, st in exp["by_table"].items():
            lines.append(
                f"| `{fn}` | {st['total_orders']} | {st['calculable_orders']} | "
                f"{_fmt_pct(st['calculability_rate_pct'])} |"
            )
        lines.append("")
    return lines


def _render_gbt36344_section(rr: Dict[str, Any]) -> List[str]:
    lines = [
        "## 三、通用质量底线视图（GB/T 36344-2018 六大维度）",
        "| GB/T 36344 维度 | 核心客观指标与实测结果 |",
        "| :--- | :--- |",
    ]
    for dim in rr["gbt36344_six_dimensions"]:
        metric_str = "；".join(f"{k} **{_fmt_pct(v)}**" for k, v in dim["metrics"].items())
        lines.append(f"| **{dim['dimension']}** | {metric_str} |")
    lines.append("")
    return lines


def _render_medical_coding_section(rr: Dict[str, Any]) -> List[str]:
    req = rr["required_fields_summary"]
    code = rr["dual_mode_code_summary"]
    cc = rr["clinical_coding_summary"]
    lt = rr["lab_triad_completeness"]
    ph = rr["meaningless_placeholders"]

    lines = [
        "## 四、医疗字段与编码规范（WS 445-2014 + 临床编码）",
        "| 检验子项 | 核心指标 | 实测结果 |",
        "| :--- | :--- | :--- |",
        (
            f"| **WS 445 临床必填项** | 非敏感必填完备率 / 隐私脱敏豁免率 | "
            f"**{_fmt_pct(req['overall_clinical_pass_rate_pct'])}** "
            f"({req['overall_clinical_passed']}/{req['overall_clinical_checked']}) / "
            f"**{_fmt_pct(req['overall_sensitive_deidentified_rate_pct'])}** "
            f"({req['overall_sensitive_deidentified_exempt']}/{req['overall_sensitive_checked']}) |"
        ),
        (
            f"| **国标与 WS/T 364 值域（双口径）** | 严格标准代码率 / 语义可映射率（含 WS/T 364 途径/频次/麻醉） | "
            f"**{_fmt_pct(code['overall_strict_code_rate_pct'])}** / "
            f"**{_fmt_pct(code['overall_semantic_mappable_rate_pct'])}** |"
        ),
        (
            f"| **疾病与手术编码** | 住院 ICD-10（`{cc['icd10_validation_mode']}`） / 门诊结构化 ICD / 手术 ICD-9-CM-3 | "
            f"**{_fmt_pct(cc['inpatient_icd10_rate_pct'])}** / "
            f"**{_fmt_pct(cc['outpatient_icd10_coverage_pct'])}** / "
            f"**{_fmt_pct(cc['surgery_icd9_rate_pct'])}** |"
        ),
        (
            f"| **定量检验三要素齐全** | `(数值 + 有效单位 + 数值参考区间)` 联合齐全率 | "
            f"**{_fmt_pct(lt['triad_complete_rate_pct'])}** "
            f"({lt['triad_complete_rows']}/{lt['quantitative_rows_checked']}) |"
        ),
        (
            f"| **无意义占位符占比** | `/、主诉：-、暂无更新、见现病史、其他、null` 等占比 | "
            f"**{_fmt_pct(ph['placeholder_rate_pct'])}** "
            f"({ph['placeholder_hits']}/{ph['clinical_values_checked']}，洁净率 {_fmt_pct(ph['clean_rate_pct'])}) |"
        ),
        "",
        "### 国标与行标（WS 445 / WS/T 364）核心值域双口径明细",
        "| 表名 | 字段 | 依据标准 | 非空数 | 严格代码率 | 语义可映射率 | 无法映射数 | 非严格映射样例 |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |",
    ]
    for f in code["field_details"]:
        ex = ", ".join(f["non_strict_mapping_examples"]) if f["non_strict_mapping_examples"] else "-"
        lines.append(
            f"| `{f['table_file']}` | `{f['field']}` ({f['label']}) | {f['standard_id']} | "
            f"{f['non_empty_count']} | {_fmt_pct(f['strict_code_rate_pct'])} | "
            f"{_fmt_pct(f['semantic_mappable_rate_pct'])} | {f['invalid_count']} | {ex} |"
        )
    lines.append("")
    return lines


def _render_rules_table_section(rr: Dict[str, Any]) -> List[str]:
    impact_order = {"rwe_critical": 0, "etl_mappable": 1, "admin_reference": 2}
    sorted_rules = sorted(
        rr["rules"],
        key=lambda r: (impact_order.get(r.get("rwe_impact", "rwe_critical"), 9), r["rule_id"]),
    )

    lines = [
        "## 五、逐条款规则诊断总表（按 RWE 审计影响分层排序）",
        "| RWE 审计分层 | 规则 ID | 标准条款 | 检查数 | 通过 | 未通过 | 脱敏豁免 | 通过率 |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for rule in sorted_rules:
        imp_lbl = _IMPACT_LABELS.get(rule.get("rwe_impact", "rwe_critical"), "🔴 RWE 核心")
        lines.append(
            f"| {imp_lbl} | `{rule['rule_id']}` | {rule['standard_ref']} | {rule['checked_count']} | "
            f"{rule['passed_count']} | {rule['failed_count']} | {rule['deidentified_exempt_count']} | "
            f"{_fmt_pct(rule['pass_rate_pct'])} |"
        )
    lines.extend(["", "### 违规与提示证据样例（优先展示 🔴 RWE 核心问题）"])

    for rule in sorted_rules:
        samples = rule.get("violation_samples", [])
        if not samples:
            continue
        imp_lbl = _IMPACT_LABELS.get(rule.get("rwe_impact", "rwe_critical"), "🔴 RWE 核心")
        lines.append(
            f"#### [{imp_lbl}] `{rule['rule_id']}` — {rule['title']}"
            f"（共 {rule['violation_total_logged']} 条，展示前 {len(samples)} 条）"
        )
        for s in samples:
            lines.append(
                f"- **[{s['severity']}]** `{s['table_file']}` | 就诊号 `{s['visit_id']}` | "
                f"字段 `{s['field_name']}` | 观测值 `{s['observed_value']}`：{s['detail']}"
            )
        lines.append("")
    return lines


def _render_rwe_extensions_section(ext: Dict[str, Any]) -> List[str]:
    if not ext:
        return []
    lines = [
        "## 六、国标扩展客观度量（非拦截：重标识风险、缺失画像、诊疗科目与资产分类）",
        "> 以下四项均严格依据公开国家/行业标准进行客观统计与展示，**不自设硬否决阈值**。",
        "",
    ]

    reid = ext.get("gbt42460_reid_risk")
    if reid:
        lines.extend([
            "### 6.1 去标识化效果定量评估（GB/T 42460-2023，k-匿名客观分布）",
            f"- **纳入评估独立患者数**：{reid['unique_persons_indexed']} 人",
            f"- **标识度参考**：{reid['identification_level_reference']}",
            "",
            "| 准标识符组合 | 评估人数 | 等价类数 | 最小 k | 中位 k | k=1 唯一个体数（占比） | k<5 个体数（占比） |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for p in reid.get("profiles", []):
            mk = "-" if p["min_k"] is None else str(p["min_k"])
            medk = "-" if p["median_k"] is None else str(p["median_k"])
            lines.append(
                f"| {p['quasi_identifiers']} | {p['evaluated_persons']} | {p['equivalence_classes']} | "
                f"{mk} | {medk} | {p['k1_unique_count']} ({_fmt_pct(p['k1_unique_rate_pct'])}) | "
                f"{p['k_lt5_count']} ({_fmt_pct(p['k_lt5_rate_pct'])}) |"
            )
        lines.append("")

    mp = ext.get("missingness_and_plausibility")
    if mp:
        lines.extend([
            "### 6.2 RWE 字段缺失率画像与绝对逻辑合理性（NMPA RWE / GB/T 36344-2018）",
            "#### 绝对客观逻辑合理性校验",
            "| 校验项 | 依据标准 | 检查数 | 通过 | 异常数 | 通过率 |",
            "| :--- | :--- | ---: | ---: | ---: | ---: |",
        ])
        for chk in mp.get("logical_plausibility_checks", []):
            lines.append(
                f"| {chk['title']} (`{chk['check_id']}`) | {chk['standard_ref']} | "
                f"{chk['checked_count']} | {chk['passed_count']} | {chk['failed_count']} | "
                f"{_fmt_pct(chk['pass_rate_pct'])} |"
            )
        lines.extend([
            "",
            "#### 分表字段缺失率客观画像（不设及格线）",
            "| 表名 | 行数 | 总列数 | 全表单元格缺失率 | 全空列数 | 部分缺失最高字段样例 |",
            "| :--- | ---: | ---: | ---: | ---: | :--- |",
        ])
        for tm in mp.get("missingness_profile_by_table", []):
            top_str = ", ".join(
                f"`{c['column']}`({c['missing_rate_pct']}%)"
                for c in tm["top_partial_missing_columns"][:3]
            ) or "-"
            lines.append(
                f"| `{tm['table_file']}` | {tm['row_count']} | {tm['column_count']} | "
                f"{_fmt_pct(tm['overall_cell_missing_rate_pct'])} | {tm['completely_empty_columns']} | {top_str} |"
            )
        lines.append("")

    dept = ext.get("nhc_department_mapping")
    if dept:
        lines.extend([
            f"### 6.3 科室诊疗科目双口径映射（{dept['standard_ref']}）",
            (
                f"- **总体覆盖**：共检查 **{dept['overall_checked']}** 条非空科室记录 | "
                f"严格科目码率 **{_fmt_pct(dept['overall_strict_code_rate_pct'])}** | "
                f"语义可映射率 **{_fmt_pct(dept['overall_semantic_mappable_rate_pct'])}** | "
                f"未映射（院内自定义） **{dept['overall_unmapped_count']}** 条"
            ),
        ])
        if dept.get("by_table_field"):
            lines.extend([
                "",
                "| 表名 | 字段 | 非空数 | 严格码率 | 语义可映射率 | 未映射数 | 映射样例 |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | :--- |",
            ])
            for row in dept["by_table_field"]:
                ex = ", ".join(row["mapping_examples"]) if row["mapping_examples"] else "-"
                lines.append(
                    f"| `{row['table_file']}` | `{row['field']}` | {row['non_empty_count']} | "
                    f"{_fmt_pct(row['strict_code_rate_pct'])} | {_fmt_pct(row['semantic_mappable_rate_pct'])} | "
                    f"{row['unmapped_count']} | {ex} |"
                )
        lines.append("")

    cls = ext.get("gbt39725_classification_and_manifest")
    if cls:
        lines.extend([
            "### 6.4 数据资产分类清单（GB/T 39725-2020 六大类）与线下合规准入声明",
            f"> {cls['grading_note']}",
            "",
            "| GB/T 39725 横向类别 | 涉及表数 | 累计行数 | 包含数据表 |",
            "| :--- | ---: | ---: | :--- |",
        ])
        for cs_item in cls.get("category_summary", []):
            tlist = ", ".join(f"`{t}`" for t in cs_item["tables"]) if cs_item["tables"] else "-"
            lines.append(
                f"| **{cs_item['category']}** | {cs_item['table_count']} | {cs_item['total_rows']} | {tlist} |"
            )
        man = cls.get("offline_compliance_manifest", {})
        lines.extend([
            "",
            f"#### 线下合规准入声明清单（状态：`{man.get('status')}`）",
            "| 准入核验项 | 状态 | 声明内容 |",
            "| :--- | :--- | :--- |",
        ])
        for item in man.get("items", []):
            val_s = str(item["value"]) if item["value"] is not None else "-"
            lines.append(f"| {item['label']} (`{item['field']}`) | {item['status']} | {val_s} |")
        lines.append("")
    return lines


def _render_llm_section(llm_review: Dict[str, Any], has_extensions: bool) -> List[str]:
    heading = "## 七、可选 LLM《病历书写基本规范》内涵审校" if has_extensions else "## 六、可选 LLM《病历书写基本规范》内涵审校"
    lines = [
        heading,
        f"- **状态**：`{llm_review.get('status')}`",
        f"- **二次脱敏防火墙**：{'已启用' if llm_review.get('firewall_enabled') else '未启用'}",
    ]
    if llm_review.get("message"):
        lines.append(f"- **说明**：{llm_review['message']}")
    if llm_review.get("findings"):
        lines.append(f"- **检出内涵问题数**：{len(llm_review['findings'])}")
        for item in llm_review["findings"]:
            lines.append(
                f"  - 就诊号 `{item.get('visit_id')}` | [{item.get('category')}] ({item.get('standard_ref')})："
                f"{item.get('detail')}（原文：`{item.get('evidence_quote', '')}`）"
            )
    lines.append("")
    return lines


def _render_markdown(
    integrity: Dict[str, Any],
    sg: Dict[str, Any],
    rr: Dict[str, Any],
    llm_review: Dict[str, Any],
    rwe_extensions: Optional[Dict[str, Any]] = None,
) -> str:
    ext = rwe_extensions or {}
    lines: List[str] = [
        "# 医疗数据国家标准符合性与 RWE 审计客观诊断报告",
        "",
        (
            "> **适用口径**：面向真实世界证据（RWE）前置审计，综合对齐 **安全脱敏国标（GB/T 39725 / 37964 / 42460）**、"
            "**通用质量国标（GB/T 36344 六大维度）**、**电子病历与编码标准（WS 445-2014 + WS/T 364 + ICD）** 与 **RWE 通用源数据对账口径**。"
            "规则项按 RWE 审计相关性清晰分层（🔴 RWE 核心 / 🟡 ETL 可映射 / ⚪ 医院行政参考），避免行政噪音淹没真问题。"
        ),
        "",
    ]
    lines.extend(_render_integrity_section(integrity))
    lines.extend(_render_security_section(sg))
    lines.extend(_render_rwe_fitness_section(rr))
    lines.extend(_render_gbt36344_section(rr))
    lines.extend(_render_medical_coding_section(rr))
    lines.extend(_render_rules_table_section(rr))
    lines.extend(_render_rwe_extensions_section(ext))
    lines.extend(_render_llm_section(llm_review, has_extensions=bool(ext)))
    return "\n".join(lines)
