"""CLI entrypoint for Standalone National/Industry Standard Compliance Audit."""

from __future__ import annotations

import argparse
import json
import os
import sys

# Standalone-repo-safe imports: works from inside repo root OR parent directory
_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_SCRIPTS_DIR)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from engine.integrity import build_integrity_report
from engine.llm_reviewer import run_optional_llm_review
from engine.loader import load_mapped_tables
from engine.reporter import write_reports
from engine.rule_checker import ComplianceRuleEngine
from engine.rwe_standards import run_national_rwe_extensions
from engine.security_gate import run_security_and_deid_gate
from engine.watermark_demo import DocDemoWatermarkVerifier


def parse_args() -> argparse.Namespace:
    default_mapping = os.path.join(_REPO_ROOT, "configs", "omop_to_ws445.json")
    default_codes = os.path.join(_REPO_ROOT, "configs", "code_systems.json")

    parser = argparse.ArgumentParser(
        description="医疗数据国家/行业标准符合性检验工具（纯标准库，RWE 审计口径）"
    )
    parser.add_argument("--data-dir", required=True, help="待检多表 CSV 数据目录路径")
    parser.add_argument("--out-dir", required=True, help="诊断报告输出目录")
    parser.add_argument("--mapping-config", default=default_mapping, help="Schema→WS 445/364 映射配置文件路径")
    parser.add_argument("--code-systems", default=default_codes, help="国标/行标双口径值域字典文件路径")
    parser.add_argument("--icd10-dict", default=None, help="可选：外部官方国临/医保 ICD-10 码表文件（TXT/CSV/JSON）")
    parser.add_argument("--icd9-dict", default=None, help="可选：外部官方国临/医保 ICD-9-CM-3 手术码表文件（TXT/CSV/JSON）")
    parser.add_argument("--study-protocol", default=None, help="预留：甲方特定 RWE 方案入排条件配置文件")
    parser.add_argument("--compliance-manifest", default=None, help="可选：线下合规准入声明 JSON（伦理批件、知情同意/豁免、Audit Trail、HGR/出境声明；未传时不阻塞）")
    parser.add_argument("--watermark-registry", default=None, help="可选：模拟水印院内台账 JSON（传入后启用三层隐式水印参考核验插件；默认不启用、不阻塞）")

    parser.add_argument("--top-n", type=int, default=20, help="每条规则在报告中保留的违规样例上限（默认 20）")
    parser.add_argument("--export-csv", action="store_true", help="同时导出全量逐条违规明细 violations.csv")
    parser.add_argument("--enable-llm", action="store_true", help="开启可选 LLM《病历书写基本规范》语义内涵审校")
    parser.add_argument("--llm-base-url", default=None, help="OpenAI 兼容接口地址（或设置环境变量 LLM_BASE_URL）")
    parser.add_argument("--llm-model", default=None, help="审校模型名称（或设置环境变量 LLM_MODEL）")
    parser.add_argument("--llm-api-key", default=None, help="API Key（或设置环境变量 LLM_API_KEY）")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not os.path.isdir(args.data_dir):
        print(f"[ERROR] 数据目录不存在: {args.data_dir}", file=sys.stderr)
        return 1

    if args.study_protocol:
        print(
            f"[INFO] 收到 --study-protocol={args.study_protocol}；"
            "该参数当前为预留扩展槽，待具体研究方案入排规则接入后自动生效。",
            file=sys.stderr,
        )

    with open(args.mapping_config, "r", encoding="utf-8") as fp:
        mapping_cfg = json.load(fp)
    with open(args.code_systems, "r", encoding="utf-8") as fp:
        code_systems = json.load(fp)

    wm_verifier = None
    if args.watermark_registry:
        if not os.path.isfile(args.watermark_registry):
            print(f"[ERROR] 水印台账文件不存在: {args.watermark_registry}", file=sys.stderr)
            return 1
        try:
            wm_verifier = DocDemoWatermarkVerifier(args.watermark_registry)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"[ERROR] 无法加载水印台账文件: {exc}", file=sys.stderr)
            return 1
    integrity = build_integrity_report(args.data_dir, watermark_verifier=wm_verifier)
    tables = load_mapped_tables(args.data_dir, mapping_cfg)

    # Layer 1: Security & De-identification Veto Gate
    security_gate = run_security_and_deid_gate(
        tables=tables,
        mapping_cfg=mapping_cfg,
        top_n=args.top_n,
    )

    # Layer 2 & 3: GB/T 36344 + WS 445 + WS 364 + Interop Closed-Loop + RWE Fitness
    engine = ComplianceRuleEngine(
        tables=tables,
        mapping_cfg=mapping_cfg,
        code_systems=code_systems,
        top_n=args.top_n,
        icd10_dict_path=args.icd10_dict,
        icd9_dict_path=args.icd9_dict,
    )
    rule_results = engine.run_all(security_gate=security_gate)

    # National-standard objective RWE extensions (strictly non-blocking, no fabricated thresholds)
    rwe_extensions = run_national_rwe_extensions(
        tables=tables,
        mapping_cfg=mapping_cfg,
        code_systems=code_systems,
        security_gate=security_gate,
        compliance_manifest_path=args.compliance_manifest,
        top_n=args.top_n,
    )

    llm_review = run_optional_llm_review(
        tables=tables,
        enabled=args.enable_llm,
        base_url=args.llm_base_url,
        api_key=args.llm_api_key,
        model=args.llm_model,
    )

    outputs = write_reports(
        out_dir=args.out_dir,
        integrity=integrity,
        security_gate=security_gate,
        rule_results=rule_results,
        llm_review=llm_review,
        all_violations=engine.all_violations,
        export_csv=args.export_csv,
        rwe_extensions=rwe_extensions,
    )

    wm = integrity["watermark_verification"]
    print("=== RWE 审计口径·国家/行业标准符合性检验完成 ===")
    print(f"数据包聚合 SHA-256:  {integrity['bundle_sha256']}")
    print(f"水印校验接口状态:    {wm['status']} ({wm['verifier_name']})")
    print(
        f"安全脱敏门禁裁决:    {security_gate['decision']} "
        f"(P0患者直识硬拦截 {security_gate['p0_patient_veto_count']} 处, "
        f"P1医护整改 {security_gate['p1_staff_remediation_count']} 处, "
        f"P2准标识符提示 {security_gate['p2_quasi_id_notice_count']} 处)"
    )
    rwe = rule_results["rwe_audit_fitness"]
    conc = rwe["source_to_extract_concordance"]
    loop = rwe.get("interop_order_result_loop", {})
    exp = rwe["drug_exposure_calculability"]
    print(
        f"RWE 源数据对账:      手术费↔手术表 {conc['surgery_fee_vs_record_pct']}% | "
        f"出院化验↔检验表 {conc['discharge_lab_vs_table_pct']}% | "
        f"门诊检查闭环 {loop.get('exam_visit_loop_rate_pct')}% | "
        f"住院三文书齐备 {conc['inpatient_core_doc_entity_coverage_pct']}%"
    )
    print(f"RWE 药物暴露可算率:  {exp['overall_rate_pct']}% ({exp['overall_calculable']}/{exp['overall_checked']})")
    reid = rwe_extensions["gbt42460_reid_risk"]
    dept = rwe_extensions["nhc_department_mapping"]
    p0_ym = reid["profiles"][0] if reid.get("profiles") else {}
    print(
        f"GB/T 42460 重标识:   样本 {reid['unique_persons_indexed']} 人 | "
        f"性别+出生年月 min_k={p0_ym.get('min_k')}, k=1占比 {p0_ym.get('k1_unique_rate_pct')}%"
    )
    print(
        f"诊疗科目科室映射:    严格码率 {dept['overall_strict_code_rate_pct']}% | "
        f"语义可映射率 {dept['overall_semantic_mappable_rate_pct']}% (共 {dept['overall_checked']} 条)"
    )
    for k, p in outputs.items():
        print(f"输出产物 [{k}]: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
