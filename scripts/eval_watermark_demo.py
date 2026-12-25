"""CLI for Three-Layer Simulated Watermark Embedding & Blind Evaluation (Doc Chapter 3).

Usage:
    python scripts/eval_watermark_demo.py --data-dir DATA_DEMO/DATA --out-dir outputs/wm_demo_eval
"""

from __future__ import annotations

import argparse
import json
import os
import sys

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from engine.watermark_demo import (
    render_watermark_eval_markdown,
    run_blind_evaluation_suite,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="医疗数据三层隐式水印模拟加印、医学无损性核验与盲测评测工具（纯标准库，对齐文档第 3 章）"
    )
    parser.add_argument("--data-dir", required=True, help="脱敏底稿 CSV 数据目录（只读，不修改原文件）")
    parser.add_argument("--out-dir", required=True, help="模拟交付副本、台账及评测报告输出目录")
    parser.add_argument("--data-version", default="V03", help="模拟数据版本号（默认 V03）")
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="可选：每张表最大保留行数（默认 None，保留全量行）",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not os.path.isdir(args.data_dir):
        print(f"[ERROR] 数据目录不存在: {args.data_dir}", file=sys.stderr)
        return 1
    if args.max_rows is not None and args.max_rows < 1:
        print(f"[ERROR] --max-rows 必须为 >= 1 的正整数，实际: {args.max_rows}", file=sys.stderr)
        return 1

    report = run_blind_evaluation_suite(
        data_dir=args.data_dir,
        out_dir=args.out_dir,
        data_version=args.data_version,
        max_rows=args.max_rows,
    )

    json_path = os.path.join(args.out_dir, "watermark_eval_report.json")
    with open(json_path, "w", encoding="utf-8") as fp:
        json.dump(report, fp, ensure_ascii=False, indent=2)

    md_path = os.path.join(args.out_dir, "watermark_eval_report.md")
    with open(md_path, "w", encoding="utf-8") as fp:
        fp.write(render_watermark_eval_markdown(report))

    be = report["blind_evaluation"]
    lossless_all = all(v["overall_medical_lossless"] for v in report["medical_losslessness"].values())
    print("=== 医疗数据三层隐式水印模拟评测完成 ===")
    print(f"源数据规模:        {report['table_count']} 张表, {report['total_rows']} 行")
    print(f"可用文本水印段落:  {report['text_slots_available']} 段")
    print(f"医学无损性核验:    {'PASS (100% 无损)' if lossless_all else 'FAIL'}")
    print(
        f"盲测场景通过率:    {be['pass_rate_pct']:.2f}% ({be['passed_cases']}/{be['total_cases']}) | "
        f"错误归属 {be['overall_misattribution_count']} | 阴性误报 {be['overall_negative_false_positive_count']}"
    )
    print(f"模拟院内台账:      {report['registry_path']}")
    print(f"评测报告 [json]:   {json_path}")
    print(f"评测报告 [md]:     {md_path}")
    return 0 if (lossless_all and be["passed_cases"] == be["total_cases"]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
