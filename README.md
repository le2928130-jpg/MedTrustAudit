# `med-rwe-compliance` · 医疗数据国标/行标符合性检验工具

独立、零第三方依赖（纯 Python 3 标准库）、可作为 **CLI 离线工具** 或 **标准 Agent Skill**（含 `SKILL.md`）直接使用的医疗多表真实世界证据（RWE）合规评测工具包。

> **设计红线**：所有规则严格对齐公开国家/行业标准；仅对法律与国标明文禁止的直接标识符泄漏触发门禁驳回（`REJECT`），对无全国统一硬阈值的维度（如 $k$-匿名、缺失率、科室编码映射、数据资产分类）仅做客观量化展示，绝不自设高于国标的否决线。

## 核心能力

1. **数据完整性锚点与可插拔水印检验接口**
   - 自动计算输入 CSV 逐文件与数据包聚合 `SHA-256` 指纹清单，并通过 `engine.integrity.WatermarkVerifier` 预留防篡改水印插件接口。
2. **Layer 1 安全与脱敏分级门禁（GB/T 39725-2020 + GB/T 37964-2019 / 42460-2023）**
   - 区分 `🔴 P0 患者直识一票否决（REJECT）`、`🟠 P1 医护标识整改项` 与 `⚪ P2 准标识符与关联一致性提示`，校验跨表 `person_id` 一致性与日期偏移相对时间保留，并预留本地 `NERScanner` 扩展口。
3. **Layer 2 通用数据质量底线（GB/T 36344-2018 六大维度）**
   - 规范性、完整性、准确性、一致性（表内重复行、跨表外键孤儿）、时效性（住院就诊窗）、可访问性。
4. **Layer 3 医疗行标与 RWE 通用审计（WS 445-2014 + WS/T 364 + 互联互通闭环 + NMPA RWE）**
   - 覆盖 `WS 445-2014` 九大核心子集映射（第 2/3/4/5/10/12/13/14/15 部分）、隐私脱敏豁免、基础国标与 `WS/T 364` 临床核心值域双口径核查、病案首页费用/天数/年龄/新生儿勾稽、定量检验三要素、无意义占位符、互联互通检查/检验医嘱-报告闭环、源数据漏抽对账（手术费↔手术表、出院化验↔检验表）与药物暴露四要素可计算率。
5. **国标扩展客观度量（严格非拦截、无自造门槛）**
   - `GB/T 42460-2023` 重标识风险定量评估（$k$-匿名分布与标识度参考）；
   - NMPA RWE / `GB/T 36344-2018` 分表字段缺失率客观画像与绝对客观逻辑合理性校验（出生晚于事件、负年龄、超纪年日期、负数费用/剂量）；
   - 卫健委《医疗机构诊疗科目名录》（卫医发〔1994〕27号及增补）科室双口径映射；
   - `GB/T 39725-2020` 六大类数据资产分类清单与可选线下合规准入声明槽（`--compliance-manifest`）。

## 项目结构

```text
.
├── configs/
│   ├── code_systems.json               # 国标/行标双口径值域与诊疗科目字典
│   └── omop_to_ws445.json              # 多表 Schema → WS 445 / GB/T 39725 映射配置
├── examples/
│   └── compliance_manifest.example.json # 线下合规准入声明示例模板
├── scripts/
│   ├── run_eval.py                     # CLI 主入口
│   └── engine/
│       ├── common.py                   # 共享日期/数值解析与脱敏正则工具
│       ├── loader.py                   # 多编码 CSV 加载器
│       ├── integrity.py                # SHA-256 清单与可插拔 WatermarkVerifier 接口
│       ├── security_gate.py            # Layer 1 安全与脱敏分级门禁
│       ├── rule_checker.py             # Layer 2/3 国标/行标/RWE 规则引擎
│       ├── rwe_standards.py            # 4 项国标扩展客观度量模块
│       ├── llm_reviewer.py             # 可选 LLM 病历内涵审校（内置二次脱敏防火墙）
│       └── reporter.py                 # JSON / Markdown / CSV 报告生成器
├── tests/
│   └── test_compliance_pipeline.py     # 零隐私虚拟数据端到端单元测试
├── README.md
└── SKILL.md
```

## 快速开始

需要 **Python 3.9+**，无需安装任何第三方依赖。完整分步教程、全参数说明、Skill 挂载方法与报告解读请见 [QUICKSTART.md](./QUICKSTART.md)。

### 1. 运行国标/行标/RWE 合规审计

```bash
python scripts/run_eval.py --data-dir <待检多表CSV目录> --out-dir outputs/audit_report --export-csv
```

可选附加线下合规准入声明（参考 `examples/compliance_manifest.example.json`）：

```bash
python scripts/run_eval.py --data-dir <待检多表CSV目录> --out-dir outputs/audit_report --compliance-manifest path/to/compliance_manifest.json --export-csv
```

### 2. 其他可选扩展开关
- `--mapping-config <path>`：切换异构医院表字段映射配置（默认 `configs/omop_to_ws445.json`）；
- `--icd10-dict <path>` / `--icd9-dict <path>`：挂载官方国临 2.0 / 医保 2.0 字典，将编码校验从格式正则升级为精确存在性映射；
- `--enable-llm`：开启可选 OpenAI 兼容 LLM《病历书写基本规范》语义内涵审校（内置二次脱敏防火墙，通过 `LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY` 配置）。

### 3. 运行单元测试（纯虚拟数据，零隐私风险）

```bash
python -m unittest discover -s tests -v
```

## 数据安全与开源发布须知

- **严禁将任何真实或未彻底匿名化的医院临床数据、审计报告产物、线下伦理批件号或密钥提交至 Git 仓库**；
- `.gitignore` 已默认排除 `DATA/`、`DATA_DEMO/`、`outputs/`、`*.xlsx`、`*.docx`、`compliance_manifest*.json` 与 `.env`，推送前请务必通过 `git status` 复核待提交文件列表。
