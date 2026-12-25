# `med-rwe-compliance` · 医疗数据国标/行标符合性检验工具

独立、零第三方依赖（纯 Python 3 标准库）、可作为 **CLI 离线工具** 或 **标准 Agent Skill**（含 `SKILL.md`）直接使用的医疗多表真实世界证据（RWE）合规评测工具包。

> **设计红线**：所有规则严格对齐公开国家/行业标准；仅对法律与国标明文禁止的直接标识符泄漏触发门禁驳回（`REJECT`），对无全国统一硬阈值的维度（如 $k$-匿名、缺失率、科室编码映射、数据资产分类）仅做客观量化展示，绝不自设高于国标的否决线。

## 核心能力

1. **数据完整性锚点与可插拔三层水印检验（GB/T 45909-2025 参考原型）**
   - 自动计算输入 CSV 逐文件与数据包聚合 `SHA-256` 指纹清单，并通过 `engine.integrity.WatermarkVerifier` 预留防篡改水印插件接口；
   - 内置对齐 `GB/T 45909-2025` 的**可选三层隐式水印参考插件与 11 项盲测评测基准**（Excel 说明页底色+HMAC、跨表标识符指纹、句末零宽字符；**默认关闭，仅显式传参时启用，绝不拦截常规 RWE 合规审计**）。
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
│   ├── eval_watermark_demo.py          # 可选：三层隐式水印模拟加印、无损性与 11 项盲测评测 CLI
│   └── engine/
│       ├── common.py                   # 共享日期/数值解析与脱敏正则工具
│       ├── loader.py                   # 多编码 CSV 加载器
│       ├── integrity.py                # SHA-256 清单与可插拔 WatermarkVerifier 接口
│       ├── watermark_demo.py           # 可选：三层隐式水印参考原型（.xlsx 底色+HMAC / ID 指纹 / 零宽字符）
│       ├── security_gate.py            # Layer 1 安全与脱敏分级门禁
│       ├── rule_checker.py             # Layer 2/3 国标/行标/RWE 规则引擎
│       ├── rwe_standards.py            # 4 项国标扩展客观度量模块
│       ├── llm_reviewer.py             # 可选 LLM 病历内涵审校（内置二次脱敏防火墙）
│       └── reporter.py                 # JSON / Markdown / CSV 报告生成器
├── tests/
│   ├── test_compliance_pipeline.py     # 零隐私虚拟数据端到端合规单元测试
│   └── test_watermark_demo.py          # 零隐私三层水印、安全防绕过与盲测回归单元测试
├── QUICKSTART.md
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
- `--watermark-registry <path>`：显式挂载三层隐式水印模拟台账 JSON，在主审计流程中启用防篡改与溯源核验（默认关闭、不阻塞）；
- `--enable-llm`：开启可选 OpenAI 兼容 LLM《病历书写基本规范》语义内涵审校（内置二次脱敏防火墙，通过 `LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY` 配置）。

可选运行三层隐式水印模拟评测基准（基于任意脱敏 CSV 生成模拟双副本、校验医学无损性并跑 11 项盲测矩阵）：

```bash
python scripts/eval_watermark_demo.py --data-dir <脱敏底稿CSV目录> --out-dir outputs/wm_demo
```

### 3. 运行单元测试（纯虚拟数据，零隐私风险）

```bash
python -m unittest discover -s tests -v
```

## 参考标准与规则来源

### 1. 官方标准与监管指导原则查询入口

| 类别 | 核心标准 / 政策文件 | 官方查询入口 |
| :--- | :--- | :--- |
| **NMPA / CDE RWE 监管指导原则** | 《用于产生真实世界证据的真实世界数据指导原则（试行）》（2021）<br>《真实世界证据支持药物研发与审评的指导原则（试行）》（2020）<br>《药物真实世界研究设计与方案框架指导原则（试行）》（2023）<br>《基于疾病登记的真实世界数据应用指导原则（试行）》（2024）<br>《真实世界数据支持药品安全性主动监测的一般原则》（2025） | 国家药监局药审中心（CDE）：https://www.cde.org.cn （指导原则栏目检索「真实世界」）<br>国家药监局（NMPA）：https://www.nmpa.gov.cn |
| **国家标准（GB/T）** | `GB/T 39725-2020` 健康医疗数据安全指南<br>`GB/T 37964-2019` 个人信息去标识化指南<br>`GB/T 42460-2023` 个人信息去标识化效果评估指南<br>`GB/T 45909-2025` 网络安全技术 数字水印技术实现指南（参考原型）<br>`GB/T 36344-2018` 信息技术 数据质量评价指标<br>`GB/T 2261.1-2003` / `2261.2-2003` / `GB/T 3304-1991` 性别/婚姻/民族代码<br>`GB/T 14396` 疾病分类与代码（ICD-10） | 国家标准全文公开系统：https://openstd.samr.gov.cn （直接输入标准号免费在线查看） |
| **卫生行业标准（WS / WS/T）与医院规范** | `WS 445-2014` 电子病历基本数据集（第 1~17 部分）<br>`WS/T 364` 卫生健康信息数据元值域代码（`CV04.50` / `CV05.10` / `CV06.00` / `CV07.10` / `CV09.00`）<br>《住院病案首页数据填写质量规范（暂行）》《病历书写基本规范》<br>《医疗机构诊疗科目名录》（卫医发〔1994〕27号及增补） | 国家卫生健康委员会：https://www.nhc.gov.cn |
| **医保编码标准** | 国家医保疾病诊断（ICD-10 医保 2.0）与手术操作（ICD-9-CM-3 医保 2.0）编码 | 国家医疗保障局：https://www.nhsa.gov.cn （医保信息业务编码标准数据库动态维护） |

### 2. 本项目内部的规则与字典落地位置

- **标准映射与表级分类**：[configs/omop_to_ws445.json](./configs/omop_to_ws445.json)（17 张表对应的 `WS 445-2014` 子集、数据元 `DE` 编号、敏感脱敏豁免列与 `GB/T 39725-2020` 六大类归属）
- **国标/行标值域与诊疗科目字典**：[configs/code_systems.json](./configs/code_systems.json)（15 套 `GB/T` / `WS/T 364` / 《医疗机构诊疗科目名录》双口径码表）
- **安全与脱敏门禁实现**：[scripts/engine/security_gate.py](./scripts/engine/security_gate.py)（Layer 1 P0/P1/P2 分级门禁与跨表标识一致性）
- **国标质量、WS 445 与 RWE 核心审计**：[scripts/engine/rule_checker.py](./scripts/engine/rule_checker.py)（病案首页勾稽、值域/ICD、GB/T 36344 六维、源数据漏抽对账、医嘱闭环、暴露可算性与纵向随访）
- **4 项国标扩展客观度量**：[scripts/engine/rwe_standards.py](./scripts/engine/rwe_standards.py)（`GB/T 42460-2023` $k$-匿名、字段缺失画像与绝对逻辑合理性、诊疗科目映射、`GB/T 39725-2020` 分类与准入声明）
- **可选三层水印参考原型与盲测基准**：[scripts/engine/watermark_demo.py](./scripts/engine/watermark_demo.py) & [scripts/eval_watermark_demo.py](./scripts/eval_watermark_demo.py)（`GB/T 45909-2025` 文件级底色+HMAC、标识符指纹、句末零宽字符与 11 项抗流转衰减盲测）

> 每次运行后，输出目录中的 `compliance_report.md`「五、逐条款规则诊断总表」也会逐条列出每条规则的 `规则 ID`、`标准条款` 与 `RWE 审计分层`。

## 数据安全与开源发布须知

- **严禁将任何真实或未彻底匿名化的医院临床数据、审计报告产物、线下伦理批件号或密钥提交至 Git 仓库**；
- `.gitignore` 已默认排除 `DATA/`、`DATA_DEMO/`、`outputs/`、`*.xlsx`、`*.docx`、`*registry*.json`、`compliance_manifest*.json` 与 `.env`，推送前请务必通过 `git status` 复核待提交文件列表。
