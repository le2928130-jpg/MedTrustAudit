# 快速上手与使用指南（QUICKSTART）

本指南帮助你在 **5 分钟内**完成 `med-rwe-compliance` 的环境验证、命令行审计、Agent Skill 挂载与报告解读。

---

## 一、环境要求与 1 分钟验通

- **Python 版本**：Python 3.9 及以上（纯标准库实现，**无需 `pip install` 任何第三方包**）。
- **操作系统**：Windows / macOS / Linux 均可直接运行。

进入项目根目录后，运行自带的零隐私虚拟数据测试套件，确认环境正常：

```bash
python -m unittest discover -s tests -v
```

看到 `Ran 10 tests ... OK` 即表示环境与核心引擎全部就绪。

---

## 二、准备待检数据

将待审计的医院多表临床数据（`.csv` 文件）放在同一个目录下，例如 `my_clinical_data/`：

- **编码自动识别**：无需手动转码，内置加载器会自动依次尝试 `utf-8-sig`、`utf-8`、`gb18030`、`gbk`。
- **缺表容错**：默认映射配置（[configs/omop_to_ws445.json](./configs/omop_to_ws445.json)）包含 17 张标准临床表；**即使待检目录只包含其中部分表，工具也能正常运行**，缺失的表会自动跳过并记录在清单中。
- **只读原则**：工具全程只读源 CSV 文件，不会对原始临床数据做任何修改。

<details>
<summary>点击查看默认支持的 17 张临床表文件名及 WS 445-2014 对应子集</summary>

| 标准文件名 | 对应 WS 445-2014 子集 | GB/T 39725-2020 分类 |
| :--- | :--- | :--- |
| `病案首页.csv` | WS 445.10 住院病案首页 | 个人属性 / 健康状况 / 医疗应用 / 医疗支付 |
| `住院患者基本信息.csv` | WS 445.10 住院患者基础人口学 | 个人属性 |
| `住院诊断记录.csv` | WS 445.10 住院诊断记录 | 健康状况 / 医疗应用 |
| `门诊患者基本信息.csv` | WS 445.2 门诊患者基础人口学 | 个人属性 |
| `门急诊病历.csv` | WS 445.2 门（急）诊病历 | 健康状况 / 医疗应用 |
| `门诊药品医嘱记录.csv` | WS 445.3 门（急）诊处方 | 医疗应用 |
| `住院检查记录.csv` / `门诊检查记录.csv` | WS 445.4 检查检验记录 | 健康状况 / 医疗应用 |
| `住院检验记录.csv` / `门诊检验记录.csv` | WS 445.4 检查检验记录 | 健康状况 / 医疗应用 |
| `手术记录.csv` | WS 445.5 一般治疗处置记录 | 医疗应用 |
| `入院记录.csv` | WS 445.12 入院记录 | 健康状况 / 医疗应用 |
| `首次病程记录.csv` / `病程记录.csv` | WS 445.13 住院病程记录 | 健康状况 / 医疗应用 |
| `住院药品医嘱.csv` / `门诊非药品医嘱记录.csv` | WS 445.14 住院/非药品医嘱 | 医疗应用 |
| `出院记录.csv` | WS 445.15 出院小结 | 健康状况 / 医疗应用 |

</details>

---

## 三、使用方式一：命令行直接运行（CLI 模式）

### 场景 1：标准离线全量审计（最常用）

```bash
python scripts/run_eval.py --data-dir ./my_clinical_data --out-dir ./outputs/audit_01 --export-csv
```

> 提示：`scripts/run_eval.py` 基于自身文件路径自动查找 `configs/`，因此你也可以在**任意目录**下通过绝对路径直接调用。

### 场景 2：附加线下合规准入声明（伦理/知情同意/Audit Trail）

先复制示例模板 [examples/compliance_manifest.example.json](./examples/compliance_manifest.example.json) 为本地文件（如 `my_manifest.json`）并按实际情况填写，再通过 `--compliance-manifest` 传入：

```bash
python scripts/run_eval.py --data-dir ./my_clinical_data --out-dir ./outputs/audit_02 --compliance-manifest ./my_manifest.json --export-csv
```

> 不传该参数时不会报错或阻断，报告中对应栏位会自动标为 `待线下补充确认（非阻塞）`。

### 场景 3：挂载官方 ICD-10 / ICD-9-CM-3 码表做精确校验

默认模式下诊断与手术编码采用格式正则校验；如果你有官方国临 2.0 / 医保 2.0 码表文件（支持 `.txt` 每行一个编码、`.csv` 第一列为编码，或 `.json` 列表/字典），可直接挂载升级为精确存在性校验：

```bash
python scripts/run_eval.py --data-dir ./my_clinical_data --out-dir ./outputs/audit_03 --icd10-dict ./dicts/icd10_cn2.txt --icd9-dict ./dicts/icd9cm3.txt --export-csv
```

### 场景 4：开启可选 LLM《病历书写基本规范》内涵审校

支持任何 OpenAI 兼容接口（含本地离线部署的 Ollama / vLLM）。**发送前会自动经过二次脱敏防火墙**，剥离身份证、手机号、医院名、医护姓名与工号：

**Linux / macOS (bash)**：
```bash
export LLM_BASE_URL="http://127.0.0.1:11434/v1"
export LLM_MODEL="qwen2.5:14b"
export LLM_API_KEY="ollama"
python scripts/run_eval.py --data-dir ./my_clinical_data --out-dir ./outputs/audit_llm --enable-llm --export-csv
```

**Windows (PowerShell)**：
```powershell
$env:LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:LLM_MODEL = "qwen2.5:14b"
$env:LLM_API_KEY = "ollama"
python scripts/run_eval.py --data-dir ./my_clinical_data --out-dir ./outputs/audit_llm --enable-llm --export-csv
```

### 场景 5：适配其他医院的异构表名/列名

复制 [configs/omop_to_ws445.json](./configs/omop_to_ws445.json)，修改其中的 `file_name` 与各列映射，运行时通过 `--mapping-config` 指定：

```bash
python scripts/run_eval.py --data-dir ./other_hospital_csv --out-dir ./outputs/other_hosp --mapping-config ./my_hospital_mapping.json --export-csv
```

### 场景 6：运行三层隐式水印模拟评测与插件核验（可选参考原型）

> 对齐 `GB/T 45909-2025` 与参考方案三主层（`.xlsx` 说明页底色+HMAC、标识符指纹、句末零宽字符）；**默认不开启，不拦截常规 RWE 合规审计**。

```bash
# 1. 基于任意脱敏 CSV 目录生成模拟双副本（K7M4 / T9Q2）、院内台账，并执行医学无损性与 11 项盲测评测
python scripts/eval_watermark_demo.py --data-dir ./my_clinical_data --out-dir ./outputs/wm_demo

# 2. 在主审计流程中显式挂载模拟水印台账执行三层核验
python scripts/run_eval.py --data-dir ./outputs/wm_demo/delivery_K7M4/csv --out-dir ./outputs/audit_wm --watermark-registry ./outputs/wm_demo/watermark_registry.json
```

### CLI 参数速查表

| 参数 | 必填 | 说明 |
| :--- | :---: | :--- |
| `--data-dir` | 是 | 待检多表 CSV 所在目录 |
| `--out-dir` | 是 | 报告输出目录（不存在时自动创建） |
| `--export-csv` | 否 | 导出全量逐条违规与提示明细 `violations.csv` |
| `--top-n` | 否 | 每条规则在报告中展示的样例上限（默认 `20`） |
| `--mapping-config` | 否 | 自定义 Schema→WS 445 映射 JSON 路径 |
| `--code-systems` | 否 | 自定义国标/行标值域字典 JSON 路径 |
| `--compliance-manifest` | 否 | 线下合规准入声明 JSON（伦理/知情同意/Audit Trail/HGR/出境） |
| `--watermark-registry` | 否 | 可选：模拟水印院内台账 JSON（传入后启用三层隐式水印参考核验插件，默认关闭不阻塞） |
| `--icd10-dict` / `--icd9-dict` | 否 | 外部官方 ICD-10 / ICD-9-CM-3 码表文件 |
| `--enable-llm` | 否 | 开启可选 LLM 病历语义内涵审校 |
| `--llm-base-url` / `--llm-model` / `--llm-api-key` | 否 | LLM 接口参数（也可通过同名环境变量传入） |
| `--study-protocol` | 否 | 预留扩展槽（待接入具体 RWE 研究方案入排条件） |

---

## 四、使用方式二：作为 Agent Skill 挂载

本仓库已内置标准 [SKILL.md](./SKILL.md)，可直接挂载到支持 Agent Skills 的开发环境中，由 AI 助手自动按规范调用脚本并汇报结果。

### 1. 挂载目录位置
将本仓库整个目录复制（或创建符号链接）为 `med-rwe-compliance`：
- **项目级挂载**（仅对当前项目生效）：`<目标项目>/.agents/skills/med-rwe-compliance/`
- **本机全局挂载**（所有项目通用）：`~/.gemini/config/skills/med-rwe-compliance/`（其他 Agent 平台放入对应 `skills/med-rwe-compliance/` 目录即可）

### 2. 对话触发示例
挂载完成后，在任意工作区直接向 Agent 提问即可触发：
- “帮我对 `./hospital_export` 目录下的临床 CSV 数据做一次 RWE 合规与脱敏审计，报告输出到 `./audit_out`。”
- “检查这批多表医疗数据有没有明文隐私泄漏，并计算 GB/T 42460 重标识风险和 WS 445 缺口。”

---

## 五、如何看懂输出报告

运行完成后，`--out-dir` 目录下会生成 2~3 个文件：

| 文件名 | 用途 |
| :--- | :--- |
| `compliance_report.md` | **人工审阅主报告**（支持任意 Markdown 编辑器或 GitHub 预览） |
| `compliance_report.json` | **机读全量结果**（便于接入 CI、看板或二次统计） |
| `violations.csv` | **逐条整改清单**（传入 `--export-csv` 时生成，带 UTF-8 BOM，Excel 双击打开无乱码） |

### 报告解读的 3 条关键原则

1. **先看“一、安全与脱敏分级门禁”的 `PASS / REJECT` 裁决**
   - **`🔴 P0 患者直识一票否决（REJECT）`**：代表检出明文身份证号、手机号、未脱敏敏感字段或跨表 `person_id` 串号，**必须彻底脱敏整改后再进入下游分析**；
   - **`🟠 P1 医护标识整改项`** 与 **`⚪ P2 准标识符与关联一致性提示`**：均不触发驳回，按医院伦理与 ETL 需求处理即可。
2. **区分 RWE 核心问题与 ETL 可映射差异**
   - 在值域与诊疗科目核查中，若**严格代码率较低但语义可映射率很高**（例如填了“男/女”“口服”“儿科门诊”而非数字代码），说明数据本身真实可用，仅需下游 ETL 查表映射，**不代表数据质量不合格**。
3. **正确看待“六、国标扩展客观度量（非拦截）”**
   - `GB/T 42460-2023` 的 $k$-匿名分布、字段缺失率画像、科室映射率与 `GB/T 39725-2020` 表级分类均严格遵循国家标准**只输出客观统计值、不自设硬门槛**，供数据治理与合规审核人员结合具体交付环境做综合判断。

---

## 六、常见问题排查（FAQ）

- **Q1：我的数据里只有病案首页、诊断和检验 3 张表，能跑吗？**
  - 可以。未出现的表会被自动跳过，只会对实际存在的表执行对应规则。
- **Q2：报告里为什么出现“脱敏豁免”？**
  - `WS 445` 要求如“医师签名”“联系电话”等字段在院内病历中必填，但在 RWE 对外交付时必须脱敏（填 `*` 或 `**`）。工具对这类敏感必填项会自动给予**隐私脱敏豁免**，避免出现“脱敏了反而被判必填缺失”的矛盾。
- **Q3：运行 `git push` 上传代码前如何防数据泄露？**
  - `.gitignore` 已默认排除 `DATA/`、`DATA_DEMO/`、`outputs/`、`*.xlsx`、`*.docx`、`*registry*.json` 与本地 `compliance_manifest*.json`。提交前请务必执行 `git status` 检查，确保待提交列表中不包含任何医院原始 CSV、审计产物、水印密钥台账或真实伦理批件文件。
