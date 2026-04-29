# 多 Agent 协同的 CTF 解题与安全训练系统

这是一个面向**本地 CTF 题目文件**的多 Agent 协同分析框架。系统通过多个专职 Agent 对题目目录进行枚举、编码/加密初筛、取证线索提取、二进制静态分析、Web 源码审计、候选 flag 搜索与报告生成，适合作为课程项目、竞赛训练辅助工具或安全教学实验平台。

> 适用边界：本项目只分析你本地提供的 CTF 题目文件、源码和附件；不包含公网扫描、真实目标攻击、账号爆破、隐蔽持久化或绕过检测等功能。

---

## 一、项目亮点

- **多 Agent 协同**：Recon、FlagHunter、Crypto、Forensics、Reverse、WebText、Planner、Report 多角色分工。
- **本地安全沙箱**：只对本地题目文件进行静态分析，命令执行采用 allowlist 限制。
- **自动证据链记录**：所有 Agent 发现写入 SQLite，便于复盘和报告生成。
- **自动生成解题报告**：输出 `report.md`，包含候选 flag、Top Findings、证据片段和置信度。
- **可选 LLM Planner**：配置 `OPENAI_API_KEY` 后，可以让 Planner Agent 根据已有发现给出下一步推理路径。
- **易扩展**：可以继续添加 `PwnAgent`、`Z3Agent`、`PcapAgent`、`StegoAgent`、`DockerSandboxAgent`。

---

## 二、目录结构

```text
multi_agent_ctf_solver/
├── README.md
├── requirements.txt
├── pyproject.toml
├── run_solver.py
├── ctf_solver/
│   ├── __init__.py
│   ├── cli.py
│   ├── coordinator.py
│   ├── llm.py
│   ├── memory.py
│   ├── models.py
│   ├── tools.py
│   ├── utils.py
│   └── agents/
│       ├── __init__.py
│       ├── base.py
│       ├── crypto.py
│       ├── flag_hunter.py
│       ├── forensics.py
│       ├── planner.py
│       ├── recon.py
│       ├── report.py
│       ├── reverse.py
│       └── webtext.py
├── examples/
│   └── challenge/
│       ├── cipher.txt
│       ├── note.txt
│       └── web_app.py
└── tests/
    └── test_utils.py
```

---

## 三、安装

建议 Python 版本：`Python 3.10+`

```bash
cd multi_agent_ctf_solver
pip install -r requirements.txt
```

如果你只想使用基础功能，不接入大模型：

```bash
pip install rich
```

---

## 四、快速运行

运行示例题目：

```bash
python run_solver.py --target examples/challenge --verbose
```

或者使用模块方式运行：

```bash
python -m ctf_solver.cli --target examples/challenge --verbose
```

运行你自己的题目目录：

```bash
python run_solver.py --target /path/to/challenge
```

运行单个文件：

```bash
python run_solver.py --target ./cipher.txt
```

自定义 flag 格式：

```bash
python run_solver.py --target ./challenge --flag-format "BUUCTF\\{[^}]+\\}"
```

---

## 五、启用 LLM Planner Agent

可选启用。未启用时，系统仍然可以使用规则 Agent 完成本地分析。

```bash
export OPENAI_API_KEY="你的 API Key"
python run_solver.py --target examples/challenge --use-llm --model gpt-4.1-mini
```

Windows PowerShell：

```powershell
$env:OPENAI_API_KEY="你的 API Key"
python run_solver.py --target examples/challenge --use-llm --model gpt-4.1-mini
```

---

## 六、输出文件

系统会在目标目录旁或目标目录内生成 `.ctf_solver/`：

```text
.ctf_solver/
├── memory.sqlite3
└── report.md
```

其中：

- `memory.sqlite3`：保存所有 Agent 发现、置信度、标签、证据。
- `report.md`：自动生成的 CTF 分析报告。

---

## 七、Agent 说明

| Agent | 作用 |
|---|---|
| ReconAgent | 枚举文件、识别文件类型、计算熵值、hash |
| FlagHunterAgent | 直接搜索 flag、strings、基础解码后搜索 flag |
| CryptoAgent | 尝试 base64、hex、binary、ROT/Caesar、单字节 XOR |
| ForensicsAgent | 提取元数据、隐藏字符串、binwalk/exiftool 线索 |
| ReverseAgent | 本地二进制静态 strings 分析 |
| WebTextAgent | 本地 Web 源码审计：secret、debug、SSTI、eval、SQL 拼接等 |
| LLMPlannerAgent | 可选：根据已有发现规划下一步解题路径 |
| ReportAgent | 汇总结果，生成 Markdown 报告 |

---

## 八、扩展一个新 Agent

在 `ctf_solver/agents/` 下新建文件，例如 `z3_agent.py`：

```python
from .base import Agent
from ..models import Finding, Context
from ..memory import MemoryStore
from ..tools import SafeCommandRunner

class Z3Agent(Agent):
    name = "Z3Agent"
    description = "使用约束求解辅助分析简单逆向题。"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner):
        out = []
        self.add(memory, Finding(self.name, "Z3Agent 已启动", "这里写你的分析逻辑。", 0.5, tags=["z3"]), out)
        return out
```

然后在 `ctf_solver/cli.py` 的 agents 列表里加入：

```python
Z3Agent(),
```

---

## 九、项目成果描述模板

可以用于填写项目申报或比赛材料：

> 我构建了一个面向 CTF 与安全训练场景的多 Agent 协同解题系统。它针对 CTF 题目跨领域、人工分析耗时长、解题过程难复盘的问题，将解题流程拆分为 Recon Agent、Crypto Agent、Forensics Agent、Reverse Agent、Web Source Agent、Planner Agent 和 Report Agent。系统首先自动枚举题目文件、识别文件类型、提取字符串、检测编码和加密特征；随后由不同 Agent 分别负责密码学、取证、逆向、Web 源码审计等方向的分析；最后由 Planner Agent 综合各 Agent 的发现，生成下一步推理路径，并由 Report Agent 输出候选 flag、证据链和完整解题报告。
>
> 目前该系统已支持本地 CTF 题目目录的一键分析，能够自动发现常见 flag、base64/hex/binary 编码、ROT/Caesar、单字节 XOR、图片元数据、隐藏字符串、Web 源码中的 secret/debug/SSTI/eval 等线索。相比手工逐个工具排查，它显著减少了低价值重复操作，使解题过程从“人凭经验试工具”转变为“Agent 自动分工、汇总证据、人负责最终判断”。后续计划加入 Pwn Agent、Z3 约束求解 Agent、PCAP 流量分析 Agent 和 Docker 沙箱验证模块，用于提升 CTF 训练效率和安全教学自动化水平。

---

## 十、合规说明

本项目面向合法 CTF、安全教学和本地题目分析场景。请勿将其用于未授权系统测试、真实目标攻击、账号爆破、绕过检测或其他违法用途。
