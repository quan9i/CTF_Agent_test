from __future__ import annotations

from typing import List

from .base import Agent
from ..llm import LLMClient
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import truncate


class LLMPlannerAgent(Agent):
    name = "LLMPlannerAgent"
    description = "可选：基于已有发现生成下一步解题建议。"

    def __init__(self, llm: LLMClient):
        self.llm = llm

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        if not ctx.use_llm or not self.llm.available():
            self.add(memory, Finding(self.name, "LLM 未启用", "未配置 OPENAI_API_KEY 或未使用 --use-llm。", 0.2, tags=["planner"]), out)
            return out

        findings = memory.list_findings(limit=60)
        compact = "\n".join(
            f"- [{f.agent}] {f.title} conf={f.confidence:.2f} tags={','.join(f.tags)}\n  {truncate(f.detail, 500)}"
            for f in findings
        )
        system = (
            "你是一个 CTF 本地题目分析规划 Agent。"
            "只能针对用户本地提供的 CTF 题目文件提出分析步骤。"
            "不要建议扫描真实公网/内网目标，不要建议账号爆破、钓鱼、持久化、隐蔽绕过。"
            "输出中文，结构化列出最可能方向、证据、下一步本地命令或脚本思路。"
        )
        user = f"目标路径：{ctx.target}\n已有发现：\n{compact}\n请给出下一步解题计划和可能 flag 线索。"
        ans = self.llm.ask(system, user)
        if ans:
            self.add(memory, Finding(self.name, "LLM 解题规划", ans, 0.65, tags=["planner", "llm"]), out)
        return out
