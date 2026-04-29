from __future__ import annotations

import traceback
from typing import List

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except Exception:  # pragma: no cover
    Console = None
    Panel = None
    Table = None

from .agents import Agent, CryptoAgent, FlagHunterAgent, LLMPlannerAgent, ReportAgent
from .memory import MemoryStore
from .models import Context, Finding
from .tools import SafeCommandRunner
from .utils import find_flags_in_text

console = Console() if Console else None


def log(msg: str, style: str | None = None) -> None:
    if console:
        console.print(msg, style=style)
    else:
        print(msg)


class Coordinator:
    def __init__(self, ctx: Context, memory: MemoryStore, agents: List[Agent], tools: SafeCommandRunner):
        self.ctx = ctx
        self.memory = memory
        self.agents = agents
        self.tools = tools

    def run(self, max_rounds: int = 3) -> None:
        ordered = [a for a in self.agents if not isinstance(a, (LLMPlannerAgent, ReportAgent))]
        planners = [a for a in self.agents if isinstance(a, LLMPlannerAgent)]
        reporters = [a for a in self.agents if isinstance(a, ReportAgent)]

        for round_idx in range(max_rounds):
            if round_idx == 0:
                active = ordered
            else:
                active = [a for a in self.agents if isinstance(a, (FlagHunterAgent, CryptoAgent, LLMPlannerAgent))]

            self._print_round_header(round_idx + 1, max_rounds, active)
            for agent in active:
                self._run_agent(agent)

            flags = self._current_flags()
            if flags:
                log(f"\n[+] 已发现候选 flag：{', '.join(flags)}", "bold green")
                break

            if not self.ctx.use_llm and round_idx >= 0:
                break

        for planner in planners:
            if self.ctx.use_llm:
                self._run_agent(planner)

        for reporter in reporters:
            self._run_agent(reporter)

    def _run_agent(self, agent: Agent) -> None:
        log(f"\n[*] Running {agent.name}: {agent.description}", "cyan")
        try:
            findings = agent.run(self.ctx, self.memory, self.tools)
            log(f"[+] {agent.name} done, findings={len(findings)}", "green")
            if self.ctx.verbose:
                for f in findings:
                    log(f"    - {f.title} conf={f.confidence:.2f}")
        except Exception as e:
            tb = traceback.format_exc()
            self.memory.add_finding(Finding(agent.name, "Agent 运行失败", f"{e}\n{tb}", 0.1, tags=["error"]))
            log(f"[-] {agent.name} failed: {e}", "red")

    def _current_flags(self) -> List[str]:
        flags = []
        for f in self.memory.list_findings(limit=200):
            flags.extend(find_flags_in_text(f.detail or "", self.ctx.flag_regex))
            if f.evidence:
                flags.extend(find_flags_in_text(f.evidence, self.ctx.flag_regex))
        return sorted(set(flags))

    def _print_round_header(self, idx: int, total: int, active: List[Agent]) -> None:
        names = ", ".join(a.name for a in active)
        if console and Panel:
            console.print(Panel(f"Round {idx}/{total}\nAgents: {names}", title="Coordinator"))
        else:
            print(f"\n=== Round {idx}/{total}: {names} ===")
