from __future__ import annotations

from typing import List

from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner


class Agent:
    name = "base"
    description = "base agent"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        raise NotImplementedError

    def add(self, memory: MemoryStore, finding: Finding, out: List[Finding]) -> None:
        memory.add_finding(finding)
        out.append(finding)
