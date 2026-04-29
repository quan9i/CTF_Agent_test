from __future__ import annotations

import time
from collections import defaultdict
from typing import Dict, List

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import find_flags_in_text, truncate


class ReportAgent(Agent):
    name = "ReportAgent"
    description = "汇总所有 Agent 结果，生成报告。"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        findings = memory.list_findings(limit=300)
        flags = []
        for f in findings:
            flags.extend(find_flags_in_text(f.detail or "", ctx.flag_regex))
            if f.evidence:
                flags.extend(find_flags_in_text(f.evidence, ctx.flag_regex))
        flags = sorted(set(flags))

        by_tag: Dict[str, List[Finding]] = defaultdict(list)
        for f in findings:
            for t in f.tags or ["misc"]:
                by_tag[t].append(f)

        lines = []
        lines.append("# Multi-Agent CTF Solver Report")
        lines.append("")
        lines.append(f"- Target: `{ctx.target}`")
        lines.append(f"- Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        lines.append("## Candidate Flags")
        if flags:
            for fl in flags:
                lines.append(f"- `{fl}`")
        else:
            lines.append("- 暂未发现明确 flag。")
        lines.append("")
        lines.append("## Findings by Tag")
        for tag in sorted(by_tag.keys()):
            lines.append(f"- `{tag}`: {len(by_tag[tag])} 条")
        lines.append("")
        lines.append("## Top Findings")
        for f in sorted(findings, key=lambda x: x.confidence, reverse=True)[:50]:
            lines.append(f"### {f.title}")
            lines.append(f"- Agent: `{f.agent}`")
            lines.append(f"- Confidence: `{f.confidence:.2f}`")
            if f.tags:
                lines.append(f"- Tags: `{', '.join(f.tags)}`")
            if f.evidence:
                lines.append(f"- Evidence: `{truncate(f.evidence, 500)}`")
            lines.append("")
            lines.append("```text")
            lines.append(truncate(f.detail, 2500))
            lines.append("```")
            lines.append("")

        report = "\n".join(lines)
        report_path = ctx.workspace / "report.md"
        report_path.write_text(report, encoding="utf-8")
        self.add(memory, Finding(self.name, "报告已生成", str(report_path), 0.9, tags=["report"]), out)
        return out
