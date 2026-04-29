from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Sequence

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except Exception:  # pragma: no cover
    Console = None
    Panel = None
    Table = None

from .agents import (
    CryptoAgent,
    FlagHunterAgent,
    ForensicsAgent,
    LLMPlannerAgent,
    ReconAgent,
    ReportAgent,
    ReverseAgent,
    WebTextAgent,
)
from .coordinator import Coordinator, log
from .llm import LLMClient
from .memory import MemoryStore
from .models import Context
from .tools import SafeCommandRunner
from .utils import find_flags_in_text

console = Console() if Console else None


def build_context(args: argparse.Namespace) -> Context:
    target = Path(args.target).expanduser().resolve()
    workspace = Path(args.workspace).expanduser().resolve() if args.workspace else (target if target.is_dir() else target.parent) / ".ctf_solver"
    workspace.mkdir(parents=True, exist_ok=True)
    try:
        flag_regex = re.compile(args.flag_format)
    except re.error as e:
        raise SystemExit(f"Invalid --flag-format regex: {e}")
    return Context(
        target=target,
        flag_regex=flag_regex,
        workspace=workspace,
        verbose=args.verbose,
        use_llm=args.use_llm,
        model=args.model,
        max_file_read_bytes=args.max_file_read_bytes,
    )


def print_summary(ctx: Context, memory: MemoryStore) -> None:
    findings = memory.list_findings(limit=100)
    flags = []
    for f in findings:
        flags.extend(find_flags_in_text(f.detail or "", ctx.flag_regex))
        if f.evidence:
            flags.extend(find_flags_in_text(f.evidence, ctx.flag_regex))
    flags = sorted(set(flags))

    if console and Table:
        table = Table(title="Top Findings")
        table.add_column("Confidence", justify="right")
        table.add_column("Agent")
        table.add_column("Title")
        table.add_column("Tags")
        for f in sorted(findings, key=lambda x: x.confidence, reverse=True)[:12]:
            table.add_row(f"{f.confidence:.2f}", f.agent, f.title, ",".join(f.tags))
        console.print(table)
        if flags:
            console.print(Panel("\n".join(flags), title="Candidate Flags", style="green"))
        else:
            console.print(Panel("暂未发现明确 flag。请查看 report.md 的 Top Findings 和 LLM 建议。", title="Candidate Flags"))
    else:
        print("\nTop Findings:")
        for f in sorted(findings, key=lambda x: x.confidence, reverse=True)[:12]:
            print(f"- {f.confidence:.2f} [{f.agent}] {f.title} tags={','.join(f.tags)}")
        print("\nCandidate Flags:")
        for fl in flags or ["暂未发现明确 flag"]:
            print(f"- {fl}")

    log(f"\n报告路径：{ctx.workspace / 'report.md'}", "bold")
    log(f"数据库路径：{ctx.workspace / 'memory.sqlite3'}", "bold")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Multi-Agent CTF Solver for local challenge files",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--target", required=True, help="题目文件或题目目录路径")
    parser.add_argument("--workspace", default=None, help="输出目录，默认在 target 旁创建 .ctf_solver")
    parser.add_argument("--flag-format", default=r"flag\{[^}\r\n]{1,120}\}", help="flag 正则表达式")
    parser.add_argument("--max-rounds", type=int, default=2, help="最大协作轮数")
    parser.add_argument("--max-file-read-bytes", type=int, default=2_000_000, help="单文件最大读取字节数")
    parser.add_argument("--use-llm", action="store_true", help="启用 LLM Planner Agent，需要 OPENAI_API_KEY")
    parser.add_argument("--model", default="gpt-4.1-mini", help="LLM 模型名")
    parser.add_argument("--verbose", action="store_true", help="输出更多运行细节")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    ctx = build_context(args)

    if not ctx.target.exists():
        log(f"目标不存在：{ctx.target}", "red")
        return 2

    memory = MemoryStore(ctx.workspace / "memory.sqlite3")
    tools = SafeCommandRunner(cwd=ctx.target if ctx.target.is_dir() else ctx.target.parent)
    llm = LLMClient(model=ctx.model)

    agents = [
        ReconAgent(),
        FlagHunterAgent(),
        CryptoAgent(),
        ForensicsAgent(),
        ReverseAgent(),
        WebTextAgent(),
        LLMPlannerAgent(llm),
        ReportAgent(),
    ]

    if ctx.use_llm and not llm.available():
        log("[!] --use-llm 已开启，但未检测到可用 OpenAI SDK 或 OPENAI_API_KEY；将跳过 LLM Planner。", "yellow")

    try:
        coord = Coordinator(ctx, memory, agents, tools)
        coord.run(max_rounds=max(1, args.max_rounds))
        print_summary(ctx, memory)
    finally:
        memory.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
