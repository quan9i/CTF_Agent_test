from __future__ import annotations

import re
from typing import List

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import decode_text_lossy, is_probably_text, list_target_files, safe_read_bytes


class WebTextAgent(Agent):
    name = "WebTextAgent"
    description = "分析本地 Web 题源码：配置、硬编码 secret、路由、模板注入线索。"

    SOURCE_EXTS = {
        ".py", ".js", ".ts", ".php", ".java", ".go", ".rb", ".html", ".htm", ".css",
        ".json", ".yaml", ".yml", ".xml", ".env", ".ini", ".conf", ".toml", ".sql",
    }

    SUSPICIOUS_PATTERNS = [
        ("hardcoded_secret", r"(?i)(secret|token|api[_-]?key|password|passwd|jwt|private[_-]?key)\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
        ("debug_enabled", r"(?i)(debug\s*=\s*true|app\.debug\s*=\s*true)"),
        ("sql_concat", r"(?i)(select|insert|update|delete).{0,80}(\+|%|format\(|f['\"])"),
        ("ssti_hint", r"\{\{.*\}\}|\{%.*%\}"),
        ("dangerous_eval", r"(?i)\b(eval|exec|system|popen|subprocess|shell_exec|passthru)\s*\("),
        ("path_traversal", r"(?i)(open|readfile|send_file|File\().{0,120}(request|param|args|GET|POST)"),
    ]

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        files = [p for p in list_target_files(ctx.target) if p.suffix.lower() in self.SOURCE_EXTS or p.name.startswith(".env")]
        for p in files:
            try:
                data = safe_read_bytes(p, min(ctx.max_file_read_bytes, 500_000))
                if not is_probably_text(data):
                    continue
                text = decode_text_lossy(data)
                hits = []
                for label, pat in self.SUSPICIOUS_PATTERNS:
                    for m in re.finditer(pat, text):
                        line_no = text[:m.start()].count("\n") + 1
                        snippet = text[m.start():m.end()].replace("\n", " ")
                        hits.append(f"[{label}] line {line_no}: {snippet[:240]}")
                if hits:
                    self.add(
                        memory,
                        Finding(
                            self.name,
                            f"{p.name} Web 源码线索",
                            "\n".join(hits[:80]),
                            0.72,
                            tags=["web", "source", "static"],
                        ),
                        out,
                    )
            except Exception as e:
                if ctx.verbose:
                    self.add(memory, Finding(self.name, f"处理失败：{p}", repr(e), 0.1, tags=["error"]), out)

        if not out:
            self.add(memory, Finding(self.name, "Web 源码初筛无明显结果", "未发现明显 hardcoded secret/debug/SSTI/eval/SQL 拼接线索。", 0.35, tags=["web"]), out)
        return out
