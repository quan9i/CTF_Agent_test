from __future__ import annotations

from typing import List

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import extract_ascii_strings, is_probably_text, list_target_files, safe_read_bytes


class ReverseAgent(Agent):
    name = "ReverseAgent"
    description = "对本地二进制做低风险静态分析：strings、ELF/PE 线索、符号提示。"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        files = list_target_files(ctx.target)
        binary_exts = {".elf", ".exe", ".bin", ".so", ".dll", ""}

        for p in files:
            try:
                data = safe_read_bytes(p, min(ctx.max_file_read_bytes, 512_000))
                is_bin = data.startswith(b"\x7fELF") or data.startswith(b"MZ") or (p.suffix.lower() in binary_exts and not is_probably_text(data))
                if not is_bin:
                    continue

                ss = extract_ascii_strings(data, min_len=5)
                keywords = []
                for s in ss:
                    sl = s.lower()
                    if any(k in sl for k in ["flag", "correct", "wrong", "password", "secret", "input", "congrat", "try again"]):
                        keywords.append(s)
                if keywords:
                    self.add(
                        memory,
                        Finding(
                            self.name,
                            f"{p.name} 逆向字符串线索",
                            "\n".join(f"- {x}" for x in keywords[:100]),
                            0.75,
                            tags=["reverse", "strings"],
                        ),
                        out,
                    )

                rc, so, _ = tools.run(["file", str(p)])
                if rc == 0:
                    self.add(
                        memory,
                        Finding(
                            self.name,
                            f"{p.name} 二进制类型",
                            so.strip(),
                            0.55,
                            tags=["reverse", "filetype"],
                        ),
                        out,
                    )
            except Exception as e:
                if ctx.verbose:
                    self.add(memory, Finding(self.name, f"处理失败：{p}", repr(e), 0.1, tags=["error"]), out)

        if not out:
            self.add(memory, Finding(self.name, "Reverse 初筛无明显结果", "未发现明显二进制逆向线索。", 0.35, tags=["reverse"]), out)
        return out
