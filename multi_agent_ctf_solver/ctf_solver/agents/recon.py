from __future__ import annotations

from typing import List

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import entropy, list_target_files, safe_read_bytes, sha256_file


class ReconAgent(Agent):
    name = "ReconAgent"
    description = "枚举题目文件、识别文件类型、大小、hash、熵。"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        files = list_target_files(ctx.target)
        if not files:
            self.add(memory, Finding(self.name, "目标为空", f"未找到文件：{ctx.target}", 0.2, tags=["recon"]), out)
            return out

        summary_lines = []
        for p in files[:300]:
            try:
                stat = p.stat()
                data = safe_read_bytes(p, min(ctx.max_file_read_bytes, 256_000))
                e = entropy(data)
                digest = sha256_file(p)[:16]
                rel = p.relative_to(ctx.target) if ctx.target.is_dir() else p.name
                file_desc = ""
                rc, so, _ = tools.run(["file", "-b", str(p)])
                if rc == 0:
                    file_desc = so.strip()
                summary_lines.append(
                    f"- {rel} | {stat.st_size} bytes | entropy={e:.2f} | sha256[:16]={digest} | {file_desc}"
                )
                if e > 7.5 and stat.st_size > 64:
                    self.add(
                        memory,
                        Finding(
                            self.name,
                            "高熵文件",
                            f"{p} 熵值 {e:.2f}，可能是压缩、加密或随机数据。",
                            0.55,
                            evidence=file_desc,
                            tags=["recon", "entropy"],
                        ),
                        out,
                    )
            except Exception as e:
                summary_lines.append(f"- {p} | error: {e}")

        self.add(
            memory,
            Finding(self.name, "文件枚举结果", "\n".join(summary_lines), 0.8, tags=["recon", "files"]),
            out,
        )
        return out
