from __future__ import annotations

from typing import List

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import entropy, extract_ascii_strings, list_target_files, safe_read_bytes, truncate


class ForensicsAgent(Agent):
    name = "ForensicsAgent"
    description = "检查图片/压缩包/元数据/隐藏字符串等取证线索。"

    MAGIC_HINTS = {
        b"\x89PNG\r\n\x1a\n": "PNG image",
        b"\xff\xd8\xff": "JPEG image",
        b"GIF87a": "GIF image",
        b"GIF89a": "GIF image",
        b"PK\x03\x04": "ZIP archive or OOXML",
        b"7z\xbc\xaf\x27\x1c": "7z archive",
        b"Rar!\x1a\x07": "RAR archive",
        b"%PDF": "PDF document",
        b"\x7fELF": "ELF binary",
        b"MZ": "Windows PE executable",
    }

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        files = list_target_files(ctx.target)

        for p in files:
            try:
                data = safe_read_bytes(p, ctx.max_file_read_bytes)
                hints = []
                for magic, name in self.MAGIC_HINTS.items():
                    if data.startswith(magic):
                        hints.append(name)

                strings_found = extract_ascii_strings(data, min_len=6)
                interesting = []
                for s in strings_found:
                    sl = s.lower()
                    if any(x in sl for x in ["flag", "ctf", "password", "passwd", "secret", "key", "hint", "base64"]):
                        interesting.append(s)
                interesting = interesting[:50]

                if hints or interesting:
                    detail_parts = []
                    if hints:
                        detail_parts.append("Magic/type hints: " + ", ".join(hints))
                    if interesting:
                        detail_parts.append("Interesting strings:\n" + "\n".join(f"- {x}" for x in interesting))
                    self.add(
                        memory,
                        Finding(
                            self.name,
                            f"{p.name} 取证线索",
                            "\n".join(detail_parts),
                            0.7 if interesting else 0.55,
                            tags=["forensics", "strings"],
                        ),
                        out,
                    )

                if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".pdf"}:
                    rc, so, _ = tools.run(["exiftool", str(p)])
                    if rc == 0 and so.strip():
                        lines = []
                        for line in so.splitlines():
                            ll = line.lower()
                            if any(x in ll for x in ["comment", "description", "author", "creator", "title", "software", "warning"]):
                                lines.append(line)
                        if lines:
                            self.add(
                                memory,
                                Finding(
                                    self.name,
                                    f"{p.name} 元数据线索",
                                    "\n".join(lines[:80]),
                                    0.65,
                                    tags=["forensics", "metadata"],
                                ),
                                out,
                            )

                if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".bin", ".dat", ".raw"} or entropy(data) > 7.2:
                    rc, so, _ = tools.run(["binwalk", str(p)])
                    if rc == 0 and so.strip() and len(so.splitlines()) > 3:
                        self.add(
                            memory,
                            Finding(
                                self.name,
                                f"{p.name} binwalk 输出",
                                truncate(so, 2000),
                                0.62,
                                tags=["forensics", "binwalk"],
                            ),
                            out,
                        )
            except Exception as e:
                if ctx.verbose:
                    self.add(memory, Finding(self.name, f"处理失败：{p}", repr(e), 0.1, tags=["error"]), out)

        if not out:
            self.add(memory, Finding(self.name, "Forensics 初筛无明显结果", "未发现明显元数据、隐藏字符串或嵌入文件线索。", 0.35, tags=["forensics"]), out)
        return out
