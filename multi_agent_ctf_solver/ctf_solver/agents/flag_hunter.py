from __future__ import annotations

from typing import List, Tuple

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import (
    decode_text_lossy,
    extract_ascii_strings,
    find_flags_in_text,
    is_probably_text,
    list_target_files,
    safe_read_bytes,
    try_base64_decode,
    try_binary_decode,
    try_hex_decode,
)


class FlagHunterAgent(Agent):
    name = "FlagHunterAgent"
    description = "在文本、strings、常见编码结果中查找 flag。"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        files = list_target_files(ctx.target)
        all_hits: List[Tuple[str, str]] = []

        for p in files:
            try:
                data = safe_read_bytes(p, ctx.max_file_read_bytes)
                candidates: List[str] = []

                text = decode_text_lossy(data)
                candidates += find_flags_in_text(text, ctx.flag_regex)

                for s in extract_ascii_strings(data):
                    candidates += find_flags_in_text(s, ctx.flag_regex)

                if is_probably_text(data):
                    raw_text = decode_text_lossy(data).strip()
                    for decoded in [try_base64_decode(raw_text), try_hex_decode(raw_text), try_binary_decode(raw_text)]:
                        if decoded:
                            candidates += find_flags_in_text(decode_text_lossy(decoded), ctx.flag_regex)

                for c in sorted(set(candidates)):
                    all_hits.append((str(p), c))
            except Exception:
                continue

        if all_hits:
            detail = "\n".join(f"{path}: {flag}" for path, flag in all_hits)
            self.add(memory, Finding(self.name, "发现疑似 flag", detail, 0.98, tags=["flag", "hit"]), out)
        else:
            self.add(memory, Finding(self.name, "未直接发现 flag", "直接搜索、strings、基础编码解码均未命中。", 0.45, tags=["flag"]), out)
        return out
