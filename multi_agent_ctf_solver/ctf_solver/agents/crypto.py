from __future__ import annotations

from typing import List, Tuple

from .base import Agent
from ..memory import MemoryStore
from ..models import Context, Finding
from ..tools import SafeCommandRunner
from ..utils import (
    decode_text_lossy,
    english_score,
    find_flags_in_text,
    is_probably_text,
    list_target_files,
    rot_n,
    safe_read_bytes,
    truncate,
    try_base64_decode,
    try_binary_decode,
    try_hex_decode,
    xor_single_byte,
)


class CryptoAgent(Agent):
    name = "CryptoAgent"
    description = "尝试常见编码、凯撒、ROT、单字节 XOR 等低成本密码分析。"

    def run(self, ctx: Context, memory: MemoryStore, tools: SafeCommandRunner) -> List[Finding]:
        out: List[Finding] = []
        files = list_target_files(ctx.target)

        for p in files:
            try:
                data = safe_read_bytes(p, ctx.max_file_read_bytes)
                text = decode_text_lossy(data).strip()
                if len(text) > 200_000:
                    text = text[:200_000]
                if not text:
                    continue

                decoders = [
                    ("base64", try_base64_decode),
                    ("hex", try_hex_decode),
                    ("binary", try_binary_decode),
                ]
                for name, fn in decoders:
                    decoded = fn(text)
                    if decoded:
                        dt = decode_text_lossy(decoded)
                        flags = find_flags_in_text(dt, ctx.flag_regex)
                        conf = 0.9 if flags else min(0.75, max(0.35, english_score(dt)))
                        if flags or english_score(dt) > 0.55:
                            self.add(
                                memory,
                                Finding(
                                    self.name,
                                    f"{p.name} 可被 {name} 解码",
                                    truncate(dt, 1600),
                                    conf,
                                    evidence=f"decoder={name}, flags={flags}",
                                    tags=["crypto", "encoding", name],
                                ),
                                out,
                            )

                if is_probably_text(data) and 4 <= len(text) <= 50_000:
                    best_rot: Tuple[int, float, str] = (0, 0.0, "")
                    for n in range(1, 26):
                        rt = rot_n(text, n)
                        sc = english_score(rt)
                        if find_flags_in_text(rt, ctx.flag_regex):
                            sc += 1.0
                        if sc > best_rot[1]:
                            best_rot = (n, sc, rt)
                    rot_flags = find_flags_in_text(best_rot[2], ctx.flag_regex)
                    rot_text = best_rot[2].lower()
                    rot_has_keywords = any(x in rot_text for x in ["flag", "ctf", "password", "secret", "congrat", "correct"])
                    if rot_flags or (best_rot[1] > 0.74 and rot_has_keywords):
                        self.add(
                            memory,
                            Finding(
                                self.name,
                                f"{p.name} 疑似 ROT/Caesar",
                                truncate(best_rot[2], 1600),
                                min(0.95, best_rot[1]),
                                evidence=f"rot={best_rot[0]}, score={best_rot[1]:.3f}, flags={rot_flags}",
                                tags=["crypto", "caesar", "rot"],
                            ),
                            out,
                        )

                if 4 <= len(data) <= 200_000:
                    best: Tuple[int, float, str] = (0, 0.0, "")
                    for k in range(1, 256):
                        xd = xor_single_byte(data, k)
                        xt = decode_text_lossy(xd)
                        sc = english_score(xt)
                        if find_flags_in_text(xt, ctx.flag_regex):
                            sc += 1.0
                        if sc > best[1]:
                            best = (k, sc, xt)
                    xor_flags = find_flags_in_text(best[2], ctx.flag_regex)
                    xor_text = best[2].lower()
                    xor_has_keywords = any(x in xor_text for x in ["flag", "ctf", "password", "secret", "congrat", "correct"])
                    if xor_flags or (best[1] > 0.78 and xor_has_keywords):
                        self.add(
                            memory,
                            Finding(
                                self.name,
                                f"{p.name} 疑似单字节 XOR",
                                truncate(best[2], 1600),
                                min(0.96, best[1]),
                                evidence=f"key=0x{best[0]:02x}, score={best[1]:.3f}, flags={xor_flags}",
                                tags=["crypto", "xor"],
                            ),
                            out,
                        )
            except Exception as e:
                if ctx.verbose:
                    self.add(memory, Finding(self.name, f"处理失败：{p}", repr(e), 0.1, tags=["error"]), out)

        if not out:
            self.add(memory, Finding(self.name, "Crypto 初筛无明显结果", "未发现明显 base64/hex/binary/rot/xor 低成本解。", 0.35, tags=["crypto"]), out)
        return out
