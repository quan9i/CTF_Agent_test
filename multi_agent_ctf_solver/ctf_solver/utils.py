from __future__ import annotations

import base64
import hashlib
import math
import re
import string
from collections import Counter
from pathlib import Path
from typing import List, Optional

FLAG_PATTERNS = [
    r"flag\{[^}\r\n]{1,120}\}",
    r"ctf\{[^}\r\n]{1,120}\}",
    r"FLAG\{[^}\r\n]{1,120}\}",
    r"CTF\{[^}\r\n]{1,120}\}",
]

PRINTABLE = set(bytes(string.printable, "ascii"))


def safe_read_bytes(path: Path, limit: int = 2_000_000) -> bytes:
    with path.open("rb") as f:
        return f.read(limit)


def is_probably_text(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:4096]
    printable_ratio = sum(b in PRINTABLE for b in sample) / max(1, len(sample))
    null_ratio = sample.count(0) / max(1, len(sample))
    return printable_ratio > 0.75 and null_ratio < 0.05


def decode_text_lossy(data: bytes) -> str:
    for enc in ("utf-8", "utf-16", "latin-1", "gbk"):
        try:
            return data.decode(enc)
        except Exception:
            pass
    return data.decode("utf-8", errors="replace")


def extract_ascii_strings(data: bytes, min_len: int = 4) -> List[str]:
    pattern = rb"[\x20-\x7e]{%d,}" % min_len
    return [m.group(0).decode("latin-1", errors="replace") for m in re.finditer(pattern, data)]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def list_target_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    if not target.exists():
        return []
    files: List[Path] = []
    for p in target.rglob("*"):
        if p.is_file() and ".ctf_solver" not in p.parts:
            files.append(p)
    return sorted(files)


def find_flags_in_text(text: str, regex: re.Pattern[str]) -> List[str]:
    candidates = set(regex.findall(text))
    for pat in FLAG_PATTERNS:
        candidates.update(re.findall(pat, text))
    return sorted(candidates)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def english_score(text: str) -> float:
    if not text:
        return 0.0
    text = text[:2000]
    printable = sum(ch in string.printable for ch in text) / len(text)
    common = sum(ch.lower() in " etaoinshrdlucmfwypvbgkqjxz" for ch in text) / len(text)
    penalty = sum(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in text) / len(text)
    return printable * 0.45 + common * 0.65 - penalty * 1.2


def rot_n(text: str, n: int) -> str:
    lower = string.ascii_lowercase
    upper = string.ascii_uppercase
    trans = str.maketrans(
        lower + upper,
        lower[n:] + lower[:n] + upper[n:] + upper[:n],
    )
    return text.translate(trans)


def xor_single_byte(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def try_base64_decode(s: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", s)
    if len(compact) < 8 or len(compact) % 4 != 0:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except Exception:
        return None


def try_hex_decode(s: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", s)
    if len(compact) < 8 or len(compact) % 2 != 0:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]+", compact):
        return None
    try:
        return bytes.fromhex(compact)
    except Exception:
        return None


def try_binary_decode(s: str) -> Optional[bytes]:
    parts = re.findall(r"[01]{8}", s)
    if len(parts) < 2:
        return None
    try:
        return bytes(int(x, 2) for x in parts)
    except Exception:
        return None


def truncate(s: str, n: int = 1200) -> str:
    if len(s) <= n:
        return s
    return s[:n] + f"\n...[truncated {len(s)-n} chars]"
