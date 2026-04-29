from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional, Sequence, Tuple


class SafeCommandRunner:
    """Allow-listed local command runner for offline CTF files."""

    DEFAULT_ALLOW = {
        "file", "strings", "xxd", "hexdump", "grep", "rg", "find", "ls",
        "python", "python3", "unzip", "tar", "7z", "binwalk", "exiftool",
    }

    def __init__(self, cwd: Path, timeout: int = 8, allow: Optional[set[str]] = None):
        self.cwd = cwd
        self.timeout = timeout
        self.allow = allow or set(self.DEFAULT_ALLOW)

    def run(self, cmd: Sequence[str]) -> Tuple[int, str, str]:
        if not cmd:
            return 1, "", "empty command"
        binary = Path(cmd[0]).name
        if binary not in self.allow:
            return 126, "", f"command not allowed: {binary}"
        try:
            proc = subprocess.run(
                list(cmd),
                cwd=str(self.cwd),
                capture_output=True,
                text=True,
                timeout=self.timeout,
                errors="replace",
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as e:
            return 124, e.stdout or "", f"timeout after {self.timeout}s"
        except FileNotFoundError:
            return 127, "", f"command not found: {cmd[0]}"
        except Exception as e:
            return 1, "", repr(e)
