from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclasses.dataclass
class Finding:
    agent: str
    title: str
    detail: str
    confidence: float = 0.5
    evidence: Optional[str] = None
    tags: List[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Task:
    id: int
    goal: str
    target: str
    agent: Optional[str] = None
    status: str = "pending"
    parent_id: Optional[int] = None
    result: Optional[str] = None


@dataclasses.dataclass
class Context:
    target: Path
    flag_regex: re.Pattern[str]
    workspace: Path
    verbose: bool = False
    use_llm: bool = False
    model: str = "gpt-4.1-mini"
    max_file_read_bytes: int = 2_000_000
