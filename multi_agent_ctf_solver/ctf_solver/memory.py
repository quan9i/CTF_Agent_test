from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import List, Optional

from .models import Finding


class MemoryStore:
    """SQLite memory for findings and tasks."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                agent TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                confidence REAL,
                evidence TEXT,
                tags TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                goal TEXT NOT NULL,
                target TEXT NOT NULL,
                agent TEXT,
                status TEXT NOT NULL,
                parent_id INTEGER,
                result TEXT
            )
            """
        )
        self.conn.commit()

    def add_finding(self, finding: Finding) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT INTO findings(ts, agent, title, detail, confidence, evidence, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                time.time(),
                finding.agent,
                finding.title,
                finding.detail,
                finding.confidence,
                finding.evidence,
                json.dumps(finding.tags, ensure_ascii=False),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_findings(self, limit: int = 200) -> List[Finding]:
        cur = self.conn.cursor()
        rows = cur.execute(
            "SELECT * FROM findings ORDER BY confidence DESC, id DESC LIMIT ?", (limit,)
        ).fetchall()
        out: List[Finding] = []
        for r in rows:
            out.append(
                Finding(
                    agent=r["agent"],
                    title=r["title"],
                    detail=r["detail"],
                    confidence=float(r["confidence"] or 0),
                    evidence=r["evidence"],
                    tags=json.loads(r["tags"] or "[]"),
                )
            )
        return out

    def add_task(self, goal: str, target: str, agent: Optional[str] = None, parent_id: Optional[int] = None) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT INTO tasks(ts, goal, target, agent, status, parent_id, result)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (time.time(), goal, target, agent, "pending", parent_id, None),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def update_task(self, task_id: int, status: str, result: Optional[str] = None) -> None:
        cur = self.conn.cursor()
        cur.execute("UPDATE tasks SET status=?, result=? WHERE id=?", (status, result, task_id))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
