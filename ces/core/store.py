"""SQLite state: findings plus the candidates already checked, so long runs can resume."""
from __future__ import annotations

import json
import sqlite3
import threading

from .models import Finding


class Store:
    def __init__(self, path: str = ":memory:", resume: bool = False):
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS done (module TEXT, item TEXT, PRIMARY KEY (module, item))")
        self.db.execute("CREATE TABLE IF NOT EXISTS findings (key TEXT PRIMARY KEY, data TEXT)")
        if not resume:
            self.db.execute("DELETE FROM done")
            self.db.execute("DELETE FROM findings")
        self.db.commit()
        self._pending = 0

    def is_done(self, module: str, item: str) -> bool:
        with self._lock:
            return self.db.execute("SELECT 1 FROM done WHERE module=? AND item=?", (module, item)).fetchone() is not None

    def mark_done(self, module: str, item: str) -> None:
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO done VALUES (?, ?)", (module, item))
            self._pending += 1
            if self._pending >= 50:
                self.db.commit()
                self._pending = 0

    def add(self, finding: Finding) -> str:
        """'new', 'changed' (access or attribution differ from what was stored) or ''."""
        with self._lock:
            row = self.db.execute("SELECT data FROM findings WHERE key=?", (finding.key,)).fetchone()
            if row is None:
                state = "new"
            else:
                old = json.loads(row[0])
                same = (old["access"], old["attribution"]) == (finding.access, finding.attribution)
                state = "" if same else "changed"
            self.db.execute("INSERT OR REPLACE INTO findings VALUES (?, ?)", (finding.key, json.dumps(finding.__dict__, default=str)))
            self.db.commit()
            return state

    def findings(self) -> list[Finding]:
        with self._lock:
            rows = self.db.execute("SELECT data FROM findings").fetchall()
        return [Finding(**json.loads(row[0])) for row in rows]

    def close(self) -> None:
        with self._lock:
            self.db.commit()
            self.db.close()
