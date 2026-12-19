from __future__ import annotations
from fnmatch import fnmatchcase
from urllib.parse import urlparse
from core.models import Target

class ScopeManager:
    def __init__(self, target: Target) -> None:
        self.target = target
        raw = target.root.strip().lower()
        for p in ("https://", "http://"):
            if raw.startswith(p):
                raw = raw[len(p):]
        self.root = raw.split("/")[0]
        self.includes = [x.strip().lower() for x in target.include if x.strip()]
        self.excludes = [x.strip().lower() for x in target.exclude if x.strip()]

    def _host(self, value: str) -> str:
        s = value.strip().lower()
        return (urlparse(s).hostname or "").lower() if "://" in s else s.split("/")[0].split(":")[0]

    def is_in_scope(self, value: str) -> bool:
        host = self._host(value)
        if not host:
            return False
        low = value.lower()
        if any(fnmatchcase(host, p) or fnmatchcase(low, p) for p in self.excludes):
            return False
        if self.includes:
            return any(fnmatchcase(host, p) or fnmatchcase(low, p) for p in self.includes)
        return host == self.root or host.endswith(f".{self.root}")
