from __future__ import annotations
from fnmatch import fnmatchcase
from urllib.parse import urlsplit
from core.models import Target

class ScopeManager:
    def __init__(self, target: Target) -> None:
        self.target = target
        self.root = self._host(target.root)
        self.includes = [x.strip().lower() for x in target.include if x.strip()]
        self.excludes = [x.strip().lower() for x in target.exclude if x.strip()]

    def _host(self, value: str) -> str:
        s = value.strip().lower()
        if not s:
            return ""
        if "://" not in s:
            host_part = s.split("/", 1)[0]
            if host_part.count(":") >= 2 and not host_part.startswith("["):
                s = f"//[{host_part}]"
            else:
                s = f"//{s}"
        try:
            return (urlsplit(s).hostname or "").lower()
        except ValueError:
            return ""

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
