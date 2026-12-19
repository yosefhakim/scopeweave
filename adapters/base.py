from __future__ import annotations
from abc import ABC, abstractmethod
import shutil
from core.models import AdapterResult, ScanContext

class BaseAdapter(ABC):
    name: str = "base"
    phase: str = "recon"
    required_binary: str | None = None

    def is_available(self) -> bool:
        return True if not self.required_binary else shutil.which(self.required_binary) is not None

    @abstractmethod
    async def run(self, ctx: ScanContext) -> AdapterResult:
        raise NotImplementedError
