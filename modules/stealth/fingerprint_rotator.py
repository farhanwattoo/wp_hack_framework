"""
User-Agent / fingerprint rotation. Used by stealth engine.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Any, List

from core.base_module import BaseModule, ModuleResult


def load_user_agents(base_path: Path, path: str = "data/user_agents.txt") -> List[str]:
    p = base_path / path
    if not p.exists():
        return []
    out = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out


class FingerprintRotator(BaseModule):
    module_id = "fingerprint_rotator"
    name = "Fingerprint Rotator"
    description = "User-Agent list (used by stealth engine)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base_path = context.get("base_path") or Path.cwd()
        uas = load_user_agents(base_path)
        data = {"target": target, "user_agent_count": len(uas)}
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
