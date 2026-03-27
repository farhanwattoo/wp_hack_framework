"""
Proxy rotation and health check. Used by stealth engine.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


def load_proxies(base_path: Path, path: str = "data/proxies.txt") -> List[str]:
    p = base_path / path
    if not p.exists():
        return []
    out = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line if "://" in line else f"http://{line}")
    return out


class ProxyRotator(BaseModule):
    module_id = "proxy_rotator"
    name = "Proxy Rotator"
    description = "Proxy list load and health check (used by stealth engine)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base_path = context.get("base_path") or Path.cwd()
        proxies = load_proxies(base_path)
        data = {"target": target, "proxy_count": len(proxies), "working": 0}
        if not proxies:
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        session = context.get("session") or requests.Session()
        session.verify = False
        for proxy in proxies[:3]:
            try:
                session.proxies = {"http": proxy, "https": proxy}
                r = session.get("https://api.ipify.org", timeout=5)
                if r.status_code == 200:
                    data["working"] += 1
            except Exception:
                pass
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
