"""
TOR circuit check. Used by stealth engine when use_tor is enabled.
"""
from __future__ import annotations

from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class TorManager(BaseModule):
    module_id = "tor_manager"
    name = "TOR Manager"
    description = "Check TOR proxy availability (used by stealth engine)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        stealth = context.get("config", {}).get("stealth", {})
        port = stealth.get("tor_socks_port", 9050)
        data = {"target": target, "tor_port": port, "available": False}
        if not stealth.get("use_tor"):
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="skipped", data=data)
        try:
            session = requests.Session()
            session.proxies = {
                "http": f"socks5h://127.0.0.1:{port}",
                "https": f"socks5h://127.0.0.1:{port}",
            }
            r = session.get("https://check.torproject.org/api/ip", timeout=10)
            data["available"] = r.status_code == 200 and "IsTor" in r.text
        except Exception as e:
            data["error"] = str(e)
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
