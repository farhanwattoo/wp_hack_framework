"""
Detect installed plugins by path and readme.
"""
from __future__ import annotations

import re
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


class PluginDetector(BaseModule):
    module_id = "plugin_detector"
    name = "Plugin Detector"
    description = "Detect installed plugins by common paths"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "plugins": []}

        try:
            r = session.get(base, timeout=timeout)
            if r.status_code != 200:
                return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
            for m in re.finditer(r'wp-content/plugins/([^/"\s]+)/', r.text):
                name = m.group(1)
                if name not in [p.get("name") for p in data["plugins"]]:
                    data["plugins"].append({"name": name})
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)
