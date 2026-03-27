"""
Gather WordPress info: version, theme, plugins, users (public endpoints only).
"""
from __future__ import annotations

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class WpInfo(BaseModule):
    module_id = "wp_info"
    name = "WP Info"
    description = "Gather WordPress version, theme, and public info"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "version": None, "theme": None, "plugins_hint": []}

        try:
            r = session.get(base, timeout=timeout)
            if r.status_code != 200:
                return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
            m = re.search(r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)', r.text)
            if m:
                data["version"] = m.group(1)
            for match in re.finditer(r'wp-content/themes/([^/"]+)/', r.text):
                data["theme"] = data["theme"] or match.group(1)
            for match in re.finditer(r'wp-content/plugins/([^/"]+)/', r.text):
                p = match.group(1)
                if p not in data["plugins_hint"]:
                    data["plugins_hint"].append(p)
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)
