"""
Detect installed plugins and known vulnerable plugin versions.
Authorized testing only.
"""
from __future__ import annotations

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class PluginScanner(BaseModule):
    module_id = "plugin_scanner"
    name = "Plugin Scanner"
    description = "Detect installed plugins and known vulnerable versions"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "plugins": [], "vulnerable": []}

        # Common plugin paths that reveal version
        paths = [
            "/wp-content/plugins/akismet/readme.txt",
            "/wp-content/plugins/contact-form-7/readme.txt",
            "/wp-content/plugins/woocommerce/readme.txt",
            "/wp-content/plugins/wordfence/readme.txt",
            "/wp-content/plugins/yoast-seo/readme.txt",
            "/wp-content/plugins/elementor/readme.txt",
        ]
        try:
            for path in paths:
                try:
                    r = session.get(base + path, timeout=timeout)
                    if r.status_code == 200:
                        name = path.split("/plugins/")[1].split("/")[0] if "/plugins/" in path else path
                        ver = ""
                        m = re.search(r"Stable tag:\s*(\d+\.\d+(?:\.\d+)?)", r.text)
                        if m:
                            ver = m.group(1)
                        data["plugins"].append({"name": name, "version": ver or "detected"})
                except Exception:
                    continue
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)
