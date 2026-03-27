"""
WAF detection and basic bypass checks (header patterns, block pages).
Authorized testing only.
"""
from __future__ import annotations

import re
from typing import Dict, Any

import requests
from core.base_module import BaseModule, ModuleResult


class WafDetector(BaseModule):
    module_id = "waf_detector"
    name = "WAF Detector"
    description = "Detect WAF and basic bypass checks"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {"target": base, "waf_detected": False, "waf_name": None, "indicators": []}

        waf_headers = {
            "x-sucuri-id": "Sucuri",
            "x-waf-": "Generic WAF",
            "cf-ray": "Cloudflare",
            "x-cache": "Cache/WAF",
            "server": "Server",
        }
        block_patterns = [
            (re.compile(r"blocked", re.I), "Block page"),
            (re.compile(r"cloudflare", re.I), "Cloudflare"),
            (re.compile(r"sucuri", re.I), "Sucuri"),
            (re.compile(r"403 forbidden", re.I), "403"),
            (re.compile(r"access denied", re.I), "Access denied"),
        ]

        try:
            r = session.get(f"{base}/wp-login.php", timeout=timeout)
            for h, name in waf_headers.items():
                for key in r.headers:
                    if h in key.lower():
                        data["waf_detected"] = True
                        data["waf_name"] = data["waf_name"] or name
                        data["indicators"].append(f"header:{key}")
            for pat, label in block_patterns:
                if pat.search(r.text):
                    data["indicators"].append(label)
            if data["indicators"]:
                data["waf_detected"] = True
            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)
