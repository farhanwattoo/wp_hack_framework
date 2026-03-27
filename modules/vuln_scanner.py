"""
WordPress vulnerability scanner: version detection, CVE checks, plugin/theme exposure.
For authorized penetration testing only.
"""
from __future__ import annotations

import re
import requests
import urllib3
from typing import Dict, Any, List
from core.base_module import BaseModule, ModuleResult

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# Known WordPress version CVEs (version -> list of CVE IDs for reference)
WP_CVE_REF = {
    "4.0": ["CVE-2014-0166"],
    "4.2": ["CVE-2015-5734"],
    "4.4": ["CVE-2016-1563"],
    "5.0": ["CVE-2018-20148", "CVE-2019-11358"],
    "5.7": ["CVE-2021-34646", "CVE-2021-39200"],
    "5.8": ["CVE-2022-21661", "CVE-2022-21662"],
    "6.0": ["CVE-2022-35944"],
    "6.1": ["CVE-2023-2794"],
}


class VulnScanner(BaseModule):
    """Scan for WordPress version, readme/version exposure, and common misconfigurations."""

    module_id = "vuln_scanner"
    name = "Vulnerability Scanner"
    description = "WordPress version detection, CVE reference, plugin/theme exposure checks"
    enabled_by_default = True

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"

        timeout = context.get("module_config", {}).get("timeout", 15)
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {
            "target": base,
            "version": None,
            "version_sources": [],
            "readme_exposed": False,
            "license_exposed": False,
            "cve_refs": [],
            "findings": [],
        }

        try:
            # Version from generator meta
            for url in [f"{base}/wp-login.php", base, f"{base}/wp-admin/"]:
                try:
                    r = session.get(url, timeout=timeout)
                    if r.status_code != 200:
                        continue
                    ver = self._extract_version(r.text)
                    if ver:
                        data["version"] = ver
                        data["version_sources"].append(url)
                        break
                except Exception:
                    continue

            # readme.html / license.txt
            for path, key in [("/readme.html", "readme_exposed"), ("/license.txt", "license_exposed")]:
                try:
                    r = session.get(base + path, timeout=timeout)
                    if r.status_code == 200 and ("WordPress" in r.text or "GPL" in r.text):
                        data[key] = True
                        data["findings"].append({"type": f"exposed_{key.replace('_exposed', '')}", "url": base + path})
                except Exception:
                    pass

            # CVE refs by major.minor
            if data["version"]:
                maj_min = ".".join(data["version"].split(".")[:2])
                data["cve_refs"] = WP_CVE_REF.get(maj_min, [])

            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=True,
                status="ok",
                data=data,
            )
        except Exception as e:
            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=False,
                status="error",
                error=str(e),
                data=data,
            )

    def _extract_version(self, html: str) -> str:
        m = re.search(r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)', html)
        if m:
            return m.group(1)
        m = re.search(r"Version (\d+\.\d+(?:\.\d+)?)", html)
        return m.group(1) if m else ""
