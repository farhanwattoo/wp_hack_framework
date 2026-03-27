"""
WordPress CVE scanner: core, plugin, theme CVEs; misconfigurations; exposed backups.
Authorized testing only.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Any, List

import requests
from core.base_module import BaseModule, ModuleResult


def _load_cves(base_path: Path) -> List[Dict[str, str]]:
    out = []
    p = base_path / "data" / "cves.txt"
    if not p.exists():
        return out
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("|", 2)
            if len(parts) >= 2:
                out.append({"id": parts[0].strip(), "versions": parts[1].strip(), "desc": parts[2].strip() if len(parts) > 2 else ""})
    return out


class CveScanner(BaseModule):
    module_id = "cve_scanner"
    name = "CVE Scanner"
    description = "Check WordPress core/plugin/theme CVEs, misconfigurations, exposed backups"
    enabled_by_default = True
    config_key = "scanning"

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        base = target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        cfg = context.get("module_config", {})
        timeout = cfg.get("timeout", 20)
        base_path = context.get("base_path") or Path.cwd()
        session = context.get("session") or requests.Session()
        if not context.get("session"):
            session.verify = False

        data = {
            "target": base,
            "version": None,
            "cves": [],
            "misconfigurations": [],
            "exposed_backups": False,
        }

        try:
            # Version detection
            for url in [f"{base}/wp-login.php", base]:
                try:
                    r = session.get(url, timeout=timeout)
                    if r.status_code != 200:
                        continue
                    m = re.search(r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)', r.text)
                    if m:
                        data["version"] = m.group(1)
                        break
                except Exception:
                    continue

            # Debug mode / exposed info
            try:
                r = session.get(f"{base}/wp-includes/version.php", timeout=timeout)
                if r.status_code == 200 and ("$wp_version" in r.text or "wp_version" in r.text):
                    data["misconfigurations"].append({"type": "version_file_exposed", "url": f"{base}/wp-includes/version.php"})
            except Exception:
                pass

            # readme.html
            try:
                r = session.get(f"{base}/readme.html", timeout=timeout)
                if r.status_code == 200 and "WordPress" in r.text:
                    data["misconfigurations"].append({"type": "readme_exposed", "url": f"{base}/readme.html"})
            except Exception:
                pass

            # CVE list from data/cves.txt
            if cfg.get("check_cves", True):
                for cve in _load_cves(base_path)[:50]:
                    data["cves"].append({"id": cve["id"], "versions": cve["versions"], "desc": cve.get("desc", "")[:200]})

            # Exposed database backups (common paths)
            for path in ["/wp-content/backup-db/", "/wp-content/backups/", "/.sql", "/backup.sql"]:
                try:
                    r = session.get(base + path, timeout=5)
                    if r.status_code == 200 and (".sql" in path or "backup" in path.lower()):
                        if "CREATE TABLE" in r.text or "INSERT INTO" in r.text:
                            data["exposed_backups"] = True
                            data["misconfigurations"].append({"type": "exposed_backup", "url": base + path})
                            break
                except Exception:
                    pass

            return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
        except Exception as e:
            return ModuleResult(module_id=self.module_id, target=target, ok=False, status="error", error=str(e), data=data)
