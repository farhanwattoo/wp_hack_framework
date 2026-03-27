"""
Remediation recommendations for common findings. Used in reports only.
"""

from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult

REMEDIATION = {
    "exposed_config": "Restrict access to wp-config.php via .htaccess or move outside web root.",
    "readme_exposed": "Remove readme.html or restrict access.",
    "directory_listing": "Disable directory listing in Apache/Nginx for wp-content.",
    "security_headers": "Add security headers (HSTS, X-Content-Type-Options, etc.) in server config.",
    "debug_mode": "Set WP_DEBUG to false and WP_DEBUG_DISPLAY to false in wp-config.php.",
    "default_creds": "Change default credentials and enforce strong passwords.",
    "xmlrpc_enabled": "Disable XML-RPC if not needed (plugin or .htaccess).",
    "cve": "Update WordPress core, plugins, and themes to patched versions.",
}


class RemediationGuide(BaseModule):
    module_id = "remediation_guide"
    name = "Remediation Guide"
    description = "Remediation text for report generation (no scan)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        data = {"target": target, "remediation": REMEDIATION}
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
