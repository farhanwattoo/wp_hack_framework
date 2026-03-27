"""
Ensure audit trail is available. Logging is done in core; this module reports audit status.
"""

from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult


class AuditLogger(BaseModule):
    module_id = "audit_logger"
    name = "Audit Logger"
    description = "Confirm audit logging is enabled (logging done by framework)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        config = context.get("config", {})
        log_file = config.get("output", {}).get("log_file", "logs/wpscan.log")
        compliance = config.get("compliance", {})
        data = {
            "target": target,
            "log_all_actions": compliance.get("log_all_actions", True),
            "log_file": log_file,
            "recommendation": "All assessment actions should be logged for authorized testing audit.",
        }
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
