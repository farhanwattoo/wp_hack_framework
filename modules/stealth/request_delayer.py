"""
Request timing / delay. Used by stealth engine.
"""
from __future__ import annotations

import random
import time
from typing import Dict, Any

from core.base_module import BaseModule, ModuleResult


class RequestDelayer(BaseModule):
    module_id = "request_delayer"
    name = "Request Delayer"
    description = "Apply random delay (used by stealth engine)"
    enabled_by_default = False

    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        stealth = context.get("config", {}).get("stealth", {})
        lo = stealth.get("delay_min", 1.0)
        hi = stealth.get("delay_max", 3.0)
        delay = random.uniform(lo, hi) if hi > 0 else 0
        time.sleep(delay)
        data = {"target": target, "delay_applied": round(delay, 2)}
        return ModuleResult(module_id=self.module_id, target=target, ok=True, status="ok", data=data)
