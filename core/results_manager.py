"""
Save and load assessment results: append to JSONL and CSV, generate HTML report with risk and remediation.
"""
import json
import csv
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional, Union
from .base_module import ModuleResult


class ResultsManager:
    """Stores results in memory and appends each result to JSONL and CSV; can generate HTML report."""

    def __init__(self, config: Dict[str, Any], base_path: Optional[Path] = None) -> None:
        """Store config, base path, output config section, and in-memory results list."""
        self.config = config
        self.base_path = base_path or Path.cwd()
        self.output_config = config.get("output", {})
        self.results: List[ModuleResult] = []

    def _resolve_path(self, key: str, default: str) -> Path:
        """Return Path for output key (e.g. json_path), resolved relative to base_path."""
        p = self.output_config.get(key, default)
        path = Path(p)
        return self.base_path / path if not path.is_absolute() else path
    
    def save_result(self, result: ModuleResult) -> None:
        """Append one result to in-memory list and to JSONL/CSV files per output config."""
        self.results.append(result)
        
        # Save to JSONL
        if self.output_config.get("save_json", True):
            self._save_to_jsonl(result)
        
        # Save to CSV
        if self.output_config.get("save_csv", True):
            self._save_to_csv(result)
    
    def _save_to_jsonl(self, result: ModuleResult) -> None:
        """Append one line (JSON object) to the configured JSONL results file."""
        output_path = self._resolve_path("json_path", "data/results/results.jsonl")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        result_dict = {
            "timestamp": datetime.now().isoformat(),
            "module_id": result.module_id,
            "target": result.target,
            "ok": result.ok,
            "status": result.status,
            "data": result.data,
            "error": result.error,
            "duration": result.duration
        }
        
        with open(output_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(result_dict, ensure_ascii=False) + '\n')
    
    def _save_to_csv(self, result: ModuleResult) -> None:
        """Append one row to the configured CSV file; write header row if file is new."""
        output_path = self._resolve_path("csv_path", "data/results/results.csv")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Create CSV with headers if it doesn't exist
        file_exists = output_path.exists()
        
        with open(output_path, 'a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            if not file_exists:
                # Write headers
                headers = [
                    "timestamp", "module_id", "target", "ok", "status",
                    "error", "duration"
                ]
                # Add data keys as columns
                if result.data:
                    headers.extend(result.data.keys())
                writer.writerow(headers)
            
            # Prepare row data
            row = [
                datetime.now().isoformat(),
                result.module_id,
                result.target,
                result.ok,
                result.status,
                result.error or "",
                result.duration or ""
            ]
            
            # Add data values (serialize dict/list for CSV)
            if result.data:
                for v in result.data.values():
                    row.append(json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v)
            
            writer.writerow(row)
    
    def get_output_path(self) -> str:
        """Return the primary output file path (JSONL or CSV) as a string."""
        if self.output_config.get("save_json", True):
            return str(self._resolve_path("json_path", "data/results/results.jsonl"))
        if self.output_config.get("save_csv", True):
            return str(self._resolve_path("csv_path", "data/results/results.csv"))
        return str(self.base_path / "data" / "results")
    
    def get_results(self) -> List[ModuleResult]:
        """Get all stored results."""
        return self.results

    def load_results_from_jsonl(self) -> List[Dict[str, Any]]:
        """Read all result records from the configured JSONL file; returns list of dicts."""
        path = self._resolve_path("json_path", "data/results/results.jsonl")
        if not path.exists():
            return []
        out = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    def generate_report_html(self, output_path: Optional[Path] = None) -> str:
        """Build HTML report (executive summary, risk, remediation) from JSONL or in-memory results; return path."""
        path = output_path or self._resolve_path("report_path", "data/results/report.html")
        path = self.base_path / path if not path.is_absolute() else path
        path.parent.mkdir(parents=True, exist_ok=True)
        records = self.load_results_from_jsonl()
        if not records and self.results:
            for r in self.results:
                records.append({
                    "timestamp": datetime.now().isoformat(),
                    "module_id": r.module_id,
                    "target": r.target,
                    "ok": r.ok,
                    "status": r.status,
                    "data": r.data,
                    "error": r.error,
                    "duration": r.duration,
                })
        by_target: Dict[str, List[Dict]] = {}
        for rec in records:
            t = rec.get("target", "")
            if t not in by_target:
                by_target[t] = []
            by_target[t].append(rec)
        ok_count = sum(1 for r in records if r.get("ok"))
        html = _render_html_report(by_target, len(records), ok_count)
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return str(path)

    def clear_results(self) -> None:
        """Clear the in-memory results list (does not modify JSONL/CSV files)."""
        self.results.clear()


# Risk level from module data (assessment only)
def _infer_risk(rec: Dict) -> str:
    data = rec.get("data") or {}
    if isinstance(data, dict):
        if data.get("risk") in ("Critical", "High", "Medium", "Low"):
            return data["risk"]
        if data.get("exposed") and "wp-config" in str(data.get("exposed", [])):
            return "Critical"
        if data.get("waf_detected") or data.get("debug_indicators"):
            return "Medium"
    return "Info"


def _remediation_for(module_id: str, data: Union[Dict, Any]) -> str:
    r = {
        "file_exposure": "Restrict access to sensitive files via .htaccess or server config.",
        "security_headers": "Add security headers (HSTS, X-Content-Type-Options, X-Frame-Options) in server config.",
        "directory_listing": "Disable directory listing for wp-content and uploads.",
        "debug_mode": "Set WP_DEBUG to false in wp-config.php.",
        "cve_scanner": "Update WordPress core, plugins, and themes to patched versions.",
        "default_creds": "Change default credentials and enforce strong password policy.",
    }
    return r.get(module_id, "Review finding and apply appropriate hardening.")


def _render_html_report(by_target: Dict[str, List[Dict]], total: int, ok_count: int) -> str:
    """Render professional HTML security assessment report."""
    rows = []
    findings_by_risk = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for target, recs in by_target.items():
        for r in recs:
            status = "OK" if r.get("ok") else "FAIL"
            risk = _infer_risk(r)
            findings_by_risk[risk] = findings_by_risk.get(risk, 0) + 1
            rem = _remediation_for(r.get("module_id", ""), r.get("data"))
            data_preview = str(r.get("data", {}))[:400] if r.get("data") else ""
            rows.append(
                f"<tr><td>{_escape(r.get('timestamp','')[:19])}</td><td>{_escape(r.get('module_id',''))}</td>"
                f"<td>{_escape(r.get('target',''))}</td><td>{status}</td><td class=\"risk-{risk}\">{risk}</td>"
                f"<td>{_escape(rem)}</td><td><pre>{_escape(data_preview)}</pre></td></tr>"
            )
    body = "\n".join(rows)
    exec_summary = (
        f"Total findings: {total}. Passed checks: {ok_count}. "
        f"Critical: {findings_by_risk.get('Critical',0)}, High: {findings_by_risk.get('High',0)}, "
        f"Medium: {findings_by_risk.get('Medium',0)}, Low: {findings_by_risk.get('Low',0)}."
    )
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"/><title>WordPress Security Assessment Report</title>
<style>
body{{ font-family: system-ui, sans-serif; margin: 1rem 2rem; }}
h1{{ color: #333; }} h2{{ margin-top: 1.5rem; color: #555; }}
table{{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
th,td{{ border: 1px solid #ccc; padding: 8px; text-align: left; }}
th{{ background: #eee; }} .risk-Critical{{ color: #b00; }} .risk-High{{ color: #c60; }}
.risk-Medium{{ color: #f80; }} .risk-Low{{ color: #080; }} pre{{ margin: 0; font-size: 11px; }}
.disclaimer{{ background: #f8f8f8; padding: 10px; margin: 1rem 0; font-size: 0.9rem; }}
</style></head>
<body>
<h1>WordPress Security Assessment Report</h1>
<p class="disclaimer">This report is for authorized security assessments only. No exploitation or unauthorized access was performed.</p>
<h2>Executive Summary</h2>
<p>{_escape(exec_summary)}</p>
<h2>Findings</h2>
<table><thead><tr><th>Time</th><th>Module</th><th>Target</th><th>Status</th><th>Risk</th><th>Remediation</th><th>Details</th></tr></thead>
<tbody>{body}</tbody></table>
<h2>Remediation</h2>
<p>Address findings by risk level (Critical first). Update WordPress core and plugins; restrict sensitive files; enable security headers; disable directory listing and debug in production.</p>
</body></html>"""


def _escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
