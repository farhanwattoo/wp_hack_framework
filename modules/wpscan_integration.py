from __future__ import annotations

import subprocess
import json
import tempfile
import os
from pathlib import Path
from typing import Dict, Any
from core.base_module import BaseModule, ModuleResult


class WPScanIntegration(BaseModule):
    """Integrate with WPScan vulnerability scanner."""
    
    module_id = "wpscan_integration"
    name = "WPScan Integration"
    description = "Run WPScan on WordPress targets"
    enabled_by_default = False
    
    def run(self, target: str, context: Dict[str, Any]) -> ModuleResult:
        """Run WPScan on target."""
        
        if not target.startswith(('http://', 'https://')):
            target = f"https://{target}"
        
        results = {
            "target": target,
            "wpscan_available": False,
            "scan_completed": False,
            "findings": {}
        }
        
        try:
            # Check if wpscan is installed
            wpscan_path = self.find_wpscan()
            
            if not wpscan_path:
                results["error"] = "WPScan not found. Install with: gem install wpscan"
                return ModuleResult(
                    module_id=self.module_id,
                    target=target,
                    ok=False,
                    status="skipped",
                    data=results
                )
            
            results["wpscan_available"] = True
            
            # Create temp file for output
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tmp:
                output_file = tmp.name
            
            try:
                # Run wpscan with basic options
                cmd = [
                    wpscan_path,
                    '--url', target,
                    '--format', 'json',
                    '--output', output_file,
                    '--no-update',  # Don't update database
                    '--random-user-agent',
                    '--max-scan-duration', '30'  # Limit scan time
                ]
                
                print(f"  [WPScan] Running: {' '.join(cmd[:3])}...")
                
                # Run command with timeout
                process = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=60  # 1 minute timeout
                )
                
                if os.path.exists(output_file):
                    with open(output_file, 'r') as f:
                        wpscan_data = json.load(f)
                    
                    results["scan_completed"] = True
                    results["findings"] = self.extract_findings(wpscan_data)
                
                # Clean up
                os.unlink(output_file)
                
                return ModuleResult(
                    module_id=self.module_id,
                    target=target,
                    ok=True,
                    status="ok",
                    data=results
                )
                
            except subprocess.TimeoutExpired:
                results["error"] = "WPScan timed out"
                return ModuleResult(
                    module_id=self.module_id,
                    target=target,
                    ok=False,
                    status="error",
                    data=results
                )
                
        except Exception as e:
            return ModuleResult(
                module_id=self.module_id,
                target=target,
                ok=False,
                status="error",
                error=str(e),
                data=results
            )
    
    def find_wpscan(self) -> str:
        """Find wpscan executable path."""
        # Common paths
        common_paths = [
            'wpscan',
            '/usr/local/bin/wpscan',
            '/usr/bin/wpscan',
            'C:\\Tools\\wpscan\\wpscan.rb',
        ]
        
        for path in common_paths:
            try:
                subprocess.run([path, '--version'], capture_output=True, check=True)
                return path
            except:
                continue
        
        return None
    
    def extract_findings(self, wpscan_data: dict) -> dict:
        """Extract important findings from wpscan output."""
        findings = {
            "version": None,
            "vulnerabilities": [],
            "plugins": [],
            "themes": [],
            "users": []
        }
        
        try:
            if 'version' in wpscan_data:
                findings["version"] = wpscan_data['version'].get('number')
            
            if 'vulnerabilities' in wpscan_data:
                findings["vulnerabilities"] = wpscan_data['vulnerabilities']
            
            if 'plugins' in wpscan_data:
                findings["plugins"] = list(wpscan_data['plugins'].keys())[:10]  # First 10
            
            if 'themes' in wpscan_data:
                findings["themes"] = list(wpscan_data['themes'].keys())[:10]
            
            if 'users' in wpscan_data:
                findings["users"] = [user['login'] for user in wpscan_data['users'][:5]]
        
        except:
            pass
        
        return findings
