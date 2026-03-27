"""
Load and manage assessment targets from data/targets.txt. Normalizes URLs and optional shuffle.
"""
from pathlib import Path
from typing import List, Optional
import random


class TargetManager:
    """Loads targets from file, normalizes URLs, and optionally shuffles for assessment runs."""

    def __init__(self, config: dict, base_path: Optional[Path] = None) -> None:
        """Store config and set targets file path relative to base_path."""
        self.config = config
        self.base_path = base_path or Path.cwd()
        self.targets_file = self.base_path / "data" / "targets.txt"

    def load_targets(self) -> List[str]:
        """
        Read targets from targets.txt (one URL or hostname per line). Skips empty lines and # comments.
        Adds https:// if no scheme. Optionally shuffles if config general.shuffle_targets is True.
        Creates sample file if missing.
        :return: List of target URL strings.
        """
        targets = []
        
        if not self.targets_file.exists():
            print(f"[!] Targets file not found: {self.targets_file}")
            print("[*] Creating sample targets file...")
            self._create_sample_targets()
        
        try:
            with open(self.targets_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    
                    # Skip empty lines and comments
                    if not line or line.startswith('#'):
                        continue
                    
                    # Add http:// if no protocol specified
                    if not line.startswith(('http://', 'https://')):
                        line = f"https://{line}"
                    
                    targets.append(line)
            
            print(f"[+] Loaded {len(targets)} targets from {self.targets_file}")
            
        except Exception as e:
            print(f"[X] Error loading targets: {e}")
            targets = []
        
        # Shuffle targets if configured
        if self.config.get("general", {}).get("shuffle_targets", False):
            random.shuffle(targets)
        
        return targets
    
    def _create_sample_targets(self) -> None:
        """Create data/targets.txt with example lines if the file does not exist."""
        self.targets_file.parent.mkdir(parents=True, exist_ok=True)
        
        sample_targets = """# WordPress targets list
# Add one target per line
# You can use domains or full URLs

example.com
test.com
demo.com

# Or with protocol
# http://example.com
# https://test.com
"""
        
        with open(self.targets_file, 'w', encoding='utf-8') as f:
            f.write(sample_targets)
        
        print(f"[*] Created sample targets file: {self.targets_file}")
    
    def save_targets(self, targets: List[str]) -> None:
        """Write the list of target URLs to targets.txt, one per line."""
        try:
            self.targets_file.parent.mkdir(parents=True, exist_ok=True)
            
            with open(self.targets_file, 'w', encoding='utf-8') as f:
                for target in targets:
                    f.write(f"{target}\n")
            
            print(f"[+] Saved {len(targets)} targets to {self.targets_file}")
        
        except Exception as e:
            print(f"[X] Error saving targets: {e}")
    
    def add_target(self, target: str) -> None:
        """Append one target to targets.txt if not already present; normalizes URL scheme."""
        targets = self.load_targets()
        
        # Format target
        if not target.startswith(('http://', 'https://')):
            target = f"https://{target}"
        
        if target not in targets:
            targets.append(target)
            self.save_targets(targets)
            print(f"[+] Added target: {target}")
        else:
            print(f"[!] Target already exists: {target}")
