import yaml
import os

class Context:
    def __init__(self, config_file='config.yaml'):
        self.target_url = None
        self.cookie = None          # [NEW] Stores session cookies (e.g., PHPSESSID=...)
        self.vulnerabilities = []   # [NEW] Stores findings for the report
        self.config = self._load_config(config_file)

    def _load_config(self, config_file):
        if not os.path.exists(config_file):
            return {}
        with open(config_file, 'r') as f:
            try:
                return yaml.safe_load(f)
            except yaml.YAMLError as exc:
                print(f"[ERROR] Error parsing YAML: {exc}")
                return {}
