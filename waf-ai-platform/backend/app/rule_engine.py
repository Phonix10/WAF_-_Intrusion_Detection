import json
import os
import uuid
from datetime import datetime
from app.config import config
from app.logger import logger

class RuleEngine:
    def __init__(self, rules_file: str = os.path.join(config.RULES_DIR, "rules.json")):
        self.rules_file = rules_file
        self.rules = self._load_rules()

    def _load_rules(self):
        if os.path.exists(self.rules_file):
            try:
                with open(self.rules_file, "r") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Failed to load rules: {e}")
                return []
        return []

    def _save_rules(self):
        try:
            with open(self.rules_file, "w") as f:
                json.dump(self.rules, f, indent=4)
        except Exception as e:
            logger.error(f"Failed to save rules: {e}")

    def generate_rule_from_anomaly(self, features: dict, anomaly_score: float, reason: str):
        rule_id = f"WAF-RULE-{uuid.uuid4().hex[:8].upper()}"
        
        # Example logic for rule generation
        severity = "HIGH" if anomaly_score < -0.6 else "MEDIUM"
        action = "BLOCK" if severity == "HIGH" else "ALERT"

        new_rule = {
            "rule_id": rule_id,
            "attack_type": "UNKNOWN_ANOMALY",
            "severity": severity,
            "confidence": round(abs(anomaly_score), 2),
            "trigger_count": 1,
            "timestamp": datetime.utcnow().isoformat(),
            "action": action,
            "reason": reason,
            "conditions": {
                "source_ip_match": "requires_ip_extraction",
                "high_anomaly_score": True
            }
        }

        self.rules.append(new_rule)
        self._save_rules()
        logger.info(f"Generated temporary WAF rule: {rule_id} (Reason: {reason})")
        return rule_id

    def get_all_rules(self):
        return self.rules

rule_engine = RuleEngine()
