import logging
import os
import csv
from datetime import datetime
from app.config import config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(config.LOGS_DIR, "waf_events.log")),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("waf-backend")

class CsvLogger:
    def __init__(self, filepath: str, headers: list):
        self.filepath = filepath
        self.headers = headers
        self._init_file()

    def _init_file(self):
        if not os.path.exists(self.filepath):
            with open(self.filepath, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(self.headers)

    def log(self, data: list):
        with open(self.filepath, "a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(data)

predictions_logger = CsvLogger(
    os.path.join(config.LOGS_DIR, "predictions.csv"),
    ["timestamp", "status", "attack_type", "confidence", "unknown"]
)

anomalies_logger = CsvLogger(
    os.path.join(config.LOGS_DIR, "anomalies.csv"),
    ["timestamp", "anomaly_score", "features"]
)

unknown_attacks_logger = CsvLogger(
    os.path.join(config.LOGS_DIR, "unknown_attacks.csv"),
    ["timestamp", "features", "anomaly_score", "confidence", "reason"]
)
