import os

class Config:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    MODELS_DIR = os.path.join(BASE_DIR, "backend", "models")
    LOGS_DIR = os.path.join(BASE_DIR, "logs")
    RULES_DIR = os.path.join(BASE_DIR, "rules")
    SHAP_DIR = os.path.join(BASE_DIR, "shap")
    
    ANOMALY_THRESHOLD = -0.5
    CONFIDENCE_THRESHOLD = 0.85

    os.makedirs(LOGS_DIR, exist_ok=True)
    os.makedirs(RULES_DIR, exist_ok=True)
    os.makedirs(SHAP_DIR, exist_ok=True)

config = Config()
