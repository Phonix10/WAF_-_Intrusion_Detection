import os
import joblib
from app.config import config

class ModelLoader:
    def __init__(self, models_dir: str = config.MODELS_DIR):
        self.models_dir = models_dir
        self.main_detector = None
        self.unknown_detector = None
        self.attack_classifier = None
        self.power_transform = None
        self.scaler = None
        self.label_encoder = None
        self.load_models()

    def load_models(self):
        try:
            print("Loading models from:", self.models_dir)
            self.main_detector = joblib.load(os.path.join(self.models_dir, "main_detector.pkl"))
            self.unknown_detector = joblib.load(os.path.join(self.models_dir, "unknown_detector.pkl"))
            self.attack_classifier = joblib.load(os.path.join(self.models_dir, "attack_classifier.pkl"))
            self.power_transform = joblib.load(os.path.join(self.models_dir, "power_transform.pkl"))
            self.scaler = joblib.load(os.path.join(self.models_dir, "scaler.pkl"))
            self.label_encoder = joblib.load(os.path.join(self.models_dir, "label_encoder.pkl"))
            print("Models loaded successfully.")
        except Exception as e:
            print(f"Error loading models: {e}")
            raise e

model_loader = ModelLoader()
