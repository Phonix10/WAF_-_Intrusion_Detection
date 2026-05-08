import numpy as np
import pandas as pd
from datetime import datetime
from app.model_loader import model_loader
from app.schemas import TrafficFeatures, PredictionResponse
from app.logger import logger, predictions_logger, anomalies_logger, unknown_attacks_logger
from app.config import config
from app.rule_engine import rule_engine

class Predictor:
    def __init__(self):
        self.anomaly_threshold = config.ANOMALY_THRESHOLD
        self.confidence_threshold = config.CONFIDENCE_THRESHOLD

    def predict(self, features: TrafficFeatures) -> PredictionResponse:
        try:
            # 1. Preprocessing
            raw_features = features.to_feature_list()
            feature_array = np.array(raw_features).reshape(1, -1)
            
            # Use columns matching the training dataset, adjust if necessary
            df_features = pd.DataFrame(feature_array, columns=[
                "Destination Port", "Total Length of Fwd Packets", "Fwd Packet Length Max", 
                "Fwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s", 
                "Flow Packets/s", "Init_Win_bytes_forward", "min_seg_size_forward"
            ])

            # Apply scaler & power transform if they exist
            if model_loader.scaler:
                scaled_features = model_loader.scaler.transform(df_features)
            else:
                scaled_features = df_features
                
            if model_loader.power_transform:
                transformed_features = model_loader.power_transform.transform(scaled_features)
            else:
                transformed_features = scaled_features

            # 2. Main Detector (Attack vs Benign)
            # Typically returns 0 for Benign, 1 for Attack (or similar). Let's assume binary classification first.
            is_attack_pred = model_loader.main_detector.predict(transformed_features)[0]
            
            # If main detector predicts Benign (0)
            if is_attack_pred == 0:
                # Run Unknown Detector (Isolation Forest)
                anomaly_score = model_loader.unknown_detector.decision_function(transformed_features)[0]
                
                if anomaly_score < self.anomaly_threshold:
                    # Log anomaly
                    anomalies_logger.log([datetime.utcnow().isoformat(), anomaly_score, raw_features])
                    
                    # Classify as UNKNOWN_ATTACK
                    unknown_attacks_logger.log([
                        datetime.utcnow().isoformat(), raw_features, anomaly_score, None, "Anomaly in Benign Traffic"
                    ])
                    
                    # Generate temporary WAF rule
                    rule_engine.generate_rule_from_anomaly(features.model_dump(), anomaly_score, "High anomaly score in benign path")
                    
                    response = PredictionResponse(
                        status="UNKNOWN_ATTACK",
                        confidence=round(float(abs(anomaly_score)), 4),  # Use score as proxy for confidence
                        unknown=True,
                        temporary_rule_generated=True
                    )
                else:
                    response = PredictionResponse(
                        status="BENIGN",
                        confidence=0.99,  # Default high confidence for normal benign
                        unknown=False,
                        temporary_rule_generated=False
                    )
            else:
                # If main detector predicts Attack (1)
                # Run Attack Classifier
                probas = model_loader.attack_classifier.predict_proba(transformed_features)[0]
                max_prob = float(np.max(probas))
                attack_class_idx = np.argmax(probas)
                
                if max_prob < self.confidence_threshold:
                    # Classify as UNKNOWN_ATTACK due to low confidence
                    unknown_attacks_logger.log([
                        datetime.utcnow().isoformat(), raw_features, None, max_prob, "Low confidence in Attack Classification"
                    ])
                    
                    # Generate temporary WAF rule
                    rule_engine.generate_rule_from_anomaly(features.model_dump(), max_prob, "Low confidence attack classification")
                    
                    response = PredictionResponse(
                        status="UNKNOWN_ATTACK",
                        confidence=round(max_prob, 4),
                        unknown=True,
                        temporary_rule_generated=True
                    )
                else:
                    # Classify specific attack
                    attack_type = model_loader.label_encoder.inverse_transform([attack_class_idx])[0]
                    
                    response = PredictionResponse(
                        status="ATTACK",
                        attack_type=str(attack_type),
                        confidence=round(max_prob, 4),
                        unknown=False,
                        temporary_rule_generated=False
                    )

            # Log prediction
            predictions_logger.log([
                datetime.utcnow().isoformat(),
                response.status,
                response.attack_type or "",
                response.confidence or "",
                response.unknown
            ])
            
            return response

        except Exception as e:
            logger.error(f"Error during prediction: {e}")
            raise e

predictor = Predictor()
