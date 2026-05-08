import shap
import matplotlib.pyplot as plt
import os
import numpy as np
import pandas as pd
from app.model_loader import model_loader
from app.config import config
from app.logger import logger

class Explainability:
    def __init__(self):
        self.shap_dir = config.SHAP_DIR
        self.feature_names = [
            "Destination Port", "Total Length of Fwd Packets", "Fwd Packet Length Max", 
            "Fwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s", 
            "Flow Packets/s", "Init_Win_bytes_forward", "min_seg_size_forward"
        ]

    def generate_shap_plot(self, features: list, prediction_idx: int):
        try:
            # We use TreeExplainer for XGBoost and Random Forest
            if model_loader.attack_classifier is None:
                logger.warning("Cannot generate SHAP: attack_classifier is not loaded.")
                return None
            
            explainer = shap.TreeExplainer(model_loader.attack_classifier)
            
            # Prepare feature array
            feature_array = np.array(features).reshape(1, -1)
            df_features = pd.DataFrame(feature_array, columns=self.feature_names)
            
            # Scale and transform
            if model_loader.scaler:
                scaled_features = model_loader.scaler.transform(df_features)
            else:
                scaled_features = df_features
                
            if model_loader.power_transform:
                transformed_features = model_loader.power_transform.transform(scaled_features)
            else:
                transformed_features = scaled_features

            shap_values = explainer.shap_values(transformed_features)

            # Generate and save plot
            plt.figure(figsize=(10, 6))
            shap.summary_plot(shap_values, transformed_features, feature_names=self.feature_names, show=False)
            
            output_path = os.path.join(self.shap_dir, f"shap_analysis_{prediction_idx}.png")
            plt.savefig(output_path, bbox_inches='tight')
            plt.close()
            
            # Also save feature importance
            plt.figure(figsize=(10, 6))
            shap.summary_plot(shap_values, transformed_features, feature_names=self.feature_names, plot_type="bar", show=False)
            output_importance = os.path.join(self.shap_dir, f"feature_importance_{prediction_idx}.png")
            plt.savefig(output_importance, bbox_inches='tight')
            plt.close()

            logger.info(f"Generated SHAP plots for prediction {prediction_idx}")
            return output_path

        except Exception as e:
            logger.error(f"Failed to generate SHAP analysis: {e}")
            return None

explainability = Explainability()
