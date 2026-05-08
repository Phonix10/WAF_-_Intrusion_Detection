"""
IDS Backend - Model Loader
==========================
Responsible for deserializing all trained ML artefacts from disk.
All models are loaded once at application startup and held in memory
to avoid per-request I/O overhead.
"""

import logging
import pickle
from pathlib import Path
from typing import Any

try:
    import joblib
    _USE_JOBLIB = True
except ImportError:
    _USE_JOBLIB = False  # Fall back to pickle if joblib not installed


logger = logging.getLogger("ids.model_loader")

# ---------------------------------------------------------------------------
# Path resolution — models are stored relative to this file
# ---------------------------------------------------------------------------
_MODELS_DIR = Path(__file__).parent / "models"

# Mapping of logical name → filename on disk
_MODEL_FILES: dict[str, str] = {
    "main_detector":      "main_detector.pkl",      # Binary classifier (Attack / Benign)
    "unknown_detector":   "unknown_detector.pkl",   # Anomaly / novelty detector
    "attack_classifier":  "attack_classifier.pkl",  # Multi-class attack-type classifier
    "power_transform":    "power_transform.pkl",    # PowerTransformer (feature normalisation)
    "scaler":             "scaler.pkl",             # RobustScaler (feature scaling)
    "label_encoder":      "label_encoder.pkl",      # LabelEncoder for attack class names
}


class ModelLoader:
    """Loads, validates, and exposes all serialised ML artefacts."""

    def __init__(self, models_dir: Path = _MODELS_DIR) -> None:
        self.models_dir = models_dir

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def load_all(self) -> dict[str, Any]:
        """
        Load every model listed in ``_MODEL_FILES``.

        Returns
        -------
        dict[str, Any]
            Mapping of logical model name → deserialised object.

        Raises
        ------
        FileNotFoundError
            If any model file is missing from ``models_dir``.
        RuntimeError
            If any model file cannot be deserialised.
        """
        if not self.models_dir.exists():
            raise FileNotFoundError(
                f"Models directory not found: {self.models_dir}. "
                "Place all *.pkl files under app/models/."
            )

        loaded: dict[str, Any] = {}
        for name, filename in _MODEL_FILES.items():
            loaded[name] = self._load_single(name, filename)

        logger.info("Loaded %d model(s) from %s", len(loaded), self.models_dir)
        return loaded

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _load_single(self, name: str, filename: str) -> Any:
        """
        Deserialise a single model file and return the object.

        Tries joblib first (used by train_models.py), then falls back
        to pickle for compatibility with legacy artefacts.
        """
        filepath = self.models_dir / filename

        if not filepath.exists():
            raise FileNotFoundError(
                f"Required model file missing: {filepath}. "
                f"Expected '{filename}' inside {self.models_dir}."
            )

        # ── joblib (preferred — handles numpy/XGBoost efficiently) ──────
        if _USE_JOBLIB:
            try:
                model = joblib.load(filepath)
                logger.info("  [OK]  %-22s  <-  %s  (joblib)", name, filepath.name)
                return model
            except Exception:
                pass  # Fall through to pickle

        # ── pickle fallback ──────────────────────────────────────────────
        try:
            with filepath.open("rb") as fh:
                model = pickle.load(fh)
            logger.info("  [OK]  %-22s  <-  %s  (pickle)", name, filepath.name)
            return model
        except (pickle.UnpicklingError, EOFError, AttributeError, Exception) as exc:
            raise RuntimeError(
                f"Failed to deserialise '{filename}': {exc}. "
                "Ensure the file was created with a compatible scikit-learn/XGBoost version."
            ) from exc

