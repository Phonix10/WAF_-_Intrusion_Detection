"""
IDS Backend - Core Prediction Engine  (v2 — UNKNOWN_ATTACK logic)
=================================================================
Multi-stage inference pipeline:

  Stage 1 — Binary detection  (main_detector / XGBoost)
              Attack → Stage 3
              Benign → Stage 2

  Stage 2 — Unknown anomaly check (IsolationForest)
              anomaly_score < threshold → UNKNOWN_ATTACK
              normal                   → BENIGN

  Stage 3 — Attack classification (attack_classifier / XGBoost)
              confidence < CONFIDENCE_THRESHOLD → UNKNOWN_ATTACK
              confidence ≥ CONFIDENCE_THRESHOLD → specific attack type

Unknown-attack traffic is appended to  data/unknown_attacks/unknown_attacks.csv
for future retraining / zero-day research.
"""

import csv
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from app.schemas import PredictionResponse
from app.utils.preprocess import preprocess

logger = logging.getLogger("ids.predictor")

# ---------------------------------------------------------------------------
# Tunable thresholds
# ---------------------------------------------------------------------------

# Minimum confidence the attack classifier must produce to trust its label.
# Below this value the sample is flagged UNKNOWN_ATTACK.
CONFIDENCE_THRESHOLD: float = float(os.getenv("IDS_CONFIDENCE_THRESHOLD", "0.75"))

# Isolation Forest anomaly score percentile used during *inference*.
# Samples whose score falls below this percentile (relative to the test batch)
# are treated as anomalies.  Since we score one sample at a time in production
# we compare the raw decision_function value against 0 (the canonical boundary).
# Set IDS_ISO_SCORE_THRESHOLD env var to override (e.g. "-0.05" to be stricter).
ISO_SCORE_THRESHOLD: float = float(os.getenv("IDS_ISO_SCORE_THRESHOLD", "0.0"))

# ---------------------------------------------------------------------------
# Data persistence paths
# ---------------------------------------------------------------------------
_DATA_ROOT = Path(__file__).parent.parent / "data"
_UNKNOWN_DIR = _DATA_ROOT / "unknown_attacks"
_BENIGN_DIR  = _DATA_ROOT / "benign"
_KNOWN_DIR   = _DATA_ROOT / "known_attacks"
_UNKNOWN_CSV = _UNKNOWN_DIR / "unknown_attacks.csv"

# CSV column header (feature names + metadata)
_CSV_HEADER = [
    "timestamp",
    "Destination Port",
    "Total Length of Fwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Init_Win_bytes_forward",
    "min_seg_size_forward",
    "binary_prediction",
    "iso_score",
    "classifier_confidence",
    "reason",
]

# Feature names in canonical order (must match preprocess.FEATURE_ORDER)
_FEATURE_NAMES = [
    "Destination Port",
    "Total Length of Fwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Init_Win_bytes_forward",
    "min_seg_size_forward",
]

# Binary label the main_detector uses for benign traffic
_BENIGN_LABEL = "BENIGN"


def _ensure_dirs() -> None:
    """Create data directories if they do not already exist."""
    for d in (_UNKNOWN_DIR, _BENIGN_DIR, _KNOWN_DIR):
        d.mkdir(parents=True, exist_ok=True)


class Predictor:
    """
    Wraps the full IDS inference pipeline.

    Parameters
    ----------
    models : dict[str, Any]
        Dictionary returned by ``ModelLoader.load_all()``.
        Expected keys: main_detector, unknown_detector, attack_classifier,
                        power_transform, scaler, label_encoder.
    """

    def __init__(self, models: dict[str, Any]) -> None:
        self._main_detector:     Any = models["main_detector"]
        self._unknown_detector:  Any = models["unknown_detector"]
        self._attack_classifier: Any = models["attack_classifier"]
        self._power_transform:   Any = models["power_transform"]
        self._scaler:            Any = models["scaler"]
        self._label_encoder:     Any = models["label_encoder"]
        _ensure_dirs()

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def predict(self, raw_features: list[float]) -> PredictionResponse:
        """
        Run the full IDS inference pipeline on a single feature vector.

        Parameters
        ----------
        raw_features : list[float]
            Values in canonical FEATURE_ORDER.

        Returns
        -------
        PredictionResponse
            Structured prediction result.
        """
        # ── Step 1: Preprocess ──────────────────────────────────────────
        X = preprocess(raw_features, self._power_transform, self._scaler)

        # ── Step 2: Binary detection ────────────────────────────────────
        binary_label, binary_confidence = self._binary_detect(X)
        logger.info(
            "Binary detection → %s  (confidence=%.4f)", binary_label, binary_confidence
        )

        if binary_label == _BENIGN_LABEL:
            # ── Stage 2: Isolation Forest anomaly check ─────────────────
            iso_score = self._iso_score(X)
            is_anomaly = iso_score < ISO_SCORE_THRESHOLD
            logger.info(
                "IsolationForest score=%.4f  threshold=%.4f  anomaly=%s",
                iso_score, ISO_SCORE_THRESHOLD, is_anomaly,
            )

            if is_anomaly:
                # Looks benign to main detector but suspicious to IsoForest
                self._save_unknown(
                    raw_features,
                    binary_prediction="BENIGN",
                    iso_score=iso_score,
                    classifier_confidence=None,
                    reason="isolation_forest_anomaly",
                )
                logger.warning("UNKNOWN_ATTACK detected via IsolationForest.")
                return PredictionResponse(
                    status="UNKNOWN_ATTACK",
                    unknown=True,
                    attack_type=None,
                    confidence=None,
                )

            logger.info("Traffic classified as BENIGN.")
            return PredictionResponse(
                status="BENIGN",
                unknown=False,
                attack_type=None,
                confidence=round(binary_confidence, 4),
            )

        else:
            # ── Stage 3: Attack classification + confidence gate ────────
            attack_type, attack_confidence = self._classify_attack(X)
            logger.info(
                "Attack classifier → %s  (confidence=%.4f)",
                attack_type, attack_confidence,
            )

            if attack_confidence < CONFIDENCE_THRESHOLD:
                # Classifier is unsure — flag as unknown rather than guess
                self._save_unknown(
                    raw_features,
                    binary_prediction="ATTACK",
                    iso_score=None,
                    classifier_confidence=attack_confidence,
                    reason=f"low_classifier_confidence_{attack_confidence:.4f}_<_{CONFIDENCE_THRESHOLD}",
                )
                logger.warning(
                    "UNKNOWN_ATTACK: classifier confidence %.4f < threshold %.4f",
                    attack_confidence, CONFIDENCE_THRESHOLD,
                )
                return PredictionResponse(
                    status="UNKNOWN_ATTACK",
                    unknown=True,
                    attack_type=None,
                    confidence=round(attack_confidence, 4),
                )

            logger.info("Attack classified as: %s", attack_type)
            return PredictionResponse(
                status="ATTACK",
                unknown=False,
                attack_type=attack_type,
                confidence=round(attack_confidence, 4),
            )

    # ------------------------------------------------------------------
    # Private inference helpers
    # ------------------------------------------------------------------

    def _binary_detect(self, X: np.ndarray) -> tuple[str, float]:
        """Run the binary classifier and return (label, confidence)."""
        raw_pred = self._main_detector.predict(X)[0]
        label = _BENIGN_LABEL if str(raw_pred) in ("0", "BENIGN") else "ATTACK"
        confidence = self._get_proba_confidence(self._main_detector, X, raw_pred)
        return label, confidence

    def _iso_score(self, X: np.ndarray) -> float:
        """
        Return the IsolationForest decision_function score.

        Positive  → inlier  (normal / benign)
        Negative  → outlier (anomaly / suspicious)
        """
        try:
            return float(self._unknown_detector.decision_function(X)[0])
        except AttributeError:
            # Some detectors only expose predict
            pred = self._unknown_detector.predict(X)[0]
            return 1.0 if int(pred) == 1 else -1.0

    def _classify_attack(self, X: np.ndarray) -> tuple[str, float]:
        """
        Run multi-class attack classifier with confidence gating.

        Returns the decoded attack type and the max class probability.
        If the model doesn't expose predict_proba, falls back to
        decision_function and normalises the score.
        """
        try:
            probs = self._attack_classifier.predict_proba(X)[0]   # shape: (n_classes,)
            max_confidence = float(np.max(probs))
            pred_idx       = int(np.argmax(probs))
        except AttributeError:
            # SVM-like model without predict_proba
            raw_pred = self._attack_classifier.predict(X)[0]
            pred_idx = int(raw_pred)
            max_confidence = 1.0   # No probability available — treat as confident

        # Decode numeric class index → string label
        try:
            attack_type = str(self._label_encoder.inverse_transform([pred_idx])[0])
        except Exception:
            attack_type = str(pred_idx)

        return attack_type, max_confidence

    # ------------------------------------------------------------------
    # Data persistence
    # ------------------------------------------------------------------

    def _save_unknown(
        self,
        raw_features: list[float],
        binary_prediction: str,
        iso_score: float | None,
        classifier_confidence: float | None,
        reason: str,
    ) -> None:
        """
        Append an UNKNOWN_ATTACK sample to  data/unknown_attacks/unknown_attacks.csv

        This file becomes the zero-day / future-retraining dataset.
        """
        try:
            write_header = not _UNKNOWN_CSV.exists()
            with _UNKNOWN_CSV.open("a", newline="") as fh:
                writer = csv.writer(fh)
                if write_header:
                    writer.writerow(_CSV_HEADER)

                row = (
                    [datetime.now(timezone.utc).isoformat()]
                    + [round(v, 6) for v in raw_features]
                    + [
                        binary_prediction,
                        f"{iso_score:.6f}" if iso_score is not None else "",
                        f"{classifier_confidence:.6f}" if classifier_confidence is not None else "",
                        reason,
                    ]
                )
                writer.writerow(row)
            logger.debug("Unknown traffic appended to %s", _UNKNOWN_CSV)
        except Exception as exc:
            # Non-fatal — log but never crash the prediction response
            logger.error("Failed to save unknown traffic to CSV: %s", exc)

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    @staticmethod
    def _get_proba_confidence(model: Any, X: np.ndarray, prediction: Any) -> float:
        """Return confidence probability for the predicted class."""
        try:
            proba = model.predict_proba(X)[0]
            classes = list(model.classes_)
            idx = classes.index(prediction)
            return float(proba[idx])
        except (AttributeError, ValueError):
            pass
        try:
            df = model.decision_function(X)[0]
            if np.ndim(df) == 0:
                return float(np.clip((float(df) + 1) / 2, 0.0, 1.0))
            return float(np.max(df))
        except AttributeError:
            pass
        return 1.0
