"""
IDS Backend - Preprocessing Utilities
======================================
Applies the trained PowerTransformer → RobustScaler pipeline to a raw
feature vector before feeding it into any of the ML models.
"""

import logging
from typing import Any

import numpy as np

logger = logging.getLogger("ids.preprocess")

# Canonical feature order that ALL models were trained on
FEATURE_ORDER = [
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


def preprocess(features: list[float], power_transform: Any, scaler: Any) -> np.ndarray:
    """
    Transform a raw feature vector through the full preprocessing pipeline.

    Steps
    -----
    1. Convert to 2-D numpy array (1 sample × N features).
    2. Apply PowerTransformer  — stabilises variance and makes data more
       Gaussian-like (e.g. Yeo-Johnson transform).
    3. Apply RobustScaler      — centres and scales using median / IQR,
       robust to outliers in network traffic data.

    Parameters
    ----------
    features : list[float]
        Raw feature values in ``FEATURE_ORDER``.
    power_transform : sklearn.preprocessing.PowerTransformer (fitted)
        Pre-fitted PowerTransformer loaded from disk.
    scaler : sklearn.preprocessing.RobustScaler (fitted)
        Pre-fitted RobustScaler loaded from disk.

    Returns
    -------
    np.ndarray
        Shape (1, n_features) — ready to be passed to any ML model.

    Raises
    ------
    ValueError
        If the feature vector has an unexpected length.
    RuntimeError
        If the transformation step itself fails.
    """
    expected = len(FEATURE_ORDER)
    if len(features) != expected:
        raise ValueError(
            f"Feature vector length mismatch: expected {expected}, got {len(features)}. "
            f"Required order: {FEATURE_ORDER}"
        )

    try:
        X = np.array(features, dtype=np.float64).reshape(1, -1)
        logger.debug("Raw feature vector: %s", X)

        X_pt = power_transform.transform(X)
        logger.debug("After PowerTransformer: %s", X_pt)

        X_scaled = scaler.transform(X_pt)
        logger.debug("After RobustScaler: %s", X_scaled)

        return X_scaled

    except Exception as exc:
        raise RuntimeError(f"Preprocessing failed: {exc}") from exc
