"""
IDS Backend - Pydantic Schemas
==============================
Request / Response data models with strict typing and field validation.
Pydantic v2-compatible.
"""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


# ---------------------------------------------------------------------------
# Request schema
# ---------------------------------------------------------------------------

class TrafficFeatures(BaseModel):
    """
    Network traffic feature vector expected by the IDS ML pipeline.

    All nine features must be present; no extra fields are accepted.
    """

    model_config = ConfigDict(
        # Reject any keys not declared in this model
        extra="forbid",
        # Allow population by field name only (no aliases)
        populate_by_name=True,
        json_schema_extra={
            "example": {
                "Destination Port": 80,
                "Total Length of Fwd Packets": 1000,
                "Fwd Packet Length Max": 500,
                "Fwd Packet Length Mean": 300,
                "Bwd Packet Length Std": 50,
                "Flow Bytes/s": 1000.0,
                "Flow Packets/s": 20.0,
                "Init_Win_bytes_forward": 100,
                "min_seg_size_forward": 10,
            }
        },
    )

    # ------------------------------------------------------------------
    # Feature fields — names preserved exactly as the models expect them
    # ------------------------------------------------------------------

    destination_port: int = Field(
        ...,
        alias="Destination Port",
        ge=0,
        le=65535,
        description="Destination TCP/UDP port number (0–65535).",
    )
    total_length_fwd_packets: float = Field(
        ...,
        alias="Total Length of Fwd Packets",
        ge=0,
        description="Total size of forward-direction packets (bytes).",
    )
    fwd_packet_length_max: float = Field(
        ...,
        alias="Fwd Packet Length Max",
        ge=0,
        description="Maximum size of a single forward packet (bytes).",
    )
    fwd_packet_length_mean: float = Field(
        ...,
        alias="Fwd Packet Length Mean",
        ge=0,
        description="Mean size of forward packets (bytes).",
    )
    bwd_packet_length_std: float = Field(
        ...,
        alias="Bwd Packet Length Std",
        ge=0,
        description="Standard deviation of backward packet lengths (bytes).",
    )
    flow_bytes_per_sec: float = Field(
        ...,
        alias="Flow Bytes/s",
        description="Flow throughput in bytes per second.",
    )
    flow_packets_per_sec: float = Field(
        ...,
        alias="Flow Packets/s",
        description="Flow rate in packets per second.",
    )
    init_win_bytes_forward: int = Field(
        ...,
        alias="Init_Win_bytes_forward",
        description="Initial TCP window size in the forward direction (bytes).",
    )
    min_seg_size_forward: int = Field(
        ...,
        alias="min_seg_size_forward",
        ge=0,
        description="Minimum TCP segment size in the forward direction (bytes).",
    )

    def to_feature_list(self) -> list[float]:
        """Return features in the canonical order expected by the ML pipeline."""
        return [
            float(self.destination_port),
            float(self.total_length_fwd_packets),
            float(self.fwd_packet_length_max),
            float(self.fwd_packet_length_mean),
            float(self.bwd_packet_length_std),
            float(self.flow_bytes_per_sec),
            float(self.flow_packets_per_sec),
            float(self.init_win_bytes_forward),
            float(self.min_seg_size_forward),
        ]


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------

class PredictionResponse(BaseModel):
    """Unified prediction response returned by POST /predict."""

    status: str = Field(
        ...,
        description=(
            "Prediction outcome: 'BENIGN', 'ATTACK', or 'UNKNOWN_ATTACK'.\n\n"
            "- **BENIGN** — traffic is classified as normal.\n"
            "- **ATTACK** — known attack type detected with high confidence.\n"
            "- **UNKNOWN_ATTACK** — suspicious traffic that either triggers the "
            "IsolationForest anomaly detector (benign path) or has classifier "
            "confidence below the threshold (attack path). Saved to "
            "`data/unknown_attacks/unknown_attacks.csv` for future retraining."
        ),
        examples=["ATTACK"],
    )
    unknown: bool = Field(
        ...,
        description=(
            "True when the sample is flagged as UNKNOWN_ATTACK "
            "(IsolationForest anomaly or low classifier confidence)."
        ),
    )
    attack_type: Optional[str] = Field(
        default=None,
        description="Decoded attack category (e.g. 'DDoS'). Only present when status='ATTACK'.",
        examples=["DDoS"],
    )
    confidence: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Model confidence score (0–1). "
            "For UNKNOWN_ATTACK via low-confidence path, this reflects the "
            "classifier's max probability (which was below the threshold)."
        ),
        examples=[0.98],
    )

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "summary": "Known attack detected",
                    "value": {
                        "status": "ATTACK",
                        "attack_type": "DDoS",
                        "unknown": False,
                        "confidence": 0.98,
                    },
                },
                {
                    "summary": "Benign traffic",
                    "value": {
                        "status": "BENIGN",
                        "unknown": False,
                        "confidence": 0.95,
                    },
                },
                {
                    "summary": "Unknown attack — IsolationForest anomaly (benign path)",
                    "value": {
                        "status": "UNKNOWN_ATTACK",
                        "unknown": True,
                        "attack_type": None,
                        "confidence": None,
                    },
                },
                {
                    "summary": "Unknown attack — low classifier confidence (attack path)",
                    "value": {
                        "status": "UNKNOWN_ATTACK",
                        "unknown": True,
                        "attack_type": None,
                        "confidence": 0.31,
                    },
                },
            ]
        }
    )


class HealthResponse(BaseModel):
    """Health check response schema."""

    status: str = Field(default="healthy", description="Service liveness status.")
    service: str = Field(..., description="Human-readable service name.")
    version: str = Field(..., description="API version string.")
    models_loaded: list[str] = Field(..., description="Names of all loaded ML artefacts.")
    model_count: int = Field(..., description="Number of loaded ML artefacts.")


class ErrorResponse(BaseModel):
    """Standard error response schema returned on 4xx / 5xx."""

    detail: str = Field(..., description="Human-readable error message.")
