"""
IDS Backend - Prediction Routes
================================
Defines the POST /predict endpoint. Models are retrieved from
``request.app.state.models`` (populated at startup) so there is no
per-request model loading.
"""

import logging

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.predictor import Predictor
from app.schemas import ErrorResponse, PredictionResponse, TrafficFeatures

logger = logging.getLogger("ids.routes.predict")

router = APIRouter()


@router.post(
    "/predict",
    response_model=PredictionResponse,
    status_code=status.HTTP_200_OK,
    summary="Run IDS prediction on network traffic features",
    description=(
        "Accepts a JSON payload containing 9 network-flow features and runs "
        "the full IDS inference pipeline:\n\n"
        "1. **Binary detection** — distinguishes Attack from Benign traffic.\n"
        "2. **Unknown anomaly detection** — flags zero-day / novel threats in "
        "traffic classified as Benign.\n"
        "3. **Attack classification** — identifies the specific attack category "
        "(DDoS, PortScan, etc.) for confirmed attacks.\n\n"
        "All responses include a `status` field and, where applicable, an "
        "`attack_type` and `confidence` score."
    ),
    responses={
        200: {
            "description": "Successful prediction",
            "content": {
                "application/json": {
                    "examples": {
                        "attack": {
                            "summary": "Attack detected",
                            "value": {
                                "status": "ATTACK",
                                "attack_type": "DDoS",
                                "unknown": False,
                                "confidence": 0.98,
                            },
                        },
                        "benign": {
                            "summary": "Benign traffic",
                            "value": {
                                "status": "BENIGN",
                                "unknown": False,
                                "confidence": 0.95,
                            },
                        },
                        "unknown_anomaly": {
                            "summary": "Unknown anomaly",
                            "value": {
                                "status": "UNKNOWN_ANOMALY",
                                "unknown": True,
                                "confidence": None,
                            },
                        },
                    }
                }
            },
        },
        422: {"description": "Validation error — malformed or missing features"},
        500: {"model": ErrorResponse, "description": "Internal prediction error"},
    },
)
async def predict(request: Request, body: TrafficFeatures) -> PredictionResponse:
    """
    **POST /predict**

    Submit a 9-feature network-flow vector to the IDS engine.

    - Field names must match exactly (including spaces and capitalisation).
    - All nine fields are required; extra fields are rejected.
    """
    # Retrieve models from app state (loaded once at startup)
    models: dict = request.app.state.models

    logger.info(
        "Prediction request received — port=%d  flow_bytes/s=%.2f",
        body.destination_port,
        body.flow_bytes_per_sec,
    )

    try:
        predictor = Predictor(models)
        result: PredictionResponse = predictor.predict(body.to_feature_list())
    except ValueError as exc:
        # Input validation issue caught inside the pipeline
        logger.warning("Validation error during prediction: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except RuntimeError as exc:
        # Pipeline / model execution error
        logger.error("Runtime error during prediction: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Prediction pipeline error: {exc}",
        ) from exc
    except Exception as exc:
        # Catch-all for unexpected errors
        logger.critical("Unexpected error during prediction: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred. Please contact the system administrator.",
        ) from exc

    logger.info(
        "Prediction complete — status=%s  attack_type=%s  confidence=%s",
        result.status,
        result.attack_type,
        result.confidence,
    )
    return result
