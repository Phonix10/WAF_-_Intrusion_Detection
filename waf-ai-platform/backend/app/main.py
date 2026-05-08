from fastapi import FastAPI, HTTPException, UploadFile, File, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from typing import List
import pandas as pd
import io
import numpy as np
from app.schemas import (
    TrafficFeatures, PredictionResponse, BatchPredictionResponse, 
    HealthResponse, MetricsResponse
)
from app.predictor import predictor
from app.rule_engine import rule_engine
from app.logger import logger
from app.model_loader import model_loader
import os
from app.config import config

app = FastAPI(
    title="AI-Powered WAF / IDS API",
    description="Production-grade AI-powered Intrusion Detection System and WAF.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup_event():
    logger.info("Starting up AI WAF / IDS platform...")
    if not model_loader.main_detector:
        logger.error("Models not loaded properly.")
    else:
        logger.info("Models are ready for inference.")

@app.get("/health", response_model=HealthResponse)
async def health_check():
    models_loaded = all([
        model_loader.main_detector is not None,
        model_loader.unknown_detector is not None,
        model_loader.attack_classifier is not None
    ])
    return HealthResponse(
        status="healthy" if models_loaded else "unhealthy",
        models_loaded=models_loaded
    )

@app.get("/metrics", response_model=MetricsResponse)
async def get_metrics():
    # In a real scenario, these would be read from a database or cache
    # We will compute basic metrics from the CSV file
    try:
        if os.path.exists(os.path.join(config.LOGS_DIR, "predictions.csv")):
            df = pd.read_csv(os.path.join(config.LOGS_DIR, "predictions.csv"))
            total = len(df)
            attacks = len(df[df["status"] == "ATTACK"])
            benign = len(df[df["status"] == "BENIGN"])
            unknowns = len(df[df["status"] == "UNKNOWN_ATTACK"])
            detection_rate = (attacks + unknowns) / total if total > 0 else 0
            
            # Simulated false positive rate
            fpr = 0.01

            return MetricsResponse(
                total_requests=total,
                attack_count=attacks,
                benign_count=benign,
                unknown_attacks=unknowns,
                detection_rate=round(detection_rate, 4),
                false_positive_rate=fpr
            )
    except Exception as e:
        logger.error(f"Error reading metrics: {e}")
        
    return MetricsResponse(
        total_requests=0, attack_count=0, benign_count=0, 
        unknown_attacks=0, detection_rate=0.0, false_positive_rate=0.0
    )

@app.get("/rules")
async def get_rules():
    return rule_engine.get_all_rules()

@app.get("/logs")
async def get_logs(log_type: str = "predictions", limit: int = 100):
    filepath = os.path.join(config.LOGS_DIR, f"{log_type}.csv")
    if os.path.exists(filepath):
        try:
            df = pd.read_csv(filepath)
            return df.tail(limit).to_dict(orient="records")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    raise HTTPException(status_code=404, detail="Log file not found.")

@app.get("/summary")
async def get_summary():
    try:
        filepath = os.path.join(config.LOGS_DIR, "predictions.csv")
        if os.path.exists(filepath):
            df = pd.read_csv(filepath)
            total = len(df)
            attacks = len(df[df["status"] == "ATTACK"])
            benign = len(df[df["status"] == "BENIGN"])
            unknowns = len(df[df["status"] == "UNKNOWN_ATTACK"])
            detection_rate = (attacks + unknowns) / total if total > 0 else 0
            
            threat_level = "LOW"
            if attacks + unknowns > 100: threat_level = "CRITICAL"
            elif attacks + unknowns > 10: threat_level = "HIGH"

            return {
                "total_requests": total,
                "attacks": attacks,
                "benign": benign,
                "unknowns": unknowns,
                "detection_rate": round(detection_rate, 4),
                "threat_level": threat_level
            }
    except Exception as e:
        logger.error(f"Error reading summary: {e}")
    return {"total_requests": 0, "attacks": 0, "benign": 0, "unknowns": 0, "detection_rate": 0, "threat_level": "SAFE"}

@app.get("/attack-types")
async def get_attack_types():
    filepath = os.path.join(config.LOGS_DIR, "predictions.csv")
    if os.path.exists(filepath):
        try:
            df = pd.read_csv(filepath)
            attacks_df = df[df["status"] == "ATTACK"]
            if not attacks_df.empty and "attack_type" in attacks_df.columns:
                counts = attacks_df["attack_type"].value_counts().reset_index()
                counts.columns = ["attack_type", "count"]
                
                def get_severity(atk):
                    atk = str(atk).upper()
                    if any(x in atk for x in ["DDOS", "DOS", "BRUTE", "SQL"]): return "CRITICAL"
                    if any(x in atk for x in ["SCAN", "XSS", "INFILTRATION"]): return "HIGH"
                    return "MEDIUM"
                
                counts["severity"] = counts["attack_type"].apply(get_severity)
                return counts.to_dict(orient="records")
        except Exception as e:
            logger.error(f"Error reading attack types: {e}")
    return []

@app.get("/attack-details/{attack_type}")
async def get_attack_details(attack_type: str):
    filepath = os.path.join(config.LOGS_DIR, "predictions.csv")
    if os.path.exists(filepath):
        df = pd.read_csv(filepath)
        details = df[(df["status"] == "ATTACK") & (df["attack_type"] == attack_type)]
        return details.tail(50).fillna("").to_dict(orient="records")
    return []

@app.get("/unknown-attacks")
async def get_unknown_attacks():
    filepath = os.path.join(config.LOGS_DIR, "predictions.csv")
    if os.path.exists(filepath):
        df = pd.read_csv(filepath)
        unknowns = df[df["status"] == "UNKNOWN_ATTACK"]
        return unknowns.tail(50).fillna("").to_dict(orient="records")
    return []

@app.post("/predict", response_model=PredictionResponse)
async def predict(features: TrafficFeatures):
    try:
        return predictor.predict(features)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/predict-batch", response_model=BatchPredictionResponse)
async def predict_batch(features_list: List[TrafficFeatures]):
    try:
        predictions = [predictor.predict(f) for f in features_list]
        return BatchPredictionResponse(predictions=predictions)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

def process_dataframe_background(df: pd.DataFrame):
    for _, row in df.iterrows():
        try:
            features = TrafficFeatures(**row.to_dict())
            predictor.predict(features)
        except Exception:
            pass # Skip invalid rows silently in the background

@app.post("/upload-files")
async def upload_files(background_tasks: BackgroundTasks, files: List[UploadFile] = File(...)):
    total_queued = 0
    
    for file in files:
        if not (file.filename.endswith(".csv") or file.filename.endswith(".xlsx") or file.filename.endswith(".xls")):
            continue # Skip unsupported files

        try:
            contents = await file.read()
            
            # File size limit check (500MB)
            if len(contents) > 500 * 1024 * 1024:
                raise HTTPException(status_code=413, detail=f"File {file.filename} exceeds the 500MB size limit.")
                
            if file.filename.endswith(".csv"):
                df = pd.read_csv(io.StringIO(contents.decode("utf-8")))
            else:
                df = pd.read_excel(io.BytesIO(contents))
            
            # Clean column names (strip leading/trailing whitespaces)
            df.columns = df.columns.str.strip()
            
            # Handle infinite values and NaNs which crash the ML model
            df.replace([np.inf, -np.inf], np.nan, inplace=True)
            df.dropna(inplace=True)
            
            total_queued += len(df)
            
            # Process all rows in the background to prevent timeouts
            background_tasks.add_task(process_dataframe_background, df)
            
        except HTTPException as he:
            raise he
        except Exception as e:
            logger.error(f"Error processing file {file.filename}: {str(e)}")
            raise HTTPException(status_code=400, detail=f"Validation error in {file.filename}: {str(e)}")

    return {"total_queued": total_queued, "message": "Processing in background"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
