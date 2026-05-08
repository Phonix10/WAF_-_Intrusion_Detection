# AI-Powered WAF / Intrusion Detection Platform

A complete production-grade Web Application Firewall (WAF) and Intrusion Detection System (IDS) powered by Machine Learning (XGBoost, Isolation Forest) and Explainable AI (SHAP). 

This platform uses a multi-stage ML pipeline to detect anomalies, classify known attacks, and identify zero-day vulnerabilities in network traffic.

## Features

1. **Anomaly Detection**: Uses Isolation Forest to detect unknown patterns and zero-day attacks.
2. **Attack Classification**: Uses XGBoost to classify specific attack types (DDoS, PortScan, SQL Injection, XSS, etc.).
3. **Unknown Attack Handling**: Automatically captures and logs suspicious traffic for future retraining.
4. **Auto WAF Rule Generation**: Generates automated, human-readable JSON rules based on detected anomalies.
5. **Explainability (SHAP)**: Provides feature importance and explanations for why a request was flagged.
6. **Real-Time Dashboard**: A Streamlit dashboard for monitoring traffic, viewing metrics, managing rules, and analyzing threats.
7. **Production APIs**: Fast and asynchronous REST APIs built with FastAPI.

## Architecture

1. **Traffic Flow**: 
   Features → Preprocessing → Main Detector
   - If Benign → Unknown Detector (Isolation Forest) → Anomaly? Generate Rule & UNKNOWN_ATTACK.
   - If Attack → Attack Classifier (XGBoost) → Low Confidence? Generate Rule & UNKNOWN_ATTACK. High Confidence? Specific ATTACK.

## Prerequisites

- Python 3.10+
- Models pre-trained and placed in `backend/models/`

## Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

## Running the Platform

1. **Start the FastAPI Backend**:
```bash
cd backend
set PYTHONPATH=..
uvicorn app.main:app --reload
```
The API will be available at `http://127.0.0.1:8000`.

2. **Start the Streamlit Dashboard**:
```bash
set PYTHONPATH=backend
streamlit run dashboard/dashboard.py
```
The Dashboard will be available at `http://127.0.0.1:8501`.

## Docker Integration

Run the complete platform using Docker Compose:

```bash
docker-compose up --build
```
