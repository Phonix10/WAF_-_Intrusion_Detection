# 🛡️ AI-Powered WAF & Intrusion Detection System (IDS) Platform

A **production-ready** Intrusion Detection System (IDS) and Web Application Firewall (WAF) backend built with **Python 3.11+**, **FastAPI**, **Streamlit**, and **scikit-learn/XGBoost**.

This system accepts raw network-flow feature vectors, runs them through a multi-stage ML pipeline (including Isolation Forests for anomalies and XGBoost for attack classification), and provides a comprehensive real-time dashboard for SOC (Security Operations Center) monitoring.

---

## 🚀 What's New!
* **Multi-File Upload Support**: The platform now natively supports bulk uploading and processing of both `.csv` and `.xlsx` (Excel) files containing network traffic data.
* **Background Processing**: Large datasets are processed using background tasks, preventing API timeouts and ensuring the backend remains highly responsive.
* **Data Sanitization Engine**: Automatically cleans up column formatting, handles `NaN` values, and mitigates `inf` (infinite) values that would otherwise crash machine learning models.
* **Real-Time SOC Dashboard Updates**: Enhanced Streamlit dashboard with multi-file upload capabilities directly from the user interface, alongside live threat intelligence and SHAP-based explainability.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Project Structure](#project-structure)
- [Features](#features)
- [Inference Pipeline](#inference-pipeline)
- [API Reference](#api-reference)
- [Quick Start](#quick-start)
- [Docker Deployment](#docker-deployment)
- [Troubleshooting](#troubleshooting)

---

## Architecture Overview

```text
Network Traffic Files (.csv / .xlsx) or JSON Payloads
         │
         ▼
  ┌──────────────┐
  │ FastAPI App  │  (Async endpoints, Background Tasks)
  └──────┬───────┘
         │
         ▼
  ┌──────────────────────────────┐
  │  Preprocessing Pipeline      │
  │  Data Sanitization & Scaling │
  └──────┬───────────────────────┘
         │
         ▼
  ┌──────────────────────────────┐
  │  Stage 1: Binary Detector    │  main_detector.pkl
  │  (Attack / Benign)           │
  └──────┬───────────────────────┘
         │
    ┌────┴────┐
    │         │
  BENIGN   ATTACK
    │         │
    ▼         ▼
  ┌──────┐  ┌──────────────────────────┐
  │Stage │  │ Stage 3: Attack Classifier│  attack_classifier.pkl
  │  2   │  │ + LabelEncoder decode     │
  │Unknwn│  └──────────┬───────────────┘
  │detect│             │
  └──┬───┘             ▼
     │           { "status": "ATTACK",
     │             "attack_type": "DDoS",
     │             "confidence": 0.98 }
  ┌──┴──────────┐
  │ Anomaly?    │  unknown_detector.pkl
  └──┬──────────┘
```

---

## Project Structure

```text
waf_system/
│
├── app/                     ← Basic IDS Inference App
├── waf-ai-platform/         ← 🚀 FULL PLATFORM (API + Dashboard)
│   ├── backend/
│   │   ├── app/
│   │   │   ├── main.py      ← FastAPI application, File Uploads, Background processing
│   │   │   ├── predictor.py ← Multi-stage ML inference pipeline
│   │   │   ├── schemas.py   ← Pydantic validation models
│   │   │   ├── logger.py    ← Configured logging system
│   │   │   └── models/      ← Place your .pkl ML models here
│   │   ├── requirements.txt
│   │
│   ├── dashboard/
│   │   └── dashboard.py     ← Streamlit Real-Time SOC UI
│   │
│   ├── docker-compose.yml   ← Full stack container deployment
│   └── README.md
│
├── requirements.txt
└── README.md                ← You are here!
```

---

## Features

1. **Robust Data Ingestion**: Upload huge `.csv` or `.xlsx` files. The system automatically processes the network logs in the background.
2. **Anomaly Detection**: Uses an **Isolation Forest** algorithm to detect unknown patterns and potential zero-day attacks that bypass signature checks.
3. **Attack Classification**: Uses **XGBoost** to classify specific attack types (e.g., DDoS, PortScan, SQL Injection, XSS).
4. **Auto WAF Rule Generation**: Capable of generating human-readable JSON blocking rules when an unknown anomaly is detected.
5. **Explainable AI (SHAP)**: Understand *why* an attack was flagged by viewing feature importance metrics and charts.
6. **SOC Dashboard**: Monitor total requests, known attacks, zero-day anomalies, detection rates, and live traffic metrics using Streamlit and Plotly.

---

## Inference Pipeline

### Required Feature Vector (9 Features)

Whether using the JSON API or uploading CSV/Excel files, your data must map to the following features:

1. `Destination Port`
2. `Total Length of Fwd Packets`
3. `Fwd Packet Length Max`
4. `Fwd Packet Length Mean`
5. `Bwd Packet Length Std`
6. `Flow Bytes/s`
7. `Flow Packets/s`
8. `Init_Win_bytes_forward`
9. `min_seg_size_forward`

---

## API Reference

### `POST /upload-files`
Upload multiple CSV or Excel files for batch processing. The system uses background tasks to parse the data, handle `NaN`/`inf` values, and run the inference pipeline.

### `GET /health`
Returns service health status and model inventory.

### `POST /predict`
Run IDS prediction on a single network traffic feature vector.

### `GET /metrics` & `/summary`
Retrieve real-time statistics regarding attack counts, benign requests, detection rates, and threat levels.

*(Interactive Docs: Open `http://localhost:8000/docs` after starting the server)*

---

## Quick Start

### 1. Enter the AI Platform Directory
```bash
cd waf-ai-platform
```

### 2. Create and Activate a Virtual Environment
```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```
*(Make sure `openpyxl` is installed to support Excel processing!)*

### 4. Start the FastAPI Backend
```bash
cd backend
set PYTHONPATH=..
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
The API is now live at **`http://localhost:8000`**.

### 5. Start the Streamlit Dashboard
Open a **new terminal window**, activate your virtual environment, and run:
```bash
cd waf-ai-platform
set PYTHONPATH=backend
streamlit run dashboard/dashboard.py
```
The Real-Time Dashboard is now live at **`http://localhost:8501`**.

---

## Docker Deployment

To run the complete platform (Backend + Dashboard) using Docker Compose:

```bash
cd waf-ai-platform
docker-compose up --build
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `ModuleNotFoundError: No module named 'openpyxl'` | Run `pip install openpyxl` to enable Excel file parsing. |
| `FileNotFoundError: Required model file missing` | Ensure your `.pkl` files are placed inside `waf-ai-platform/backend/models/`. |
| `File ... exceeds the 500MB size limit` | Break your CSV/Excel into smaller chunks before uploading via the dashboard. |
| Model raises `ValueError` on dataset | Ensure your uploaded dataset doesn't have extreme values, and contains the required 9 features exactly. |

---

## License

MIT — see `LICENSE` for details.
