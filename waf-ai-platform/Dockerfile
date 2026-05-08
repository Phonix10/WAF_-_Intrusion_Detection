FROM python:3.10-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

ENV PYTHONPATH=/app/backend

# Expose ports for FastAPI and Streamlit
EXPOSE 8000 8501

# Command to run both services (typically better to use docker-compose, but we add a script here)
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8000 & streamlit run ../dashboard/dashboard.py --server.port 8501 --server.address 0.0.0.0"]
