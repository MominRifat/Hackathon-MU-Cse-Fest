# The platform image: the API (uvicorn) and the worker run from the same image.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY chabagan chabagan
COPY config config
COPY pset_final/fixtures pset_final/fixtures
ENV PYTHONUNBUFFERED=1 CHABAGAN_DB=/data/platform.db CHABAGAN_GITOPS_DIR=/data/gitops \
    CHABAGAN_NOTIFY_FILE=/data/notifications.jsonl CHABAGAN_WORKER=external
CMD ["python", "-m", "uvicorn", "chabagan.adapters.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
