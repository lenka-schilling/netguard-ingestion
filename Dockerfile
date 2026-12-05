FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config ./config
COPY scripts ./scripts
COPY src ./src

RUN useradd --create-home netguard
USER netguard

CMD ["uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8000"]
