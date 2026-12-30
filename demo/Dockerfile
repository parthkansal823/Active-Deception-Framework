# The demonstration in a box, for a computer without Python 3.11 or with Windows:
#   docker build -f demo/Dockerfile -t adf-demo .
#   docker run --rm -p 8500:8500 adf-demo          then open http://127.0.0.1:8500
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY adf/ ./adf/
COPY config/ ./config/
COPY data/models/ ./data/models/
COPY demo/ ./demo/
RUN useradd --create-home --uid 10001 adf && chown -R adf:adf /app
USER adf
EXPOSE 8500
CMD ["python", "-m", "demo", "--host", "0.0.0.0"]
