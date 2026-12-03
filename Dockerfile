FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/keyvault
COPY pyproject.toml ./
COPY keyvault ./keyvault
RUN pip install --no-cache-dir ".[server]" && groupadd -g 10001 keyvault && useradd -u 10001 -g keyvault -M keyvault
USER 10001:10001
CMD ["keyvault-api"]
