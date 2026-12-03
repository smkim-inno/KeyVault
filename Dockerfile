FROM python:3.12-slim AS app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/keyvault
COPY pyproject.toml ./
COPY keyvault ./keyvault
RUN pip install --no-cache-dir ".[server]" && groupadd -g 10001 keyvault && useradd -u 10001 -g keyvault -M keyvault
USER 10001:10001
CMD ["keyvault-api"]

FROM app AS linux-tests
USER root
RUN pip install --no-cache-dir ".[runner]"
COPY --chown=10001:10001 tests /opt/keyvault/tests
USER 10001:10001
WORKDIR /tmp
RUN python -m unittest discover -s /opt/keyvault/tests -p test_web.py -v \
    && python -m unittest discover -s /opt/keyvault/tests -p test_mvp.py -v \
    && keyvault version > /tmp/tested-version

FROM app AS tested-dev
COPY --from=linux-tests /tmp/tested-version /opt/keyvault/tested-version

FROM app AS release
