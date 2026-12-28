FROM python:3.12-slim AS builder
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY schemas/ ./schemas/
COPY rules/ ./rules/
COPY src/ ./src/
RUN pip install --no-cache-dir build==1.6.1 && python -m build --wheel

FROM python:3.12-slim
WORKDIR /app
RUN useradd --create-home --shell /usr/sbin/nologin appuser
COPY --from=builder /build/dist/*.whl .
RUN pip install --no-cache-dir *.whl && rm *.whl
USER appuser
ENTRYPOINT ["koality-secret-scanner"]
CMD ["--help"]
