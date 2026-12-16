# Safe demo only. Build with demo_app/ as the context, never the repository root.
FROM python:3.14-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    TASK_HOST=0.0.0.0 TASK_DATABASE=/app/instance/tasks.sqlite3
WORKDIR /app
COPY requirements.txt ./
RUN apk upgrade --no-cache \
    && pip install --no-cache-dir --upgrade pip setuptools \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall --yes pip setuptools \
    && rm -rf /usr/local/lib/python3.14/ensurepip \
    && addgroup -g 10001 -S demo \
    && adduser -u 10001 -S -G demo -H demo \
    && mkdir /app/instance && chown demo:demo /app/instance
COPY --chown=demo:demo app.py ./
USER 10001:10001
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)" || exit 1
CMD ["python", "app.py"]
