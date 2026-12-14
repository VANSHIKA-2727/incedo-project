#!/bin/sh
# Run the dashboard from any working directory. AI is optional.
set -eu
cd "$(dirname "$0")/.."
if [ ! -x .venv/bin/python ]; then
    echo 'Create .venv and install requirements.txt first; see README.md.' >&2
    exit 1
fi
make
exec .venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 \
    --server.port "${TELECOM_PORT:-8501}" --browser.gatherUsageStats false
