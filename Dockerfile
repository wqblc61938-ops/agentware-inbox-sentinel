# Inbox Sentinel — zero-dependency demo image.
# Pure Python 3 standard library: nothing to pip install, no network needed.
FROM python:3.12-slim

WORKDIR /app
COPY . /app

# Default: one full unattended run over a fresh demo sandbox.
CMD ["python3", "src/main.py", "--demo"]

# Other things to try:
#   docker run --rm inbox-sentinel python3 -m unittest discover tests
#   docker run --rm inbox-sentinel python3 tests/run_trap_pack.py
#   docker run --rm inbox-sentinel python3 src/verify_trace.py traces/demo.jsonl
