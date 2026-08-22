# SOC alert triage + MCP security gateway
# One image; role is selected at runtime (GATEWAY_ROLE / --role).

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY alert_tools.py llm.py main.py mcp_client.py mcp_connection.py mcp_server.py prompts.py utils.py sample_alert.json ./
COPY gateway/ ./gateway/

# Secrets come from runtime env / compose — not baked into the image.
# Default entry runs the MCP path; override command or GATEWAY_ROLE per service.
CMD ["python", "main.py", "--mcp", "--alert", "sample_alert.json"]
