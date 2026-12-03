#!/usr/bin/env bash
set -e

cd /opt/nyxstrike

echo "============================================"
echo "  NyxStrike AI - Community Edition"
echo "  Version: 1.1.2 - rootkitfox"
echo "============================================"
echo ""
echo "Host    : ${NYXSTRIKE_HOST:-0.0.0.0}"
echo "Port    : ${NYXSTRIKE_PORT:-8888}"
echo "Data dir: ${NYXSTRIKE_DATA_DIR:-.nyxstrike_data}"
echo ""

# Create data directory if missing
mkdir -p "${NYXSTRIKE_DATA_DIR:-.nyxstrike_data}"

# Start the Flask API server in background
echo "[*] Starting NyxStrike API server..."
python3 nyxstrike_server.py &
SERVER_PID=$!

# Wait for the server to be ready on localhost
echo "[*] Waiting for server to become ready..."
for i in $(seq 1 30); do
    if curl -sf "http://localhost:${NYXSTRIKE_PORT:-8888}/health" > /dev/null 2>&1; then
        echo "[+] Server is up and running."
        break
    fi
    sleep 1
done

# The server binds to 127.0.0.1 only. Expose it to the Docker network on port
# 8889 via socat so other containers (backend) can reach it without modifying
# the NyxStrike source.
PROXY_PORT="${NYXSTRIKE_PROXY_PORT:-8889}"
echo "[*] Starting socat proxy: 0.0.0.0:${PROXY_PORT} → 127.0.0.1:${NYXSTRIKE_PORT:-8888}..."
socat TCP4-LISTEN:${PROXY_PORT},reuseaddr,fork TCP4:127.0.0.1:${NYXSTRIKE_PORT:-8888} &
SOCAT_PID=$!

MCP_PROFILE="${MCP_PROFILE:-full}"
echo "[*] Starting NyxStrike MCP bridge (profile: ${MCP_PROFILE})..."
python3 nyxstrike_mcp.py \
    --server "http://localhost:${NYXSTRIKE_PORT:-8888}" \
    --profile "${MCP_PROFILE}" &
MCP_PID=$!

# Wait for MCP bridge port to accept connections (TCP check avoids 406 log noise)
echo "[*] Waiting for MCP bridge on port ${FASTMCP_PORT:-8090}..."
for i in $(seq 1 30); do
    if nc -z localhost "${FASTMCP_PORT:-8090}" 2>/dev/null; then
        echo "[+] MCP bridge is up (PID: ${MCP_PID})."
        break
    fi
    sleep 1
done

# Kill MCP bridge and socat proxy when Flask server exits so container stops cleanly
trap 'kill $MCP_PID $SOCAT_PID 2>/dev/null || true' EXIT

echo ""
echo "[+] NyxStrike is ready!"
echo "    Health (local)  : http://localhost:${NYXSTRIKE_PORT:-8888}/health"
echo "    Health (network): http://localhost:${PROXY_PORT}/health"
echo "    MCP             : http://localhost:${FASTMCP_PORT:-8090}/mcp"
echo ""

# Keep container alive; if the Flask server dies, exit (trap kills MCP bridge)
wait $SERVER_PID
