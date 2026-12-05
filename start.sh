#!/usr/bin/env bash
# Start Batfish and (unless APP_MODE=regex) Ollama, wait for their ports,
# initiate model warm-up in the background, then run Streamlit in the foreground.
set -uo pipefail
wait_for_port() {  # name, port, pid, tries
    local name="$1" port="$2" pid="$3" tries="$4"
    for _ in $(seq 1 "$tries"); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            echo "$name is listening on $port."
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "ERROR: $name exited during startup." >&2
            return 1
        fi
        sleep 2
    done
    echo "ERROR: $name did not open port $port within the startup timeout." >&2
    return 1
}
# --- Batfish ------------------------------------------------------------------
JAR="$(find / -maxdepth 3 -name allinone-bundle.jar -not -path '/proc/*' 2>/dev/null | head -n 1)"
if [ -z "$JAR" ]; then
    echo "ERROR: allinone-bundle.jar not found in the image." >&2
    exit 1
fi
BF_DIR="$(dirname "$JAR")"
mkdir -p /data/containers
echo "Starting Batfish from $BF_DIR ..."
(
    cd "$BF_DIR" && exec java \
        -XX:-UseCompressedOops \
        -XX:+UseContainerSupport \
        -XX:MaxRAMPercentage=50 \
        -cp allinone-bundle.jar \
        -Dlog4j.configurationFile=log4j2.yaml \
        org.batfish.allinone.Main \
        -runclient false \
        -loglevel warn \
        -coordinatorargs "-templatedirs questions -containerslocation /data/containers"
) &
BF_PID=$!
# --- Ollama -------------------------------------------------------------------
if [ "${APP_MODE:-hybrid}" != "regex" ]; then
    echo "Starting Ollama ..."
    ollama serve > /tmp/ollama.log 2>&1 &
    OL_PID=$!
    wait_for_port "Ollama" 11434 "$OL_PID" 60 || { cat /tmp/ollama.log >&2; exit 1; }
    # Load the model in the background so the first user waits less. num_ctx must
    # match llm.py, otherwise Ollama reloads the model on the first real request.
    curl -s http://127.0.0.1:11434/api/generate \
        -d "{\"model\": \"${OLLAMA_MODEL:-llama3.2:3b}\", \"prompt\": \"ok\", \"stream\": false, \"options\": {\"num_ctx\": 8192}}" \
        > /dev/null 2>&1 &
fi
wait_for_port "Batfish" 9996 "$BF_PID" 120 || exit 1

cd /app
PY="$(cat /etc/acl-copilot-python 2>/dev/null || echo python3)"
exec "$PY" -m streamlit run app.py \
    --server.port "${PORT:-7860}" \
    --server.address 0.0.0.0 \
    --server.headless true
