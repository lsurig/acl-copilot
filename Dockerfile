# ACL Copilot - Hugging Face Docker Space (full version):
# Batfish server + Ollama (model baked in) + Streamlit app, one container.
#
# Base image: batfish/allinone contains Java, the Batfish server
# (allinone-bundle.jar + question templates) and a Python with a pybatfish
# client that matches the server version.
#
# Pinned by digest for reproducibility. batfish/allinone publishes only
# nightly "test-YYYY.MM.DD.NNNN" builds plus "latest"; the tag below is for
# readability, the digest is what Docker actually pulls. To move to a newer
# Batfish, change both, rebuild, and re-run the live Batfish tests.
ARG BATFISH_IMAGE=batfish/allinone:test-2026.12.04.3957@sha256:646d8a182367070f9601351027af2017b8e429a73aba6c4be765882b1389e699
FROM ${BATFISH_IMAGE}

USER root

# --- Ollama -----------------------------------------------------------------
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates zstd \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL https://ollama.com/install.sh | sh

# Single source of truth for the model: this ARG is baked into the image, exported
# as OLLAMA_MODEL below, and read by llm.py (DEFAULT_MODEL). Keep it equal to
# llm.FALLBACK_MODEL (checked by test_runtime_config.py).
ARG OLLAMA_MODEL=llama3.2:3b
ENV OLLAMA_MODELS=/opt/ollama/models
RUN mkdir -p "$OLLAMA_MODELS" \
    && (ollama serve > /tmp/ollama-build.log 2>&1 &) \
    && for i in $(seq 1 30); do curl -sf http://127.0.0.1:11434/api/tags > /dev/null && break; sleep 1; done \
    && ollama pull "$OLLAMA_MODEL" \
    && chmod -R a+rwX /opt/ollama

# --- App ----------------------------------------------------------------------
# Install requirements.txt into the Python that already has pybatfish. The bundled
# pybatfish satisfies "pybatfish>=0.36", so pip keeps it and the client stays
# matched to the server. Graphviz: the topology is a DOT string rendered by
# Streamlit in the browser, so no system Graphviz executable is installed.
COPY requirements.txt /tmp/requirements.txt
RUN set -eux; \
    PY=""; \
    for c in /opt/venv/bin/python3 /opt/venv/bin/python python3; do \
        if command -v "$c" >/dev/null 2>&1 && "$c" -c "import pybatfish" 2>/dev/null; then \
            PY="$(command -v "$c")"; break; \
        fi; \
    done; \
    if [ -z "$PY" ]; then echo "No Python with pybatfish found in the base image" >&2; exit 1; fi; \
    echo "Using $PY"; echo "$PY" > /etc/acl-copilot-python; \
    "$PY" -m pip --version \
        || "$PY" -m ensurepip --upgrade \
        || curl -fsSL https://bootstrap.pypa.io/get-pip.py | "$PY" - --break-system-packages; \
    "$PY" -c "import pybatfish; print('bundled pybatfish', pybatfish.__version__)"; \
    "$PY" -m pip install --no-cache-dir --break-system-packages -r /tmp/requirements.txt; \
    "$PY" -c "import streamlit, pybatfish, pandas, requests, graphviz; print('deps ok; pybatfish', pybatfish.__version__)"

WORKDIR /app
COPY --chown=1000:1000 . /app
RUN chmod +x /app/start.sh

# APP_MODE: hybrid (LLM + regex cross-check). Use "regex" for a no-LLM demo.
# OLLAMA_URL / OLLAMA_MODEL override the defaults in llm.py.
# HOME=/data: world-writable in the base image (Batfish, Ollama keys, Streamlit).
ENV APP_MODE=hybrid \
    OLLAMA_MODEL=${OLLAMA_MODEL} \
    OLLAMA_URL=http://127.0.0.1:11434/api/chat \
    OLLAMA_HOST=127.0.0.1:11434 \
    OLLAMA_KEEP_ALIVE=-1 \
    OLLAMA_NUM_PARALLEL=1 \
    OLLAMA_NOPRUNE=1 \
    BATFISH_HOST=localhost \
    HOME=/data \
    PATH=/opt/venv/bin:$PATH \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    HOSTED_NOTE="Hosted demo on shared CPU: the LLM step can take 10-60 s, longer on the first request after the Space wakes up."

# Hugging Face runs Docker Spaces as user ID 1000; do the same locally.
USER 1000

EXPOSE 7860

# Replaces the base image's wrapper.sh (which starts Jupyter, not needed here).
ENTRYPOINT ["/app/start.sh"]
