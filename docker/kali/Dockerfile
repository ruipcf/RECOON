FROM kalilinux/kali-rolling

ARG INSTALL_METASPLOIT=true
ARG INSTALL_GHIDRA=false
ARG GO_VERSION=1.23.5
ARG RUSTSCAN_VERSION=2.3.0

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/nyxstrike

# ── APT packages ──────────────────────────────────────────────────────────────
COPY dependencies/apt-packages.txt /tmp/apt-packages.txt
# python3 is required for the venv — install it explicitly first so mirror 404s
# on unrelated packages cannot silently cause the venv creation to fail later.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --fix-missing \
         python3 python3-pip python3-venv python3-dev \
    && rm -rf /var/lib/apt/lists/*

RUN apt-get update \
    && PKGS=$(grep -v '^\s*#' /tmp/apt-packages.txt | grep -v '^\s*$' | tr '\n' ' ') \
    && apt-get install -y --no-install-recommends --fix-missing $PKGS 2>/dev/null \
    || (echo "[!] Batch install failed, retrying per-package..." \
        && grep -v '^\s*#' /tmp/apt-packages.txt | grep -v '^\s*$' | \
           while read -r pkg; do \
             apt-get install -y --no-install-recommends --fix-missing "$pkg" 2>/dev/null \
             || echo "[!] $pkg not found, skipping"; \
           done) \
    && rm -rf /var/lib/apt/lists/* /tmp/apt-packages.txt

# ── Metasploit (optional, ~1.5 GB) ───────────────────────────────────────────
# libgomp1 (gcc-16) can 404 on http.kali.org — pull from the kali.download CDN first
RUN [ "$INSTALL_METASPLOIT" = "true" ] \
    && apt-get update \
    && (dpkg -s libgomp1 >/dev/null 2>&1 \
        || curl -fsSL "http://kali.download/kali/pool/main/g/gcc-16/libgomp1_16-20260322-1_amd64.deb" \
             -o /tmp/libgomp1.deb && dpkg -i /tmp/libgomp1.deb && rm /tmp/libgomp1.deb) \
    && apt-get install -y --no-install-recommends metasploit-framework \
    && rm -rf /var/lib/apt/lists/* || true

# ── Go + Go tools ─────────────────────────────────────────────────────────────
RUN curl -sLo /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
    && tar -C /usr/local -xzf /tmp/go.tar.gz && rm /tmp/go.tar.gz

ENV GOPATH="/root/go"
ENV PATH="/usr/local/go/bin:/root/go/bin:${PATH}"

COPY dependencies/go-tools.txt /tmp/go-tools.txt
RUN grep -v '^#' /tmp/go-tools.txt | grep -v '^$' | \
    xargs -I{} sh -c 'go install -v {} 2>/dev/null || true'

# ── Binary releases + gems ────────────────────────────────────────────────────
COPY dependencies/install-binaries.sh /tmp/install-binaries.sh
RUN chmod +x /tmp/install-binaries.sh \
    && RUSTSCAN_VERSION=${RUSTSCAN_VERSION} /tmp/install-binaries.sh \
    && rm /tmp/install-binaries.sh

# ── Python tools (system-wide, BEFORE project venv to avoid dep conflicts) ───
COPY dependencies/requirements-tools.txt /tmp/requirements-tools.txt
RUN grep -v '^\s*#' /tmp/requirements-tools.txt | grep -v '^\s*$' | \
    while read -r pkg; do \
      pip3 install --break-system-packages --no-cache-dir "$pkg" \
      || echo "[!] $pkg skipped"; \
    done \
    && rm /tmp/requirements-tools.txt

# ── vulnx (not on PyPI – install from source) ────────────────────────────────
RUN git clone --depth=1 https://github.com/anouarbensaad/vulnx /opt/vulnx \
    && pip3 install --break-system-packages --no-cache-dir -r /opt/vulnx/requirements.txt 2>/dev/null || true \
    && ln -sf /opt/vulnx/vulnx /usr/local/bin/vulnx \
    && chmod +x /opt/vulnx/vulnx || echo "[!] vulnx skipped"

# ── Ghidra (optional, ~500 MB) ────────────────────────────────────────────────
RUN if [ "$INSTALL_GHIDRA" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk \
      && rm -rf /var/lib/apt/lists/* \
      && curl -sLo /tmp/ghidra.zip \
           "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.1.2_build/ghidra_11.1.2_PUBLIC_20240709.zip" \
      && unzip -q /tmp/ghidra.zip -d /opt/ \
      && ln -s /opt/ghidra_*/support/analyzeHeadless /usr/local/bin/ghidra \
      && rm /tmp/ghidra.zip; fi

# ── Clone nyxstrike-community + project venv ──────────────────────────────────
# Pinned: NyxStrike 1.5.0
ARG NYXSTRIKE_COMMIT=74ee67db880ff9f0e9410e0b6264aaa1a0ee1d81
RUN git clone https://github.com/CommonHuman-Lab/nyxstrike /opt/nyxstrike \
    && git -C /opt/nyxstrike checkout ${NYXSTRIKE_COMMIT} \
    && python3 -m venv /opt/nyxstrike/venv \
    && /opt/nyxstrike/venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/nyxstrike/venv/bin/pip install -r /opt/nyxstrike/dependencies/requirements.txt \
    && /opt/nyxstrike/venv/bin/pip install pymysql \
    && ln -sf /opt/nyxstrike/venv/bin/vol /opt/nyxstrike/venv/bin/volatility 2>/dev/null || true

# ── Runtime ───────────────────────────────────────────────────────────────────
ENV PATH="/opt/nyxstrike/venv/bin:/usr/local/bin:${PATH}"
ENV NYXSTRIKE_HOST=0.0.0.0
ENV NYXSTRIKE_PORT=8888
ENV NYXSTRIKE_DATA_DIR=/opt/nyxstrike/.nyxstrike_data
ENV CHROMIUM_FLAGS="--no-sandbox --disable-dev-shm-usage --headless"

VOLUME ["/opt/nyxstrike/.nyxstrike_data"]
EXPOSE 8888
EXPOSE 8090

COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=5 \
    CMD curl -sf "http://localhost:${NYXSTRIKE_PORT}/health" || exit 1

ENTRYPOINT ["/docker-entrypoint.sh"]
