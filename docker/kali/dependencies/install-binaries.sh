#!/usr/bin/env bash
# Binary tools not available via apt, Go, or pip
# Every block uses || echo "[!] skipped" so one failure never aborts the rest
set -euo pipefail

gh_latest_tag() { curl -sS "https://api.github.com/repos/$1/releases/latest" | grep '"tag_name"' | cut -d'"' -f4; }

# ── outguess (source build) ───────────────────────────────────────────────────
(apt-get install -y --no-install-recommends outguess 2>/dev/null) \
  || (apt-get install -y --no-install-recommends libgd-dev autoconf automake libtool 2>/dev/null \
      && git clone --depth=1 https://github.com/resurrecting-open-source-projects/outguess /tmp/outguess \
      && cd /tmp/outguess && autoreconf -i && ./configure && make \
      && cp outguess /usr/local/bin/ \
      && rm -rf /tmp/outguess) \
  || echo "[!] outguess skipped"

# ── hashpump (source build) ───────────────────────────────────────────────────
(git clone --depth=1 https://github.com/bwall/HashPump /tmp/hashpump \
  && cd /tmp/hashpump && make \
  && cp hashpump /usr/local/bin/ \
  && rm -rf /tmp/hashpump) \
  || echo "[!] hashpump skipped"

# ── RustScan ─────────────────────────────────────────────────────────────────
RUSTSCAN_VERSION="${RUSTSCAN_VERSION:-2.3.0}"
curl -sLo /tmp/rustscan.deb \
  "https://github.com/RustScan/RustScan/releases/download/${RUSTSCAN_VERSION}/rustscan_${RUSTSCAN_VERSION}_amd64.deb" \
  && dpkg -i /tmp/rustscan.deb && rm /tmp/rustscan.deb \
  || echo "[!] rustscan skipped"

# ── Feroxbuster (official install script) ────────────────────────────────────
curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh \
  | bash -s /usr/local/bin \
  || echo "[!] feroxbuster skipped"

# ── Trivy (official install script) ──────────────────────────────────────────
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
  | sh -s -- -b /usr/local/bin \
  || echo "[!] trivy skipped"

# ── kube-bench ───────────────────────────────────────────────────────────────
KB_TAG=$(gh_latest_tag aquasecurity/kube-bench) \
  && KB_VER=${KB_TAG#v} \
  && curl -sLo /tmp/kube-bench.deb \
       "https://github.com/aquasecurity/kube-bench/releases/download/${KB_TAG}/kube-bench_${KB_VER}_linux_amd64.deb" \
  && dpkg -i /tmp/kube-bench.deb && rm /tmp/kube-bench.deb \
  || echo "[!] kube-bench skipped"

# ── terrascan ────────────────────────────────────────────────────────────────
TS_TAG=$(gh_latest_tag tenable/terrascan) \
  && curl -sLo /tmp/terrascan.tar.gz \
       "https://github.com/tenable/terrascan/releases/download/${TS_TAG}/terrascan_${TS_TAG#v}_Linux_x86_64.tar.gz" \
  && tar -xz -C /usr/local/bin -f /tmp/terrascan.tar.gz terrascan \
  && chmod +x /usr/local/bin/terrascan && rm /tmp/terrascan.tar.gz \
  || echo "[!] terrascan skipped"

# ── x8 (HTTP parameter discovery) ────────────────────────────────────────────
(command -v cargo >/dev/null 2>&1 || (curl https://sh.rustup.rs -sSf | sh -s -- -y --no-modify-path \
  && export PATH="$HOME/.cargo/bin:$PATH")) \
  && export PATH="$HOME/.cargo/bin:$PATH" \
  && cargo install x8 \
  && cp "$HOME/.cargo/bin/x8" /usr/local/bin/x8 \
  || echo "[!] x8 skipped"

# ── pwninit ───────────────────────────────────────────────────────────────────
(command -v cargo >/dev/null 2>&1 || (curl https://sh.rustup.rs -sSf | sh -s -- -y --no-modify-path \
  && export PATH="$HOME/.cargo/bin:$PATH")) \
  && export PATH="$HOME/.cargo/bin:$PATH" \
  && cargo install pwninit \
  && cp "$HOME/.cargo/bin/pwninit" /usr/local/bin/pwninit \
  || echo "[!] pwninit skipped"

# ── docker-bench-security ────────────────────────────────────────────────────
git clone --depth=1 https://github.com/docker/docker-bench-security.git /opt/docker-bench-security \
  && ln -sf /opt/docker-bench-security/docker-bench-security.sh /usr/local/bin/docker-bench-security \
  || echo "[!] docker-bench-security skipped"

# ── libc-database ─────────────────────────────────────────────────────────────
git clone --depth=1 https://github.com/niklasb/libc-database /opt/libc-database \
  && printf '#!/bin/sh\n/opt/libc-database/find "$@"\n' > /usr/local/bin/libc-database \
  && chmod +x /usr/local/bin/libc-database \
  || echo "[!] libc-database skipped"

# ── stegsolve (Java jar + wrapper) ───────────────────────────────────────────
apt-get install -y --no-install-recommends default-jre-headless 2>/dev/null || true
SS_TAG=$(gh_latest_tag Giotino/stegsolve) \
  && curl -sLo /opt/stegsolve.jar \
       "https://github.com/Giotino/stegsolve/releases/download/${SS_TAG}/StegSolve.jar" \
  && printf '#!/bin/sh\njava -jar /opt/stegsolve.jar "$@"\n' > /usr/local/bin/stegsolve \
  && chmod +x /usr/local/bin/stegsolve \
  || echo "[!] stegsolve skipped"

# ── Ruby gems ─────────────────────────────────────────────────────────────────
gem install one_gadget --no-document 2>/dev/null || echo "[!] one_gadget skipped"
gem install zsteg     --no-document 2>/dev/null || echo "[!] zsteg skipped"

# ── Falco (runtime security — requires custom apt repo) ───────────────────────
(curl -fsSL https://falco.org/repo/falcosecurity-packages.asc \
    | gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg \
  && echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" \
    > /etc/apt/sources.list.d/falcosecurity.list \
  && apt-get update \
  && apt-get install -y --no-install-recommends falco \
  && rm -rf /var/lib/apt/lists/*) \
  || echo "[!] falco skipped"

# ── Nuclei templates ──────────────────────────────────────────────────────────
nuclei -update-templates 2>/dev/null || true

echo "[+] Binary tools done."
