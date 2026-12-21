FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    build-essential \
    pkg-config \
    libnotify-bin \
    systemd \
    && rm -rf /var/lib/apt/lists/*

# Install Rust toolchain for sandboxed CI/integration verification
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /workspace
COPY . .

# Build and run the test suite + simulated junk sandbox smoke check
RUN cargo test --workspace
RUN mkdir -p /root/.cache/thumbnails/normal /root/.local/share/Trash/files /root/.local/share/Trash/info \
    && dd if=/dev/zero of=/root/.cache/thumbnails/normal/fake.png bs=1024 count=64 status=none \
    && cargo run --quiet -p clean-sys-cli -- scan --module cache --json \
    && cargo run --quiet -p clean-sys-cli -- clean --module cache --auto-safe \
    && test ! -e /root/.cache/thumbnails/normal/fake.png
