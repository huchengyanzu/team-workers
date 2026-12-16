FROM rust:1.94-bookworm AS quic
WORKDIR /build
COPY native/quic-rust/Cargo.toml native/quic-rust/Cargo.lock ./
COPY native/quic-rust/src ./src
RUN cargo build --locked --release

FROM node:24-bookworm-slim AS node
FROM python:3.13-slim-bookworm

# Docker selects the native image for amd64 / arm64. Keep the container policy unchanged.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# chroot(coreutils) + docker CLI 合并为一次 apt 调用，减少镜像层：
#   - coreutils 提供 chroot：exec 通道用它进入 /host 执行宿主命令；
#   - docker.io 只安装 CLI、不启动 daemon，配合挂载的 docker.sock 管理宿主 Docker。
RUN apt-get update \
 && apt-get install -y --no-install-recommends coreutils docker.io \
 && rm -rf /var/lib/apt/lists/*

# 与三端的第三方依赖保持一致；锁定版本便于 amd64 / arm64 复现
COPY requirements.txt requirements-p2p.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt -r /tmp/requirements-p2p.txt

RUN python -m pip --version && python -m venv /tmp/check-venv \
 && /tmp/check-venv/bin/python -m pip --version && rm -rf /tmp/check-venv \
 && node --version && npm --version && npx --version

WORKDIR /app

# 必须保留 prototype/ 目录结构：
# device.py 非 frozen 时 PROTOTYPE_DIR = 脚本目录.parent，从 parent import exec_server.py，
# 若把 ws_remote 源码平铺到 /app 会导致 import 失败。
COPY prototype /app/prototype
COPY --from=quic /build/target/release/team-workers-quic /app/prototype/ws_remote/team-workers-quic

COPY packaging/docker/docker-entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh && mkdir -p /config

ENV PYTHONUNBUFFERED=1 \
    SERVER_URL="" \
    DEVICE_ID="" \
    DEVICE_KEY="" \
    PLATFORM="nas-docker" \
    HOST_ROOT="/host" \
    ALLOWLIST="chroot,sh,bash,docker" \
    POLICY_MODE="enforce"

ENTRYPOINT ["/app/entrypoint.sh"]
