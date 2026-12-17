# syntax=docker/dockerfile:1
# Container one-shot non-root pre-compilato per il deploy offline su chain-net (Besu QBFT)
# hadolint ignore=DL3007
FROM ghcr.io/foundry-rs/foundry:latest

USER root
RUN mkdir -p /app /work/contracts && chown -R foundry:foundry /app /work/contracts

USER foundry
WORKDIR /app

COPY --chown=foundry:foundry foundry.toml .solhint.json ./
COPY --chown=foundry:foundry src ./src
COPY --chown=foundry:foundry script ./script

RUN if [ ! -d lib/forge-std ]; then \
      forge install --no-git foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts primus-labs/zktls-contracts; \
    fi && \
    forge build

COPY --chown=foundry:foundry entrypoint-deploy.sh /usr/local/bin/entrypoint-deploy.sh

ENTRYPOINT ["/bin/sh", "/usr/local/bin/entrypoint-deploy.sh"]
