# syntax=docker/dockerfile:1
# Container one-shot non-root per il deploy offline su chain-net (Besu QBFT).
# Versioni pinnate (MC-CLU-SBOM-01): Foundry v1.11.0, forge-std v1.18.0, OpenZeppelin v5.7.0.
FROM ghcr.io/foundry-rs/foundry:v1.11.0

USER root
RUN mkdir -p /app /work/contracts && chown -R foundry:foundry /app /work/contracts

USER foundry
WORKDIR /app

COPY --chown=foundry:foundry foundry.toml .solhint.json ./
COPY --chown=foundry:foundry src ./src
COPY --chown=foundry:foundry script ./script

# La compilazione di verifica scarica solc nell'immagine; gli artefatti non restano in /app (rootfs read_only a runtime:
# `entrypoint-deploy.sh` ricompila su /tmp). Cosi' /app/cache non esiste e il tmpfs di Compose resta scrivibile.
RUN forge install --no-git foundry-rs/forge-std@v1.18.0 OpenZeppelin/openzeppelin-contracts@v5.7.0 && \
    FOUNDRY_OUT=/tmp/forge-out FOUNDRY_CACHE_PATH=/tmp/forge-cache forge build && \
    rm -rf /tmp/forge-out /tmp/forge-cache

COPY --chown=foundry:foundry entrypoint-deploy.sh /usr/local/bin/entrypoint-deploy.sh

ENTRYPOINT ["/bin/sh", "/usr/local/bin/entrypoint-deploy.sh"]
