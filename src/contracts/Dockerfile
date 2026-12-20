# syntax=docker/dockerfile:1
# Container one-shot non-root per il deploy offline su chain-net (Besu QBFT).
# Versioni e digest pinnati (MC-CLU-SBOM-01, SEC-10):
# - Foundry v1.11.0 (sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610)
# - forge-std v1.18.0 (commit 429be6ed31a005436cf769b5919680a53d3cefac)
# - OpenZeppelin v5.7.0 (commit cab19933c33c2ad1d4c7a84864a3601dddfd16f3)
FROM ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610

USER root
RUN mkdir -p /app /work/contracts && chown -R foundry:foundry /app /work/contracts

USER foundry
WORKDIR /app

COPY --chown=foundry:foundry foundry.toml .solhint.json ./
COPY --chown=foundry:foundry src ./src
COPY --chown=foundry:foundry script ./script

# La compilazione di verifica scarica solc nell'immagine; gli artefatti non restano in /app (rootfs read_only a runtime:
# `entrypoint-deploy.sh` ricompila su /tmp). Cosi' /app/cache non esiste e il tmpfs di Compose resta scrivibile.
RUN forge install --no-git foundry-rs/forge-std@429be6ed31a005436cf769b5919680a53d3cefac OpenZeppelin/openzeppelin-contracts@cab19933c33c2ad1d4c7a84864a3601dddfd16f3 && \
    FOUNDRY_OUT=/tmp/forge-out FOUNDRY_CACHE_PATH=/tmp/forge-cache forge build && \
    rm -rf /tmp/forge-out /tmp/forge-cache

COPY --chown=foundry:foundry entrypoint-deploy.sh /usr/local/bin/entrypoint-deploy.sh

ENTRYPOINT ["/bin/sh", "/usr/local/bin/entrypoint-deploy.sh"]
