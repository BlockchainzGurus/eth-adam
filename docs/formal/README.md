# Verifica Formale con PRISM

I file in questa directory modellano gli stati del **Runtime Enforcement Monitor** (`src/services/monitor`):

- `eth_adam_monitor.pm`: modello DTMC allineato 1:1 a `JobState` (`SUBMITTED` ... `CERTIFIED` / `REJECTED` / `EXPIRED` / `REVOKED`).
- `properties.pctl`: proprietà **Safety** e **Guarantee/Response** richieste da `docs/development/eval_criteria.md`.

## Esecuzione

Con PRISM installato:

```bash
prism docs/formal/eth_adam_monitor.pm docs/formal/properties.pctl
```
