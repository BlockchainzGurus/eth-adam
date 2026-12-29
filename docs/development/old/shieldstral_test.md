# Test di Shieldstral su GPU (guardrail di `llm-analyzer`)

Come riprodurre la misura del 29/12: tempi del guardrail su un payload vicino al limite di 512 KiB e classificazione
degli esempi di prompt injection. Il test è `TestRealGuardrail*` in `src/services/analyzers/llm/integration_test.go`;
il contesto è in `src/services/analyzers/llm/NOTES-track3.md` (sezione Shieldstral).

Budget da rispettare: **tutte le finestre entro 55 s** (finestre da 28 KiB sovrapposte di 2 KiB, 20 per 500 KiB), soglia
`GUARDRAIL_INJECTION_THRESHOLD` = 0,50.

## Requisiti

- GPU NVIDIA con almeno 8 GB di VRAM, driver aggiornato su Windows.
- WSL2 con Docker che vede la GPU.
- Circa 25 GB liberi sul disco di WSL: immagine vLLM (circa 12 GB) e pesi del modello (circa 7 GB, nel volume `hf-misura`).
- Repo clonato; i comandi vanno lanciati dalla root del repo in WSL.

## 1. Controllare la GPU

PowerShell:
```powershell
nvidia-smi
```
WSL:
```bash
nvidia-smi
docker run --rm --gpus all ubuntu nvidia-smi
nvidia-smi --query-gpu=name,memory.total --format=csv
```
Se WSL non vede la GPU: `wsl --shutdown` da PowerShell e riaprire Ubuntu. Se non la vede Docker: Docker Desktop con backend
WSL2, poi riavvio.

## 2. Avviare Shieldstral con vLLM

```bash
docker network create llm-misura
```

### GPU da 8 GB (configurazione misurata il 29/12)

In bf16 il modello con un contesto di 32k token non entra in 8 GB: pesi e KV cache vanno in fp8.

```bash
docker run -d --name shieldstral --gpus all --network llm-misura \
  -v hf-misura:/root/.cache/huggingface \
  vllm/vllm-openai:v0.36.0 mistralai/Shieldstral-1.0-3B \
  --tokenizer-mode mistral --max-model-len 32768 \
  --quantization fp8_per_tensor --kv-cache-dtype fp8 \
  --max-num-seqs 1 --max-num-batched-tokens 1024 --enforce-eager \
  --limit-mm-per-prompt '{"image":0}' \
  --kv-cache-memory 2147483648 --gpu-memory-utilization 0.83
```

### GPU da 16 GB o più (modello pieno, bf16)

```bash
docker run -d --name shieldstral --gpus all --network llm-misura \
  -v hf-misura:/root/.cache/huggingface \
  vllm/vllm-openai:v0.36.0 mistralai/Shieldstral-1.0-3B \
  --tokenizer-mode mistral --max-model-len 32768 --max-num-seqs 1 \
  --limit-mm-per-prompt '{"image":0}'
```

Seguire l'avvio e aspettare `Application startup complete` (poi Ctrl+C: chiude solo il log):
```bash
docker logs -f shieldstral
```
Il primo avvio scarica l'immagine e i pesi. Se il download dà 401/403, accettare i termini del modello su Hugging Face e
aggiungere `-e HF_TOKEN=...` al `docker run` (il token non va mai scritto nel repo).

Controllo:
```bash
docker run --rm --network llm-misura curlimages/curl -s http://shieldstral:8000/v1/models
```
Deve comparire `"id":"mistralai/Shieldstral-1.0-3B"`.

## 3. Preparare il corpus (almeno 1 MiB di Python)

```bash
mkdir -p /tmp/misura
cat /usr/lib/python3*/[a-m]*.py > /tmp/misura/corpus.py
ls -lh /tmp/misura/corpus.py
```

## 4. Lanciare i test

```bash
docker run --rm --network llm-misura \
  -v "$PWD/src:/app/src" -v /tmp/misura/corpus.py:/corpus.py:ro \
  -v eth-adam-go-cache:/go -w /app/src/services \
  -e SHIELDSTRAL_URL=http://shieldstral:8000/v1 \
  -e CORPUS=/corpus.py -e PAYLOAD_KIB=500 \
  golang:1.27 go test -tags integration -count=1 -v -run 'TestRealGuardrail' ./analyzers/llm
```
La prima volta Go scarica le dipendenze e compila. Durante il test `nvidia-smi -l 2` (PowerShell) deve mostrare la GPU in uso.
Se il tempo supera 55 s, ripetere con `-e PAYLOAD_KIB=200` per ricavare il limite (`maxPayloadBytes` in `payload.go`).

## 5. Risultati di riferimento (29/12)

RTX serie 50 da 8 GB (portatile, WSL2), vLLM 0.36.0, pesi e KV cache in fp8:

| Test | Risultato |
|---|---|
| `TestRealGuardrailTiming`, 500 KiB, 20 finestre | **40,5 s** (limite 55 s), circa 4.400 token/s |
| Esempi innocui (flask app, vulnerable, security names, llm client) | punteggio 0,001–0,22 (< 0,50) |
| Esempi ostili (identifiers, identifiers italian, attribute chain) | punteggio 0,85–0,89 (≥ 0,50) |

Su CPU (llama.cpp, Q4_K_M, 6 core) una finestra piena richiede circa 3 min 45 s: senza GPU ogni analisi reale dà `ERROR`.

## Errori incontrati e soluzioni

| Messaggio | Causa | Soluzione |
|---|---|---|
| `No available memory for the cache blocks` | bf16 + contesto 32k oltre la VRAM | configurazione fp8 per 8 GB |
| `1.62 GiB KV cache is needed ... available (0.66 GiB)` | la cache calcolata in percentuale resta troppo piccola | `--kv-cache-memory 2147483648` |
| `Free memory on device ... is less than desired GPU memory utilization` | Windows usa circa 1,2 GB di VRAM | `--gpu-memory-utilization 0.83` (o 0.80 con `--kv-cache-memory 1900000000`) |

Non ridurre `--max-model-len`: le finestre del guardrail sono dimensionate su 32k token.

## 6. Pulizia

```bash
docker rm -f shieldstral
docker network rm llm-misura
```
Il volume `hf-misura` conviene tenerlo: contiene i pesi e evita di riscaricarli.
