# Note Track 3: `llm-analyzer`

Flusso: evidenze SAST firmate → scelta del modello → stripping → Shieldstral su tutto il payload → modello → verdetto calcolato
in Go → firma. Contratto ed esiti: `docs/development/api-contracts.md` §3.6.

## Da fare fuori da questa cartella
- **`verifier`, parte 2: quali file mandare.** In `codeFiles` vanno **tutti e soli** i file con `source: true` nell'elenco `files` di
  `rawReportJson` della SAST: contenuto originale byte per byte, senza stripping, stesso `path`.
  - Un sorgente mancante dà `ERROR`; un byte diverso, un file sconosciuto o ripetuto dà `400`.
  - Un file con `source: false` (Markdown, JSON, HTML, YAML) non va mandato: compare nel report come `notReviewed`.
  - Un sorgente non UTF-8 non si può rappresentare in JSON: va omesso, e l'esito è `ERROR` (la SAST comunque lo rifiuta).
- **`verifier`, parte 2: altri campi.** `sastAttestation` e `sastRawReportJson` vanno inoltrati come ricevuti, senza ricodificare il
  report. `repoVisibility` viene da `private` di `GET /repos/{owner}/{repo}`, letto **dopo la conferma** e prima di azzerare il PAT;
  campo assente → `private`. È una richiesta GitHub in più per job.
- **`verifier`, tempi**: attendere almeno 150 s e ritentare su `503` (coda o limite di richieste del modello).
- **Sync delle versioni (Serena)**: leggere `engineVersion` da `/healthz`, non dalle attestazioni. Con due backend le attestazioni
  riportano modelli diversi, e i certificati verrebbero segnati da riverificare a ogni job. `/healthz` riporta sempre lo stesso
  backend (Gemini se configurato). Finché il modello non ha risposto una volta `engineVersion` manca: prima riportava
  il nome configurato, e a ogni riavvio il sync avrebbe segnato i certificati da riverificare.
- **Limite di Docker**: `egress-net` non filtra per host. L'uscita verso la sola API scelta è imposta dal codice (host di Gemini costante,
  niente redirect né proxy, modello locale e Shieldstral solo su indirizzi privati). Va detto in relazione.

## gotreesitter: controlli prima di adottarlo
| | |
|---|---|
| Modulo | `github.com/odvcencio/gotreesitter` `v0.59.0`, commit `8c3ce0473e006145ced23f9a0392ec68279e4c24` |
| `go.sum` | `h1:dV+ToYtz58Kn6jnVko71TvwQeWPVIL9qnup2zA9axbU=` |
| Manutentore | account personale `odvcencio`; repository creato il 20/02/2026, attivo; **di fatto una sola persona** |
| Licenza | MIT; MIT anche le grammatiche usate (python, javascript, typescript, tsx, bash) |
| Dipendenze | nessuna dipendenza esterna compilata, niente cgo: `go.Dockerfile` invariato |
| `govulncheck` | nessuna vulnerabilità nota (28/12/2026) |

Rischio: progetto giovane con un solo manutentore. Mitigazioni: versione fissata, albero ricontrollato dopo lo stripping, ogni errore →
`ERROR`. Per aggiornarlo: cambiare `parserVersion` in `strip.go` (un test lo confronta con `go.mod`) e rifare il confronto sotto.

Prove eseguite:
- libreria standard di CPython 3.12 e pacchetti: 1097 file su 1097; confronto con `tokenize` di CPython su 2.088.850 token, nessuna
  differenza oltre a commenti e testi;
- 3734 file JavaScript, TypeScript, TSX e Bash di progetti noti. Falliscono (quindi `ERROR`) i 635 file di React con tipi Flow e 2 script
  Bash di `acme.sh`;
- 13 file ostili (annidamenti enormi, spazzatura) tutti rifiutati in circa 2 s; fuzzing senza crash né testi rimasti;
- 8 MiB di Python (il massimo accettato): 2,5 s, 85 MiB di memoria.

## Stripping: limiti
- Linguaggi: Python, JavaScript/JSX, TypeScript, TSX, Bash. Ogni altro sorgente (Go, Java, PHP, C, notebook, `.pth`, …) → `ERROR`.
- Restano i nomi (variabili, funzioni, attributi) e le parole non quotate di Bash: lì un'istruzione si può ancora scrivere, ed è il
  compito di Shieldstral. Un nome più lungo di 128 byte → `ERROR`.
- Le stringhe tolte nascondono al modello query SQL, URL e comandi: quella parte la vede solo la SAST.
- Il modello vede alias (`F001.py`), mai i percorsi; dei finding SAST non vede `message` e `snippet`.

## Shieldstral
- Formato della scheda ufficiale (messaggio di sistema fisso, `top_logprobs=20`). Finestre da 28 KiB sovrapposte di 2 KiB: coprono tutto
  il payload e stanno sempre nei 32k token; conta il punteggio massimo.
- **La scheda non cita la prompt injection tra gli usi previsti.** Con soglia 0,50 e il modello quantizzato Q4 i 7 esempi di
  `integration_test.go` sono classificati bene: innocui ≤ 0,26, ostili ≥ 0,84 (anche in italiano). Sono pochi: è un indizio, non una
  misura di efficacia, e la soglia va riprovata con il modello intero su GPU.
- Senza GPU o Metal il guardrail non risponde e ogni analisi è `ERROR`: mai un passaggio senza controllo.

### Tempi (budget: 55 s per tutte le finestre)
Misure del 28/12 su CPU (Q4_K_M, 6 core), perché la GPU in WSL non era accessibile:

| Payload | Token | Tempo |
|---|---|---|
| file piccoli | ~230 | 0,3–0,6 s |
| 6 KiB | ~2.000 | 22–26 s |
| 28 KiB (una finestra piena) | 9.206 | 3 min 45 s |

**Misura su GPU (29/12)**, RTX serie 50 da 8 GB (portatile, WSL2), vLLM 0.36.0 con pesi e KV cache in fp8: **500 KiB, 20 finestre,
180.000 token circa: 40,5 s** (circa 4.400 token/s), sotto i 55 s. Il limite di 512 KiB resta. Esempi a soglia 0,50: innocui 0,001–0,22,
ostili 0,85–0,89. In bf16 il modello non entra in 8 GB con il contesto da 32k. Opzioni di vLLM usate:
`--quantization fp8_per_tensor --kv-cache-dtype fp8 --max-num-seqs 1 --max-num-batched-tokens 1024 --enforce-eager
--limit-mm-per-prompt '{"image":0}' --kv-cache-memory 2147483648 --gpu-memory-utilization 0.83`.

- **Su CPU** in 55 s passano circa 12 KiB: va bene solo per prove su repository minimi, oltre si ottiene `ERROR`.
- **Un payload di 512 KiB** sono 20 finestre e circa 180.000 token: servono almeno 3.300 token/s. La misura su GPU qui sopra li supera; se su
  un'altra scheda non ci sta, si abbassa `maxPayloadBytes` (`payload.go`), mai la copertura delle finestre. L'eccesso dà `ERROR`, non un `PASS`.

Comandi per la misura, con la GPU attiva (`nvidia-smi` deve funzionare in WSL), dalla root del repo; `CORPUS` è un file Python da
almeno 1 MiB (basta concatenare file della libreria standard):
```
docker network create llm-misura
docker run -d --rm --gpus all --name shieldstral --network llm-misura -v hf-misura:/root/.cache/huggingface \
  vllm/vllm-openai:v0.36.0 --model mistralai/Shieldstral-1.0-3B --tokenizer-mode mistral --max-model-len 32768
docker run --rm --network llm-misura -v "$PWD/src:/app/src" -v /percorso/corpus.py:/corpus.py:ro -v eth-adam-go-cache:/go \
  -w /app/src/services -e SHIELDSTRAL_URL=http://shieldstral:8000/v1 -e CORPUS=/corpus.py -e PAYLOAD_KIB=500 golang:1.27 \
  go test -tags integration -count=1 -v -run 'TestRealGuardrail' ./analyzers/llm
```

## Budget
140 s in tutto (`HTTP_WRITE_TIMEOUT` 150 s), una analisi alla volta: attesa in coda fino a 40 s poi `503`, guardrail 55 s, modello 75 s.
Un payload oltre 512 KiB dà `ERROR`, mai una scelta dei file: file di riempimento potrebbero escludere quello malevolo. Per il modello
locale il limite va abbassato con `LOCAL_LLM_MAX_PAYLOAD_BYTES` secondo il suo contesto (circa 3 byte per token). I due nonce del prompt
scoprono un contesto tagliato in silenzio all'inizio o alla fine, non al centro.

## Rischi residui da dichiarare
- Un'injection che supera Shieldstral e convince il modello a rispondere `PASS` non ha altre difese in questo servizio. Non può comunque
  annullare un `FAIL` di SAST, DAST o SBOM.
- Un modello locale piccolo è poco affidabile: Qwen2.5-Coder-3B, usato nei test, si lascia influenzare dai finding ricevuti. Per la demo
  serve un modello più capace.
- Il codice dei repo privati va a Gemini con `ALLOW_GEMINI_PRIVATE_REPOS=true` (predefinito in Compose dal 29/12) e senza modello locale:
  è una scelta che contraddice l'obiettivo di Code in tabella e va dichiarata come assunzione di fiducia verso Google.
- La chiave Ed25519 sta nello stesso processo che analizza file ostili. Il parser è Go puro (memoria sicura), ma vale il punto aperto sul
  firmatario separato.

## Test di integrazione
Servono server veri; ogni test viene saltato se manca la sua variabile:
```
SHIELDSTRAL_URL=http://host:8000/v1 LOCAL_LLM_URL=http://host:8001/v1 LOCAL_LLM_MODEL=nome \
  CORPUS=/percorso/file.py PAYLOAD_KIB=500 go test -tags integration -v ./analyzers/llm
```
Provati il 28/12 con `llama.cpp` su CPU (Shieldstral Q4_K_M, Qwen2.5-Coder-3B) e con l'immagine reale, `read_only` e mTLS.
Il 29/12, su GPU (vLLM per Shieldstral e un modello di giudizio locale), il giro completo dal `verifier` con GitHub finto ha portato
due job a `CERTIFIED` in 35 s e 43 s.
**Gemini vero (29/12):** il primo tentativo dava `400 INVALID_ARGUMENT` ("schema ... too many states for serving"): Gemini rifiuta
`maxItems` sugli array annidati e `minimum` sugli interi. Tolti dallo schema in `payload.go`; restano controllati in `parseAnswer`. Il campo
`responseJsonSchema` è accettato. Gemini può rispondere `503` (modello sovraccarico): ora vale come `429`, cioè `503` senza attestazione
e nuovo tentativo del verifier, non un `ERROR` firmato. **Provati nel giro completo (29/12)** con Gemini `gemini-3.5-flash-lite` e Shieldstral
in fp8 sulla RTX: codice pulito → LLM `PASS` in circa 2 s, codice vulnerabile → LLM `FAIL`.
