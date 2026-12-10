# Generatore abuse/misuse case

**Fonte unica dei numeri:** `../DUAl-STRIDE_version3.xlsx` (probabilità, impatti, controlli, costi, R.o.C., selezione).
**Testi** (descrizioni, flow CAPEC, passi degli attack tree, bersagli nell'AD): `texts.py`.
Da questi due si generano i diagrammi i* sull'AD e le sezioni della relazione, così restano allineati.

Dalla cartella `docs/threat model/generator/` (serve Python 3 + `openpyxl`):

```bash
python3 gen_istar.py "../../iStar model/system-decomposition.lonestar.json" ../DUAl-STRIDE_version3.xlsx \
    "../../iStar model/cases/abuse_cases_AD_attackers.lonestar.json" "../../iStar model/cases/misuse_cases_AD.lonestar.json"
python3 gen_tex.py ../DUAl-STRIDE_version3.xlsx ../../latex/capitoli/03a_abuse_cases.tex ../../latex/capitoli/03b_misuse_cases.tex
```

Regole:
- Si modifica **la tabella**, poi la si **apre e salva in Excel/LibreOffice** (servono i valori calcolati), poi si rigenera.
- Un caso nuovo va aggiunto **sia** in tabella **sia** in `texts.py` (dizionario `ABUSE` o `MISUSE`), con lo stesso ID.
- I casi in `DIAGRAM_ONLY` / `MISUSE_DIAGRAM_ONLY` compaiono solo nei diagrammi (in sospeso: non sono in tabella né nella relazione).
- Se l'AD cambia gli ID dei nodi, aggiornare il dizionario `T` in `texts.py`.
- `legacy_texts.py` contiene i testi della versione precedente, riusati da `texts.py`. `fix_xlsx.py` è lo script usato una volta per passare da version2 a version3 (documenta le correzioni).

### Versione dalla tabella v2

Il diagramma attuale degli abuse (`cases/abuse_cases_AD_attackers.lonestar.json`) è costruito sulle righe AC- di
`DUAl-STRIDE_version2.xlsx` (scelta del gruppo del 10/12):

```bash
python3 gen_istar_v2.py "../../iStar model/system-decomposition.lonestar.json" ../DUAl-STRIDE_version2.xlsx \
    "../../iStar model/cases/abuse_cases_AD_attackers.lonestar.json"
```

Le dipendenze da e verso gli attaccanti sono rosse (`RED` in `gen_istar.py`). Nella v2 `AC-EXT-LOGIN-03` copre due attacchi
(flooding e DoS): nel diagramma è un solo caso con due varianti in OR. `AC-INT-LOGIN-01` è dell'attore generico Internal Attacker, come in tabella.
