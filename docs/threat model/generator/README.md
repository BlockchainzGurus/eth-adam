# Generatore abuse/misuse case

**Tabella ufficiale (fonte unica dei numeri):** `../DUAl-STRIDE_version3.xlsx` (decisione del gruppo del 16/12; la v2 è in `../old/`).
**Testi** (descrizioni, flow CAPEC, passi degli attack tree, bersagli nell'AD): `texts.py`.
Dai due si generano i diagrammi i* sull'AD e le sezioni della relazione, così restano allineati.

Dalla cartella `docs/threat model/generator/` (serve Python 3 + `openpyxl`):

```bash
python3 gen_istar_v2.py "../../iStar model/system-decomposition.lonestar.json" ../DUAl-STRIDE_version3.xlsx \
    /tmp/abuse_cases_AD_generated.json /tmp/misuse_cases_AD_generated.json
python3 gen_tex.py ../DUAl-STRIDE_version3.xlsx ../../latex/capitoli/03a_abuse_cases.tex ../../latex/capitoli/03b_misuse_cases.tex
```

Attenzione: i diagrammi nel repo (`cases/abuse_cases_AD.json`, `cases/misuse_cases_AD.json`) vengono poi sistemati a mano in
lonestar (layout, is-a). Per non perdere quelle modifiche il generatore scrive in file a parte: si copiano solo i nodi nuovi,
oppure si rigenera tutto e si rifà il layout.

Regole:
- Si modifica **la tabella**, la si **apre e salva in Excel/LibreOffice** (servono i valori calcolati), poi si rigenera.
- La scelta del controllo è calcolata da `table.py` con la regola del passo 7 (R.o.C. **minimo** più alto, > 0, costo massimo +
  rischio residuo massimo < valore minimo dell'asset, fattibilità non Low); altrimenti il rischio è tollerato.
- L'attaccante di ogni abuse case è quello scritto tra parentesi quadre nella colonna *Attack* della tabella.
- Se un ID copre più attacchi diversi (es. `AC-EXT-LOGIN-03`: flooding e DoS), nel diagramma è un caso con varianti in OR
  e nella relazione una scheda con una riga di rischio/controlli per variante.
- Un caso nuovo va aggiunto **sia** in tabella **sia** in `texts.py` (`ABUSE`/`ABUSE_V2` o `MISUSE`), con lo stesso ID.
- Le dipendenze da e verso gli attaccanti sono rosse (`RED` in `gen_istar.py`).
- Se l'AD cambia gli ID dei nodi, aggiornare il dizionario `T` in `texts.py`.
- `legacy_texts.py` contiene i testi di versioni precedenti, riusati da `texts.py`.
