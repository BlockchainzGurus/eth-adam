# Generatore degli abuse case

`data.py` è la fonte unica dei 28 abuse case (testi, cataloghi, probabilità, impatti, controlli alternativi).
Dalla cartella `docs/risk_assessment/abuse_generator/`:

```bash
python3 gen_pistar.py "../../iStar model/cases/use_cases.txt" "../../iStar model/cases/abuse_cases_AD_attackers.pistar.txt"
python3 gen_xlsx.py ../DUAl-STRIDEv2.xlsx ../DUAl-STRIDEv3_abuse.xlsx
python3 gen_tex.py ../../latex/capitoli/03a_abuse_cases.tex
```

Requisiti: Python 3 e `openpyxl`. Se cambiate un valore, modificatelo in `data.py` e rigenerate i tre file,
così diagramma, tabella e relazione restano allineati.
