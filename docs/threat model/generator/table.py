"""Legge DUAl-STRIDE_version3.xlsx (fonte unica dei numeri). Il file deve avere i valori calcolati salvati
(aprirlo e salvarlo in Excel/LibreOffice dopo ogni modifica)."""
import re, openpyxl
from openpyxl.utils import column_index_from_string as ci
STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
          "Elevation of privilege", "Danger", "Unreliability", "Absence of resilience"]
def load(path):
    ws = openpyxl.load_workbook(path, data_only=True)['Threat Model']
    g = lambda r, c: ws.cell(r, ci(c)).value
    cases, order = {}, []
    for r in range(7, ws.max_row + 1):
        tid = g(r, 'D')
        if not tid or not str(tid).startswith(('AC-', 'MC-')): continue
        if g(r, 'AG') is None: raise SystemExit(f'Riga {r}: valori non calcolati. Aprire e salvare il file in Excel/LibreOffice.')
        if tid not in cases:
            text = str(g(r, 'N'))
            m = re.search(r'\(([^()]*)\)\s*\.?\s*$', text)
            cases[tid] = dict(id=tid, asset=g(r, 'A'), value=(g(r, 'B'), g(r, 'C')), text=text,
                              refs=m.group(1) if m else '', stride=[STRIDE[i] for i, c in enumerate('EFGHIJKLM') if g(r, c)],
                              p=(g(r, 'O'), g(r, 'P')), imp=(g(r, 'Q'), g(r, 'R')), risk=(g(r, 'S'), g(r, 'T')),
                              priority=g(r, 'U'), strategy=g(r, 'V'), controls=[])
            order.append(tid)
        cases[tid]['controls'].append(dict(name=re.sub(r'^C\d+\s*-\s*', '', str(g(r, 'W'))), feas=g(r, 'X'),
            cost=(g(r, 'Y'), g(r, 'Z')), rp=(g(r, 'AA'), g(r, 'AB')), ri=(g(r, 'AC'), g(r, 'AD')),
            res=(g(r, 'AE'), g(r, 'AF')), roc=(g(r, 'AG'), g(r, 'AH')), sel=str(g(r, 'AK') or '')))
    return [cases[t] for t in order]
