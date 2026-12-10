"""Legge la tabella DUAL-STRIDE ufficiale (DUAl-STRIDE_version2.xlsx), fonte unica dei numeri.
Servono i valori calcolati salvati nel file: dopo ogni modifica aprirlo e salvarlo in Excel/LibreOffice.
La scelta del controllo è calcolata qui con la regola del passo 7 della guida, usando il R.o.C. minimo."""
import re, openpyxl
from openpyxl.utils import column_index_from_string as ci
STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
          "Elevation of privilege", "Danger", "Unreliability", "Absence of resilience"]

def _num(v):
    return v if isinstance(v, (int, float)) else None

def load(path):
    ws = openpyxl.load_workbook(path, data_only=True)['Threat Model']
    g = lambda r, c: ws.cell(r, ci(c)).value
    cases, order = {}, []
    for r in range(7, ws.max_row + 1):
        tid = g(r, 'D')
        if not tid or not str(tid).startswith(('AC-', 'MC-')): continue
        if g(r, 'S') is None: raise SystemExit(f'Riga {r}: valori non calcolati. Aprire e salvare il file in Excel/LibreOffice.')
        text = str(g(r, 'N')).strip()
        who = re.match(r'\[([^\]]+)\]', text)
        m = re.search(r'\(([^()]*)\)\s*\.?\s*$', text)
        if tid not in cases:
            cases[tid] = dict(id=tid, asset=g(r, 'A'), value=(g(r, 'B'), g(r, 'C')), who=who.group(1) if who else '',
                              refs=m.group(1) if m else '', variants=[])
            order.append(tid)
        c = cases[tid]
        attack = re.sub(r'\s*\([^()]*\)\s*\.?\s*$', '', re.sub(r'^\[[^\]]+\]\s*', '', text))
        v = next((x for x in c['variants'] if x['attack'] == attack), None)
        if v is None:   # una variante per ogni attacco diverso con lo stesso ID
            v = dict(attack=attack, refs=m.group(1) if m else '', stride=[STRIDE[i] for i, k in enumerate('EFGHIJKLM') if g(r, k)],
                     p=(g(r, 'O'), g(r, 'P')), imp=(g(r, 'Q'), g(r, 'R')), risk=(g(r, 'S'), g(r, 'T')),
                     priority=g(r, 'U'), strategy=g(r, 'V'), controls=[])
            c['variants'].append(v)
        v['controls'].append(dict(name=re.sub(r'^C\d+\s*-\s*', '', str(g(r, 'W'))), feas=g(r, 'X'),
            cost=(g(r, 'Y'), g(r, 'Z')), rp=(g(r, 'AA'), g(r, 'AB')), ri=(g(r, 'AC'), g(r, 'AD')),
            res=(g(r, 'AE'), g(r, 'AF')), roc=(g(r, 'AG'), g(r, 'AH'))))
    for c in cases.values():
        for v in c['variants']:
            ok = [k for k in v['controls'] if _num(k['roc'][0]) is not None and k['roc'][0] > 0
                  and str(k['feas']).lower() != 'low' and (k['cost'][1] or 0) + (k['res'][1] or 0) < c['value'][0]]
            v['best'] = max(ok, key=lambda k: k['roc'][0]) if ok else None
        v0 = c['variants'][0]   # campi di comodo per i casi con una sola variante
        c.update(stride=sorted({s for v in c['variants'] for s in v['stride']}, key=STRIDE.index),
                 risk=(min(v['risk'][0] for v in c['variants']), max(v['risk'][1] for v in c['variants'])),
                 priority=v0['priority'], strategy=v0['strategy'])
    return [cases[t] for t in order]
