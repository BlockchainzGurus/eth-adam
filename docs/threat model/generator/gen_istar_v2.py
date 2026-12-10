"""Diagrammi AD+Attackers (abuse, righe AC-) e AD+Clumsy users (misuse, righe MC-) costruiti sull'AD
dalla tabella ufficiale DUAl-STRIDE_version2.xlsx.
Uso: python3 gen_istar_v2.py <AD.lonestar.json> <DUAl-STRIDE_version2.xlsx> <abuse_out.json> <misuse_out.json>"""
import sys, json, re, copy, openpyxl
import gen_istar as G
from texts import ABUSE_V2, ACTORS, MISUSE
AD, XLSX, OUT, OUT_M = sys.argv[1:5]
G.set_ad(AD)
ws = openpyxl.load_workbook(XLSX)['Threat Model']
rows = {}
for r in range(7, ws.max_row + 1):
    tid = ws.cell(r, 4).value
    if tid and str(tid).startswith(('AC-', 'MC-')):
        rows.setdefault(tid, []).append(str(ws.cell(r, 14).value))
ACTOR_OF = {"External Attacker": "EXT", "Malicious Developer": "DEV", "Malicious Requester": "REQ",
            "Compromised Security Analyzer": "ANL", "Internal Attacker": "INT"}
ACTORS["INT"] = "Internal Attacker"
cases = {}
for tid, texts_ in rows.items():
    if not tid.startswith('AC-'): continue
    c = copy.deepcopy(ABUSE_V2[tid])
    c['actor'] = ACTOR_OF[re.match(r'\[([^\]]+)\]', texts_[0]).group(1)]   # attaccante come scritto in tabella
    cases[tid] = c
missing = {t for t in rows if t.startswith('AC-')} - set(cases); assert not missing, missing
out = G.build(list(cases.items()), ['EXT', 'DEV', 'REQ', 'ANL', 'INT'], 'abuse', 'AD+Attackers (abuse cases, DUAL-STRIDE v2)', 1150, cases_map=cases)
json.dump(out, open(OUT, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
print('cases', len(cases), sorted(cases))
print('attackers', [a['name'] for a in out['actors'][len(G.ad['actors']):]])
print('new elements', len(out['elements']) - len(G.ad['elements']), 'attacker deps', len(out['dependencies']) - len(G.ad['dependencies']))

mis = {t: MISUSE[t] for t in rows if t.startswith('MC-')}
m = G.build(list(mis.items()), ['CDEV', 'CREQ'], 'misuse', 'AD+Clumsy users (misuse cases, DUAL-STRIDE v2)', 1150, cases_map=mis)
json.dump(m, open(OUT_M, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
print('misuse cases', len(mis), sorted(mis), 'new elements', len(m['elements']) - len(G.ad['elements']))
