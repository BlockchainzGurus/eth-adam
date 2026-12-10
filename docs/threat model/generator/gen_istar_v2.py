"""Diagramma AD+Attackers (abuse) costruito sulla tabella DUAl-STRIDE_version2.xlsx (solo righe AC-).
Uso: python3 gen_istar_v2.py <AD.lonestar.json> <DUAl-STRIDE_version2.xlsx> <out.lonestar.json>"""
import sys, json, re, copy, openpyxl
import gen_istar as G
from texts import ABUSE, ACTORS
AD, XLSX, OUT = sys.argv[1:4]
G.set_ad(AD)
ws = openpyxl.load_workbook(XLSX)['Threat Model']
rows = {}
for r in range(7, ws.max_row + 1):
    tid = ws.cell(r, 4).value
    if tid and str(tid).startswith('AC-'):
        rows.setdefault(tid, []).append(str(ws.cell(r, 14).value))
ACTOR_OF = {"External Attacker": "EXT", "Malicious Developer": "DEV", "Malicious Requester": "REQ",
            "Compromised Security Analyzer": "ANL", "Internal Attacker": "INT"}
ACTORS["INT"] = "Internal Attacker"
cases = {}
for tid, texts_ in rows.items():
    who = re.match(r'\[([^\]]+)\]', texts_[0]).group(1)
    attacks = list(dict.fromkeys(re.sub(r'^\[[^\]]+\]\s*', '', t) for t in texts_))
    if tid == 'AC-EXT-LOGIN-03' and len(attacks) > 1:
        # nella v2 lo stesso ID copre due attacchi: un solo caso con due varianti alternative
        f, d = ABUSE['AC-EXT-LOGIN-03'], ABUSE['AC-EXT-LOGIN-04']
        c = dict(f, title='Authentication flooding / DoS on authentication service', steps=[], res=None,
                 targets=list(dict.fromkeys(f['targets'] + d['targets'])),
                 sub=[dict(title=f['title'], steps=f['steps'], res=f.get('res')), dict(title=d['title'], steps=d['steps'], res=d.get('res'))])
    else:
        c = copy.deepcopy(ABUSE[tid])
    c.pop('parent', None); c.pop('also_under', None)
    c['actor'] = ACTOR_OF[who]
    cases[tid] = c
missing = set(rows) - set(cases); assert not missing, missing
out = G.build(list(cases.items()), ['EXT', 'DEV', 'REQ', 'ANL', 'INT'], 'abuse', 'AD+Attackers (abuse cases, DUAL-STRIDE v2)', 1150, cases_map=cases)
json.dump(out, open(OUT, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
print('cases', len(cases), sorted(cases))
print('attackers', [a['name'] for a in out['actors'][len(G.ad['actors']):]])
print('new elements', len(out['elements']) - len(G.ad['elements']), 'attacker deps', len(out['dependencies']) - len(G.ad['dependencies']))
