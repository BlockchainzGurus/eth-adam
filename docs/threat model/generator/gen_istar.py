"""Genera i diagrammi AD+Attackers (abuse) e AD+Clumsy (misuse) in formato lonestar, sopra l'AD."""
import json, sys, copy
from texts import *
from table import load
RED = '#ff0000'   # colore delle dipendenze da e verso gli attaccanti
ad = EL = None
def set_ad(path):
    global ad, EL
    ad = json.load(open(path, encoding='utf-8-sig')); EL = {e['id']: e for e in ad['elements']}
SIZE = {'goal': (124, 50), 'task': (130, 52), 'resource': (122, 48)}
DX, DY, TOP, PAD = 160, 110, 70, 30
cnt = [0]
def nid(p): cnt[0] += 1; return f"el-{p}-{cnt[0]:03d}"

def trees(cases, code):
    roots, order = {}, []
    for cid, c in cases:
        actors = c['actor'] if isinstance(c['actor'], list) else [c['actor']]
        if code not in actors: continue
        g = c['goal'] + ('' if c['goal'].startswith('Violation') else '')
        if g not in roots: roots[g] = dict(name=g, kind='goal', ch=[], targets=[]); order.append(g)
        R = roots[g]
        for t in c['targets']:
            if t not in R['targets']: R['targets'].append(t)
        leaves = c.get('or_leaves')
        if leaves:   # misuse con più alternative: OR sotto il goal, ID sulla prima foglia
            for i, l in enumerate(leaves):
                R['ch'].append(dict(name=f"{l} [{cid}]" if i == 0 else l, kind='task', ch=[], link='orRefinement'))
            continue
        steps = [dict(name=s, kind='task', ch=[], link='orRefinement' if c.get('steps_or') else 'andRefinement') for s in c.get('steps', [])]
        if c.get('res'): steps.append(dict(name=c['res'], kind='resource', ch=[], link='neededBy'))
        node = dict(name=f"{c['title']} [{cid}]", kind='task', ch=steps, link='orRefinement', key=cid)
        for sub in c.get('sub', []):   # caso con più varianti alternative (OR), ognuna con i suoi passi
            sch = [dict(name=x, kind='task', ch=[], link='andRefinement') for x in sub['steps']]
            if sub.get('res'): sch.append(dict(name=sub['res'], kind='resource', ch=[], link='neededBy'))
            node['ch'].append(dict(name=sub['title'], kind='task', ch=sch, link='orRefinement'))
        par = c.get('parent')
        if par:
            ev = next((x for x in R['ch'] if x['name'] == EVADE[0]), None)
            if ev is None:
                ev = dict(name=EVADE[0], kind='task', link='orRefinement', ch=[dict(name=t, kind='task', ch=[], link='andRefinement') for t in EVADE[1]])
                R['ch'].append(ev)
            next(x for x in ev['ch'] if x['name'] == par)['ch'].append(node)
        else:
            R['ch'].append(node)
    return [roots[g] for g in order]

def layout(n, depth, x):
    n['depth'] = depth
    if not n['ch']: n['x'] = x; return x + DX
    for c in n['ch']: x = layout(c, depth + 1, x)
    n['x'] = (n['ch'][0]['x'] + n['ch'][-1]['x']) / 2; return x
def maxd(n): return max([n['depth']] + [maxd(c) for c in n['ch']])

def build(cases, actor_codes, prefix, title, y0, cases_map=None):
    global cases_d
    if cases_map is not None: cases_d = cases_map
    out = copy.deepcopy(ad); out['name'] = title
    out['id'] = f"model-{prefix}"
    out['metadata'] = dict(out.get('metadata', {}), description='Generated from DUAl-STRIDE_version3.xlsx + docs/threat model/generator')
    shared = []   # nodi con secondo genitore (also_under)
    x0, y = -380, y0; rowh = 0; maxw = 2300
    for code in actor_codes:
        roots = trees(cases, code)
        if not roots: continue
        # radici disposte su più righe dentro l'attore (max ~2300 px di larghezza)
        LIM = 2300; rows = [[]]; xx = 0
        for r in roots:
            wr = layout(r, 0, 0)
            if xx + wr > LIM and rows[-1]: rows.append([]); xx = 0
            rows[-1].append((r, wr)); xx += wr + 40
        if x0 + min(LIM, max(sum(w_ + 40 for _, w_ in row) for row in rows)) + 2*PAD > maxw and x0 > -380:
            x0, y, rowh = -380, y + rowh + 200, 0
        yoff = 0; w = 0
        for row in rows:
            xx = x0 + PAD
            for r, wr in row:
                layout(r, 0, xx); xx += wr + 40
                def setoff(n, off):
                    n['yoff'] = off
                    for c in n['ch']: setoff(c, off)
                setoff(r, yoff)
            w = max(w, xx - x0 + PAD - 40)
            yoff += (max(maxd(r) for r, _ in row) + 1) * DY + 60
        h = TOP + yoff + PAD - 60
        aid = f"actor-{prefix}-{code.lower()}"
        out['actors'].append(dict(id=aid, name=ACTORS[code], kind='role', x=x0, y=y, width=w, height=h, collapsed=False, customProperties={}))
        def emit(n, parent):
            i = nid(prefix + '-' + code.lower()); n['id'] = i
            W, H = SIZE[n['kind']]
            out['elements'].append(dict(id=i, name=n['name'], kind=n['kind'], actorId=aid, x=n['x'], y=y + TOP + n['yoff'] + n['depth'] * DY,
                                        width=W, height=H, customProperties={}))
            if parent: out['links'].append(dict(id='link-' + i, sourceId=i, targetId=parent, kind=n['link']))
            if n.get('key') and cases_d[n['key']].get('also_under'): shared.append((i, n['key'], aid))
            for c in n['ch']: emit(c, i)
        for r in roots:
            emit(r, None)
            for t in r['targets']:
                te = EL[T[t]]
                out['dependencies'].append(dict(id=f"dep-{r['id']}-{t}", dependerActorId=te['actorId'], dependerElementId=te['id'],
                    dependeeActorId=aid, dependeeElementId=r['id'], dependumName=r['name'], dependumKind='goal',
                    x=(te['x'] + r['x']) / 2, y=(te['y'] + y + TOP + r['yoff']) / 2, customProperties={}, color=RED))
        x0 += w + 80; rowh = max(rowh, h)
    for i, key, aid in shared:   # stesso caso raffinato anche sotto un secondo ramo (es. Evade LLM)
        tgt = next(e for e in out['elements'] if e['actorId'] == aid and e['name'] == cases_d[key]['also_under'])
        out['links'].append(dict(id=f'link-{i}-also', sourceId=i, targetId=tgt['id'], kind='orRefinement'))
    ids = {e['id'] for e in out['elements']} | {a['id'] for a in out['actors']}
    bad = [l for l in out['links'] if l['sourceId'] not in ids or l['targetId'] not in ids] + \
          [d for d in out['dependencies'] if d['dependerElementId'] not in ids or d['dependeeElementId'] not in ids]
    assert not bad, bad
    return out

if __name__ == '__main__':
    AD, XLSX, OUT_ABUSE, OUT_MISUSE = sys.argv[1:5]
    set_ad(AD); tab = {c['id']: c for c in load(XLSX)}
    # abuse: casi della tabella + casi solo-diagramma; Evade LLM deve esistere per also_under
    abuse = [(k, v) for k, v in ABUSE.items()] + [(k, v) for k, v in DIAGRAM_ONLY.items()]
    cases_d = dict(abuse)
    for k in ABUSE: assert k in tab, k
    # nell'albero Evade LLM il caso prompt injection compare come secondo genitore
    a = build(abuse, ['EXT', 'DEV', 'REQ', 'ANL'], 'abuse', 'AD+Attackers (abuse cases)', 1150)
    json.dump(a, open(OUT_ABUSE, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
    mis = [(k, v) for k, v in MISUSE.items()] + [(k, v) for k, v in MISUSE_DIAGRAM_ONLY.items()]
    cases_d = dict(mis)
    for k in MISUSE: assert k in tab, k
    m = build(mis, ['CDEV', 'CREQ'], 'misuse', 'AD+Clumsy users (misuse cases)', 1150)
    json.dump(m, open(OUT_MISUSE, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
    tabids = set(tab); diag = set(ABUSE) | set(MISUSE)
    print('abuse actors', len(a['actors']) - len(ad['actors']), 'elements', len(a['elements']) - len(ad['elements']), 'deps', len(a['dependencies']) - len(ad['dependencies']))
    print('misuse actors', len(m['actors']) - len(ad['actors']), 'elements', len(m['elements']) - len(ad['elements']))
    print('table IDs not in diagrams:', sorted(tabids - diag))
