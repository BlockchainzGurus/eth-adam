from gen import *
SRC, DST = sys.argv[1], sys.argv[2]
lr = json.load(open(SRC, encoding='utf-8-sig'))
KEEP = {'System','Blockchain','Security Analyzer','SAST','DAST','LLM'}
actors = [copy.deepcopy(a) for a in lr['actors'] if a['text'] in KEEP]
ids = set()
for a in actors:
    ids.add(a['id']); ids |= {n['id'] for n in a['nodes']}
links = [l for l in lr['links'] if l['source'] in ids and l['target'] in ids]
deps = [d for d in lr['dependencies'] if d['source'] in ids and d['target'] in ids]
display = {k: v for k, v in lr['display'].items() if k in ids}
sysa = next(a for a in actors if a['text'] == 'System')
sysa['nodes'] += [
    {"id": "el-sys-res-keys", "text": "Signing keys", "type": "istar.Resource", "x": 1875, "y": 515, "customProperties": {}},
    {"id": "el-sys-res-queue", "text": "Analysis queue & GPU", "type": "istar.Resource", "x": 1175, "y": 405, "customProperties": {}},
]
links += [{"id": "link-sys-keys", "type": "istar.NeededByLink", "source": "el-sys-res-keys", "target": "el-sys-task-issue"},
          {"id": "link-sys-queue", "type": "istar.NeededByLink", "source": "el-sys-res-queue", "target": "el-sys-task-dispatch"}]
pos = {}
for a in actors:
    for n in a['nodes']: pos[n['id']] = (n['x'], n['y'])

cnt = [0]
def nid(p):
    cnt[0] += 1; return f"el-abuse-{p}-{cnt[0]:03d}"

def build_tree(actor_code):
    """Restituisce la lista di radici: nodo = dict(text,type,children,link)"""
    roots = {}
    order = []
    mine = [c for c in CASES if c['actor'] == actor_code]
    for c in mine:
        g = c['goal']
        if g not in roots:
            roots[g] = dict(text=g, type='Goal', children=[], targets=[]); order.append(g)
        root = roots[g]
        for t in c['targets']:
            if t not in root['targets']: root['targets'].append(t)
        steps = [dict(text=s, type='Task', children=[], link='Or' if c.get('steps_or') else 'And') for s in c['steps']]
        if c.get('res'):
            steps.append(dict(text=c['res'], type='Resource', children=[], link='NeededBy'))
        case = dict(text=f"{c['title']} [{c['id']}]", type='Task', children=steps, link='Or')
        if c.get('parent'):
            ev = next((x for x in root['children'] if x['text'] == DEV_EVADE[0]), None)
            if ev is None:
                ev = dict(text=DEV_EVADE[0], type='Task', link='Or',
                          children=[dict(text=t, type='Task', children=[], link='And') for t in DEV_EVADE[1]])
                root['children'].append(ev)
            sub = next(x for x in ev['children'] if x['text'] == c['parent'])
            sub['children'].append(case)
        else:
            root['children'].append(case)
    return [roots[g] for g in order]

DX, DY, TOP = 155, 115, 75
def layout(node, depth, xcur):
    node['depth'] = depth
    if not node['children']:
        node['x'] = xcur; return xcur + DX
    start = xcur
    for ch in node['children']:
        xcur = layout(ch, depth+1, xcur)
    node['x'] = (node['children'][0]['x'] + node['children'][-1]['x']) / 2
    return xcur

def maxdepth(n): return max([n['depth']] + [maxdepth(c) for c in n['children']])

new_actors, new_links, new_deps = [], [], []
def place_actor(code, x0, y0):
    roots = build_tree(code)
    x = x0 + 40
    for r in roots: x = layout(r, 0, x)
    width = x - x0 + 20
    md = max(maxdepth(r) for r in roots)
    height = TOP + (md+1)*DY + 30
    aid = f"actor-abuse-{code.lower()}"
    nodes = []
    def emit(n, parent_id):
        i = nid(code.lower()); n['id'] = i
        nodes.append({"id": i, "text": n['text'], "type": f"istar.{n['type']}", "x": int(n['x']),
                      "y": int(y0 + TOP + n['depth']*DY), "customProperties": {}})
        if parent_id:
            lt = {'And': 'istar.AndRefinementLink', 'Or': 'istar.OrRefinementLink', 'NeededBy': 'istar.NeededByLink'}[n['link']]
            new_links.append({"id": "link-" + i, "type": lt, "source": i, "target": parent_id})
        for ch in n['children']: emit(ch, i)
    for r in roots:
        emit(r, None)
        for t in r['targets']:
            sid = TARGETS[t]; sx, sy = pos[sid]
            new_deps.append({"id": f"dep-{r['id']}-{t}", "text": r['text'], "type": "istar.Goal",
                             "x": int((sx + r['x'])/2), "y": int((sy + y0 + TOP)/2),
                             "source": sid, "target": r['id'], "customProperties": {}})
    new_actors.append({"id": aid, "text": ACTORS[code], "type": "istar.Actor", "x": x0, "y": y0,
                       "customProperties": {}, "nodes": nodes})
    display[aid] = {"collapsed": False, "width": int(width), "height": int(height)}
    return aid, x0 + width, y0 + height

y1 = 1400
aid_ext, xe, ye = place_actor('EXT', 0, y1)
y2 = ye + 220
x = 0; internal = []
for code in ['DEV', 'REQ', 'ANL', 'ADM', 'VAL']:
    aid, xr, yb = place_actor(code, x, y2)
    internal.append(aid); x = xr + 80
# attore generico Internal Attacker e is-a
gen_int = {"id": "actor-abuse-internal", "text": "Internal Attacker", "type": "istar.Actor", "x": x + 60, "y": y2 + 120,
           "customProperties": {}, "nodes": []}
new_actors.append(gen_int); display[gen_int['id']] = {"collapsed": True, "width": 280, "height": 240}
for aid in internal:
    new_links.append({"id": f"link-isa-{aid}", "type": "istar.IsALink", "source": aid, "target": "actor-abuse-internal"})
sec = next(a for a in actors if a['text'] == 'Security Analyzer')
new_links.append({"id": "link-isa-anl-secanalyzer", "type": "istar.IsALink", "source": "actor-abuse-anl", "target": sec['id']})

out = {"actors": actors + new_actors, "orphans": [], "dependencies": deps + new_deps, "links": links + new_links,
       "display": display, "tool": lr.get('tool', 'pistar.2.1.0'), "istar": "2.0",
       "saveDate": "2026-12-01T12:00:00.000Z", "name": "eth-adam - AD+Attackers (abuse cases, iStar 2.0)"}
json.dump(out, open(DST, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
allids = {a['id'] for a in out['actors']} | {n['id'] for a in out['actors'] for n in a['nodes']}
bad = [l for l in out['links'] + out['dependencies'] if l['source'] not in allids or l['target'] not in allids]
print('actors', len(out['actors']), 'nodes', sum(len(a['nodes']) for a in out['actors']), 'links', len(out['links']),
      'deps', len(out['dependencies']), 'broken', len(bad))
for a in new_actors: print(a['text'], a['x'], a['y'], display[a['id']])
