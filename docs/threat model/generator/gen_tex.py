"""Genera 03a_abuse_cases.tex e 03b_misuse_cases.tex dalla tabella ufficiale DUAl-STRIDE_version2.xlsx (numeri)
e da texts.py (testi)."""
import re, sys
from texts import *
from table import load
XLSX, OUT_A, OUT_M = sys.argv[1:4]
tab = {c['id']: c for c in load(XLSX)}
ACTOR_IT['INT'] = 'Attaccante interno (Internal Attacker)'
WHO = {'External Attacker': 'EXT', 'Malicious Developer': 'DEV', 'Malicious Requester': 'REQ',
       'Compromised Security Analyzer': 'ANL', 'Internal Attacker': 'INT'}
AN = {"R": "resistenza", "A": "ambiguità", "D": "debolezze", "S": "sopravvivenza"}

def esc(s):
    s = re.sub(r'(?<!\\)([#%&_$])', r'\\\1', str(s))
    return s.replace('"', "''").replace(' > ', ' $>$ ').replace('~', r'\textasciitilde{}').replace('--', '-{}-')
def num(x):
    if x is None: return '?'
    x = float(x)
    f = f"{x:.2f}" if abs(x) >= 0.1 or x == 0 else f"{x:.3f}"
    return f.rstrip('0').rstrip('.').replace('.', ',')
def rng(a): return f"{num(a[0])}--{num(a[1])}"
def an(a): return ', '.join(AN[x.strip()] for x in a.split(','))
def best(c): return [v['best'] for v in c['variants']]

def card(cid, t, c, kind):
    actors = [WHO[c['who']]] if kind == 'abuse' else (t['actor'] if isinstance(t['actor'], list) else [t['actor']])
    L = [f"\\subsubsection*{{\\codice{{{cid}}} --- {esc(t['it_title'])}}}", f"\\label{{{kind}:{cid}}}",
         r"\begin{center}\small", r"\begin{tabularx}{\linewidth}{@{}>{\bfseries}p{0.2\linewidth} X@{}}", r"\toprule"]
    row = lambda k, v: L.append(f"{k} & {v}\\\\")
    row('Attore', ' e '.join(ACTOR_IT[a] for a in actors))
    row('Bersaglio (AD)', ', '.join(T_IT[x] for x in t['targets']))
    row('Minaccia', f"{', '.join(c['stride'])} su \\emph{{{esc(c['asset'])}}} (\\emph{{{esc(t['goal'])}}})")
    row('Analisi', an(t['an']))
    row('Descrizione', esc(t['desc'])); row('Precondizioni', esc(t['pre']))
    f = t['flow']
    row('Flow (CAPEC)', f"\\emph{{Explore:}} {esc(f[0])}; \\emph{{Experiment:}} {esc(f[1])}; \\emph{{Exploit:}} {esc(f[2])}.")
    if kind == 'abuse':
        if t.get('sub'):
            tree = ' OR '.join(f"({esc(x['title'])}: " + ' AND '.join(esc(y) for y in x['steps']) +
                               (f"; risorsa: {esc(x['res'])}" if x.get('res') else '') + ')' for x in t['sub'])
        else:
            tree = (' OR ' if t.get('steps_or') else ' AND ').join(esc(y) for y in t['steps'])
            if t.get('res'): tree += f"; risorsa: {esc(t['res'])}"
        row('Attack tree', tree)
    else:
        leaves = t.get('or_leaves') or [t['title']]
        row('Albero (misuse)', ' OR '.join(esc(x) for x in leaves))
    refs = '; '.join(dict.fromkeys(v['refs'] for v in c['variants'] if v['refs']))
    row('Riferimenti', esc(refs) if refs else r'\emph{da completare}')
    multi = len(c['variants']) > 1
    for n, v in enumerate(c['variants'], 1):
        tag = f" (variante {n}: {esc(v['attack'])})" if multi else ""
        row('Rischio inerente' + (f' {n}' if multi else ''), f"probabilità {rng(v['p'])}, impatto {rng(v['imp'])}, rischio {rng(v['risk'])} "
            f"(priorità {v['priority']}, strategia {esc(v['strategy'])}){tag}")
        ctl = []
        for k, x in enumerate(v['controls'], 1):
            mark = r" $\Rightarrow$ \textbf{scelto}" if x is v['best'] else ""
            ctl.append(f"C{k}: {esc(x['name'])} (fattibilità {x['feas']}, costo {rng(x['cost'])}, rischio residuo {rng(x['res'])}, "
                       f"R.o.C.\\ {num(x['roc'][0])}--{num(x['roc'][1])}){mark}")
        row('Controlli' + (f' {n}' if multi else ''), r" \newline ".join(ctl) + ("" if v['best'] else r" \newline \emph{Nessun controllo con R.o.C.\ minimo positivo: rischio tollerato.}"))
    L += [r"\bottomrule", r"\end{tabularx}", r"\end{center}", ""]
    return L

def summary(ids, caption, label):
    L = [r"\begin{table}[htbp]", r"  \centering", f"  \\caption{{{caption}}}", f"  \\label{{{label}}}", r"  \footnotesize",
         r"  \begin{tabularx}{\linewidth}{@{}l l c c X@{}}", r"    \toprule",
         r"    \textbf{ID} & \textbf{Asset} & \textbf{Rischio} & \textbf{Priorità} & \textbf{Controllo scelto (R.o.C.\ min)}\\", r"    \midrule"]
    for i in ids:
        c = tab[i]
        for n, v in enumerate(c['variants']):
            b = v['best']
            ch = f"{esc(b['name'])} ({num(b['roc'][0])})" if b else r"\emph{rischio tollerato}"
            L.append(f"    {i if n == 0 else ''} & {esc(c['asset']) if n == 0 else ''} & {rng(v['risk'])} & {v['priority']} & {ch}\\\\")
    L += [r"    \bottomrule", r"  \end{tabularx}", r"\end{table}", ""]
    return L

def tolerated(ids):
    tol = [(i, v) for i in ids for v in tab[i]['variants'] if not v['best']]
    if not tol: return []
    L = [r"\paragraph{Rischi tollerati.} Per i casi seguenti nessun controllo ha R.o.C.\ minimo positivo con costo complessivo "
         r"inferiore al valore dell'asset; secondo la regola del metodo il rischio viene tollerato.", r"\begin{itemize}"]
    for i, v in tol:
        var = f", variante {tab[i]['variants'].index(v) + 1}" if len(tab[i]['variants']) > 1 else ""
        L.append(f"  \\item \\codice{{{i}}}{var}: priorità {v['priority']}, strategia in tabella {esc(v['strategy'])}")
    return L + [r"\end{itemize}", ""]

ASSET_ORDER = []
for c in tab.values():
    if c['asset'] not in ASSET_ORDER: ASSET_ORDER.append(c['asset'])
HDR = ("% ===================================================================\n"
       "%  GENERATO da docs/threat model/generator/ - non modificare a mano:\n"
       "%  i numeri vengono da DUAl-STRIDE_version2.xlsx, i testi da texts.py\n"
       "% ===================================================================\n")

# ---------------- abuse
ab = [i for i in tab if i.startswith('AC-')]
L = [HDR, r"\section{Abuse case}", r"\label{sec:abuse-case}", "",
     r"Questa sezione documenta la \emph{decomposizione del rischio} per le minacce intenzionali. Per ogni minaccia degli asset "
     r"dell'attore \emph{System} e per ogni tipo di attaccante è stato definito un \emph{abuse case}, ricavato da una delle quattro "
     r"analisi del metodo: \emph{resistenza} (CAPEC, MITRE ATT\&CK, MITRE ATLAS), \emph{ambiguità} (esperienza del gruppo), "
     r"\emph{debolezze} (CWE, CVE) e \emph{sopravvivenza}. Il flusso di ogni caso segue le fasi \emph{Explore}, \emph{Experiment} ed "
     r"\emph{Exploit} dell'\emph{Execution Flow} di CAPEC. Ogni caso ha un identificativo \codice{AC-<EXT|INT>-<asset>-nn} che "
     r"corrisponde a una o più righe della tabella DUAL-STRIDE (una per controllo alternativo) e a un albero di attacco nel modello "
     r"i* \emph{AD+Attackers}, in cui le dipendenze collegano ogni attaccante ai sotto-attori del System che colpisce.", "",
     r"\paragraph{Attori attaccanti.} \emph{External Attacker} (esterno); \emph{Malicious Developer}, \emph{Malicious Requester}, "
     r"\emph{Compromised Security Analyzer} e \emph{Internal Attacker} (interni).", "",
     r"\paragraph{Valutazione e scelta dei controlli.} Rischio = probabilità $\times$ impatto, con valori minimi e massimi. "
     r"La priorità (\emph{High}, \emph{Medium}, \emph{Low}) e la strategia sono quelle assegnate nella tabella. "
     r"$\mathrm{R.o.C.}_{\min}=(R_{\mathrm{inerente},\min}-R_{\mathrm{residuo},\max})/\mathrm{costo}_{\max}-1$. Tra i controlli "
     r"fattibili si sceglie quello con R.o.C.\ minimo più alto, adottato solo se positivo e con costo complessivo (costo massimo più "
     r"rischio residuo massimo) inferiore al valore minimo dell'asset; altrimenti il rischio è tollerato.", ""]
L += summary(ab, r"Sintesi degli abuse case: rischio inerente (min--max), priorità e controllo scelto.", "tab:abuse-sintesi")
for a in ASSET_ORDER:
    ids = [i for i in ab if tab[i]['asset'] == a]
    if not ids: continue
    L += [f"\\subsection{{Asset {esc(a)}}}", ""]
    for i in ids: L += card(i, ABUSE_V2[i], tab[i], 'abuse')
L += tolerated(ab)
open(OUT_A, 'w', encoding='utf-8').write('\n'.join(L))

# ---------------- misuse
mc = [i for i in tab if i.startswith('MC-')]
L = [HDR, r"\section{Misuse case}", r"\label{sec:misuse-case}", "",
     r"I \emph{misuse case} descrivono i danni causati senza intenzione da un \emph{utente maldestro} (\emph{Clumsy Developer}, "
     r"\emph{Clumsy Requester}): errori di configurazione, verifiche saltate, credenziali deboli. Seguono lo stesso schema degli "
     r"abuse case (Sezione~\ref{sec:abuse-case}); gli identificativi \codice{MC-CLU-<asset>-nn} corrispondono alle righe della tabella "
     r"DUAL-STRIDE e agli alberi del modello i* degli utenti maldestri costruito sull'AD.", ""]
L += summary(mc, r"Sintesi dei misuse case: rischio inerente (min--max), priorità e controllo scelto.", "tab:misuse-sintesi")
for a in ASSET_ORDER:
    ids = [i for i in mc if tab[i]['asset'] == a]
    if not ids: continue
    L += [f"\\subsection{{Asset {esc(a)}}}", ""]
    for i in ids: L += card(i, MISUSE[i], tab[i], 'misuse')
L += tolerated(mc)
open(OUT_M, 'w', encoding='utf-8').write('\n'.join(L))
print('abuse', len(ab), 'misuse', len(mc))
