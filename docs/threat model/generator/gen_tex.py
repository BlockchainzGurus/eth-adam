"""Genera 03a_abuse_cases.tex e 03b_misuse_cases.tex dalla tabella (numeri) e da texts.py (testi)."""
import re, sys
from texts import *
from table import load
XLSX, OUT_A, OUT_M = sys.argv[1:4]
tab = {c['id']: c for c in load(XLSX)}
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
def best(c): return next((k for k in c['controls'] if k['sel'].startswith('SELECTED')), None)

def card(cid, t, c, kind):
    actors = t['actor'] if isinstance(t['actor'], list) else [t['actor']]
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
        tree = (' OR ' if t.get('steps_or') else ' AND ').join(esc(s) for s in t['steps'])
        if t.get('res'): tree += f"; risorsa: {esc(t['res'])}"
        if t.get('parent') or t.get('also_under'):
            br = t.get('parent') or t.get('also_under')
            tree = f"ramo \\emph{{{br}}} dell'albero \\emph{{{EVADE[0]}}} (AND tra SAST, LLM e DAST); foglie: " + tree
        row('Attack tree', tree)
    else:
        leaves = t.get('or_leaves') or [t['title']]
        row('Albero (misuse)', ' OR '.join(esc(x) for x in leaves))
    row('Riferimenti', esc(c['refs']) if c['refs'] else r'\emph{da completare}')
    row('Rischio inerente', f"probabilità {rng(c['p'])}, impatto {rng(c['imp'])}, rischio {rng(c['risk'])} "
        f"(priorità {c['priority']}, strategia {esc(c['strategy'])})")
    b = best(c); ctl = []
    for k, x in enumerate(c['controls'], 1):
        mark = r" $\Rightarrow$ \textbf{scelto}" if x is b else ""
        ctl.append(f"C{k}: {esc(x['name'])} (fattibilità {x['feas']}, costo {rng(x['cost'])}, rischio residuo {rng(x['res'])}, "
                   f"R.o.C.\\ {num(x['roc'][0])}--{num(x['roc'][1])}){mark}")
    row('Controlli', r" \newline ".join(ctl) + ("" if b else r" \newline \emph{Nessun controllo con R.o.C.\ minimo positivo: rischio tollerato.}"))
    L += [r"\bottomrule", r"\end{tabularx}", r"\end{center}", ""]
    return L

def summary(ids, caption, label):
    L = [r"\begin{table}[htbp]", r"  \centering", f"  \\caption{{{caption}}}", f"  \\label{{{label}}}", r"  \footnotesize",
         r"  \begin{tabularx}{\linewidth}{@{}l l c c X@{}}", r"    \toprule",
         r"    \textbf{ID} & \textbf{Asset} & \textbf{Rischio} & \textbf{Priorità} & \textbf{Controllo scelto (R.o.C.\ min)}\\", r"    \midrule"]
    for i in ids:
        c = tab[i]; b = best(c)
        ch = f"{esc(b['name'])} ({num(b['roc'][0])})" if b else r"\emph{rischio tollerato}"
        L.append(f"    {i} & {esc(c['asset'])} & {rng(c['risk'])} & {c['priority']} & {ch}\\\\")
    L += [r"    \bottomrule", r"  \end{tabularx}", r"\end{table}", ""]
    return L

def tolerated(ids):
    tol = [i for i in ids if not best(tab[i])]
    if not tol: return []
    return [r"\paragraph{Rischi tollerati.} Per i casi seguenti nessun controllo ha R.o.C.\ minimo positivo e, secondo la regola "
            r"del metodo, il rischio viene tollerato: " + ', '.join(f"\\codice{{{i}}} (priorità {tab[i]['priority']})" for i in tol) +
            r". Dove la priorità è \emph{High}, il rischio supera la soglia di tolleranza: le stime di questi casi vanno riviste "
            r"oppure va scelta una strategia diversa dalla mitigazione.", ""]

ASSET_ORDER = []
for c in tab.values():
    if c['asset'] not in ASSET_ORDER: ASSET_ORDER.append(c['asset'])
HDR = ("% ===================================================================\n"
       "%  GENERATO da docs/threat model/generator/ - non modificare a mano:\n"
       "%  i numeri vengono da DUAl-STRIDE_version3.xlsx, i testi da texts.py\n"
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
     r"\paragraph{Attori attaccanti.} \emph{External Attacker} (esterno); \emph{Malicious Developer}, \emph{Malicious Requester} e "
     r"\emph{Compromised Security Analyzer} (interni).", "",
     r"\paragraph{Valutazione e scelta dei controlli.} Rischio = probabilità $\times$ impatto, con valori minimi e massimi. "
     r"Priorità dal rischio inerente massimo: \emph{Low} sotto 4,5 (entro l'appetito al rischio), \emph{Medium} da 4,5 a 9 (entro la "
     r"tolleranza solo se controllato o monitorato), \emph{High} da 9 in su (da evitare, trasferire o mitigare). "
     r"$\mathrm{R.o.C.}_{\min}=(R_{\mathrm{inerente},\min}-R_{\mathrm{residuo},\max})/\mathrm{costo}_{\max}-1$. Tra i controlli "
     r"fattibili si sceglie quello con R.o.C.\ minimo più alto, adottato solo se positivo e con costo complessivo (costo massimo più "
     r"rischio residuo massimo) inferiore al valore minimo dell'asset; altrimenti il rischio è tollerato.", ""]
L += summary(ab, r"Sintesi degli abuse case: rischio inerente (min--max), priorità e controllo scelto.", "tab:abuse-sintesi")
for a in ASSET_ORDER:
    ids = [i for i in ab if tab[i]['asset'] == a]
    if not ids: continue
    L += [f"\\subsection{{Asset {esc(a)}}}", ""]
    for i in ids: L += card(i, ABUSE[i], tab[i], 'abuse')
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
