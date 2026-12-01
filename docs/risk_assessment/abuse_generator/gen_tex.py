from gen import *
DST = sys.argv[1]

def esc(s):
    s = re.sub(r'(?<!\\)([#%&_$])', r'\\\1', s)
    s = s.replace('"', "''").replace(' > ', ' $>$ ').replace('~', r'\textasciitilde{}').replace('--', '-{}-')
    return s

def num(x):
    if abs(x) >= 0.1 or x == 0:
        return (f"{x:.2f}".rstrip('0').rstrip('.')).replace('.', ',')
    return (f"{x:.3f}".rstrip('0').rstrip('.')).replace('.', ',')

def stride_names(st):
    return ', '.join(STRIDE_NAME[c] for c in st)

def an_names(a):
    return ', '.join(AN_NAME[x.strip()] for x in a.split(','))

L = []
w = L.append
w(r"""% =====================================================================
%  Abuse case (generato da docs/risk_assessment/abuse/ - non modificare a mano
%  i valori numerici: vanno cambiati nei dati e rigenerati, o tenuti allineati
%  con DUAl-STRIDEv3_abuse.xlsx)
% =====================================================================
\section{Abuse case}
\label{sec:abuse-case}

Questa sezione documenta la fase di \emph{decomposizione del rischio} per le minacce intenzionali.
Per ogni minaccia di ogni asset dell'attore \emph{System} e per ogni tipo di attaccante è stato definito un
\emph{abuse case}, ricavato da una delle quattro analisi previste dal metodo: \emph{resistenza} (cataloghi CAPEC,
ATT\&CK e ATLAS), \emph{ambiguità} (analisi condotta in parallelo da due coppie del gruppo e poi confrontata),
\emph{debolezze} (cataloghi CWE e CVE, comprese le dipendenze del sistema stesso) e \emph{sopravvivenza} (condizioni in cui il
sistema non riesce a operare o a ripartire). Il flusso di ogni caso segue le fasi \emph{Explore}, \emph{Experiment} ed
\emph{Exploit} dell'\emph{Execution Flow} di CAPEC. I casi accidentali (utente maldestro) sono descritti nella sezione dei
misuse case.

Ogni caso ha un identificativo \codice{AC-<attore>-<asset>-nn} (\codice{EXT} = attaccante esterno, \codice{INT} = attaccante
interno) che corrisponde a una o più righe della tabella DUAL-STRIDE (una riga per ogni controllo alternativo) e a un albero
di attacco nel modello i* \emph{AD+Attackers} (Figura~\ref{fig:ad-attackers}).

\paragraph{Attori attaccanti.} L'attore esterno è l'\emph{External Attacker}. Gli attaccanti interni sono specializzazioni
(\emph{is-a}) dell'attore \emph{Internal Attacker}: \emph{Malicious Developer} (vuole un certificato per codice vulnerabile o
malevolo), \emph{Malicious Requester} (abusa del servizio per raccogliere informazioni o esaurirne le risorse),
\emph{Compromised Security Analyzer} (un analizzatore compromesso, anche \emph{is-a} Security Analyzer), \emph{Malicious
Administrator} (operatore con ruoli privilegiati) e \emph{Rogue Consortium Validator} (membro del consorzio Besu che controlla
nodi validatori).

\paragraph{Asset.} Oltre a \emph{Code}, \emph{SBOM} e \emph{Certificate}, l'analisi ha fatto emergere due asset del System:
le \emph{Signing keys} (chiavi di firma di oracolo, analizzatori e amministratori: chi le possiede emette certificati validi)
e l'\emph{Analysis service} (coda dei job, inferenza GPU, evidence store e RPC di Besu), introdotti nel modello come nuove
risorse dell'attore System.

\paragraph{Valutazione e scelta dei controlli.} Per ogni caso sono indicati probabilità e impatto inerenti (minimo e
massimo) e almeno due controlli alternativi con costo, probabilità e impatto residui. Il R.o.C. è calcolato come
$\mathrm{R.o.C.}=(R_{\mathrm{inerente}}-R_{\mathrm{residuo}})/\mathrm{costo}-1$; il valore minimo usa l'ipotesi pessimistica
$(R_{\mathrm{inerente,min}}-R_{\mathrm{residuo,max}})/\mathrm{costo}_{\max}-1$. Secondo la regola del metodo, tra i controlli
fattibili si sceglie quello con R.o.C.\ più alto, e lo si adotta solo se il R.o.C.\ è positivo e il costo complessivo
(costo massimo più rischio residuo massimo) è inferiore al valore minimo dell'asset; altrimenti il rischio viene tollerato.
Valori, impatti e costi sono in unità economiche normalizzate (k€ equivalenti), le probabilità in $(0,1]$.

\begin{figure}[htbp]
  \centering
  \IfFileExists{immagini/ad_attackers.pdf}{%
    \includegraphics[width=\linewidth]{immagini/ad_attackers.pdf}}{%
    \fbox{\parbox{0.9\linewidth}{\centering\small Esportare da piStar il diagramma\\
    \codice{docs/iStar model/cases/abuse\_cases\_AD\_attackers.pistar.txt}\\ in \codice{immagini/ad\_attackers.pdf}}}}
  \caption{Modello i* AD+Attackers: attaccanti esterni e interni con i rispettivi alberi di attacco.}
  \label{fig:ad-attackers}
\end{figure}
""")

# tabella riassuntiva
w(r"""\begin{table}[htbp]
  \centering
  \caption{Sintesi degli abuse case: rischio inerente (min--max) e controllo scelto con la regola del R.o.C.}
  \label{tab:abuse-sintesi}
  \footnotesize
  \begin{tabularx}{\linewidth}{@{}l l l c X@{}}
    \toprule
    \textbf{ID} & \textbf{Attore} & \textbf{Asset} & \textbf{Rischio} & \textbf{Controllo scelto (R.o.C.\ min)}\\
    \midrule""")
short = {"EXT":"Esterno","DEV":"Mal. Developer","REQ":"Mal. Requester","ANL":"Comp. Analyzer","ADM":"Mal. Admin","VAL":"Rogue Validator"}
for a in ["CODE","SBOM","CERT","KEY","SVC"]:
    for c in [x for x in CASES if x['asset']==a]:
        S,T,rows,best = evaluate(c)
        choice = f"{esc(best['nit'])} ({num(best['roc'][0])})" if best else r"\emph{rischio tollerato}"
        w(f"    {c['id'].replace('AC-','')} & {short[c['actor']]} & {ASSETS[a][0]} & {num(S)}--{num(T)} & {choice}\\\\")
w(r"""    \bottomrule
  \end{tabularx}
\end{table}
""")

titles = {"CODE":"Asset Code","SBOM":"Asset SBOM","CERT":"Asset Certificate","KEY":"Asset Signing keys","SVC":"Asset Analysis service"}
for a in ["CODE","SBOM","CERT","KEY","SVC"]:
    w(f"\\subsection{{{titles[a]}}}\n")
    for c in [x for x in CASES if x['asset']==a]:
        S,T,rows,best = evaluate(c)
        w(f"\\subsubsection*{{\\codice{{{c['id']}}} --- {esc(c['it_title'])}}}")
        w(f"\\label{{abuse:{c['id']}}}")
        w(r"\begin{center}\small")
        w(r"\begin{tabularx}{\linewidth}{@{}>{\bfseries}p{0.2\linewidth} X@{}}")
        w(r"\toprule")
        w(f"Attore & {ACTOR_IT[c['actor']]}\\\\")
        w(f"Bersaglio (AD) & {', '.join(TARGET_IT[t] for t in c['targets'])}\\\\")
        w(f"Minaccia & {stride_names(c['stride'])} su \\emph{{{ASSETS[a][0]}}} (\\emph{{{c['goal']}}})\\\\")
        w(f"Analisi & {an_names(c['an'])}\\\\")
        w(f"Descrizione & {esc(c['desc'])}\\\\")
        w(f"Precondizioni & {esc(c['pre'])}\\\\")
        fl = c['flow']
        w(f"Flow (CAPEC) & \\emph{{Explore:}} {esc(fl[0])}; \\emph{{Experiment:}} {esc(fl[1])}; \\emph{{Exploit:}} {esc(fl[2])}.\\\\")
        op = ' OR ' if c.get('steps_or') else ' AND '
        tree = op.join(esc(s) for s in c['steps'])
        if c.get('res'): tree += f"; risorsa: {esc(c['res'])}"
        if c.get('parent'):
            tree = (f"ramo di \\emph{{{c['parent']}}} nell'albero \\emph{{Evade all security analyzers}} "
                    f"(AND tra SAST, LLM e DAST); foglie: " + tree)
        w(f"Attack tree & {tree}\\\\")
        w(f"Riferimenti & {c['refs']}\\\\")
        w(f"Rischio inerente & probabilità {num(c['p'][0])}--{num(c['p'][1])}, impatto {num(c['imp'][0])}--{num(c['imp'][1])}, "
          f"rischio {num(S)}--{num(T)} (priorità {priority(T)}, strategia {c['strategy']})\\\\")
        ctl = []
        for k, r in enumerate(rows, 1):
            mark = r" $\Rightarrow$ \textbf{scelto}" if best is r else ""
            ctl.append(f"C{k}: {esc(r['nit'])} (fattibilità {r['f']}, costo {num(r['c'][0])}--{num(r['c'][1])}, "
                       f"rischio residuo {num(r['R'][0])}--{num(r['R'][1])}, R.o.C.\\ {num(r['roc'][0])}--{num(r['roc'][1])}){mark}")
        w("Controlli & " + r" \newline ".join(ctl) + ("" if best else r" \newline \emph{Nessun controllo con R.o.C.\ minimo positivo: rischio tollerato.}") + "\\\\")
        w(r"\bottomrule")
        w(r"\end{tabularx}")
        w(r"\end{center}" + "\n")

w(r"""\paragraph{Rischi tollerati.} Per \codice{AC-INT-CERT-07} (backdoor nascosta al DAST) nessun controllo ha R.o.C.\ minimo
positivo: il rischio è accettato perché l'attacco ha successo solo se elude \emph{anche} SAST e LLM (nodo AND dell'albero
\emph{Evade all security analyzers}), che sono già mitigati da \codice{AC-INT-CERT-02}, \codice{-03} e \codice{-04}.
Per \codice{AC-INT-CERT-06} (validatori del consorzio) la probabilità inerente è bassa e il costo di aumentare i validatori
supera la riduzione di rischio: la strategia è \emph{monitorare} la produzione dei blocchi.
""")
open(DST, 'w', encoding='utf-8').write('\n'.join(L))
print('ok', len(L))
