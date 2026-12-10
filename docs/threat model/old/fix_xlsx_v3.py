"""Correzioni a DUAl-STRIDE_version2.xlsx -> version3: celle cambiate in giallo con commento."""
import sys, openpyxl
from copy import copy
from openpyxl.comments import Comment
from openpyxl.styles import PatternFill, Alignment
from openpyxl.utils import column_index_from_string as ci
SRC, DST = sys.argv[1], sys.argv[2]
wb = openpyxl.load_workbook(SRC); ws = wb['Threat Model']
Y = PatternFill('solid', start_color='FFFF00', end_color='FFFF00')
AUTH = 'Revisione 08/12'
def mark(cell, value, why):
    c = ws[cell]; c.value = value; c.fill = Y; c.comment = Comment(why, AUTH, width=320, height=120)
def find(id_, col='D'):
    return [r for r in range(7, ws.max_row+1) if ws[f'{col}{r}'].value == id_]
first = 7; last = max(r for r in range(7, ws.max_row+1) if ws[f'D{r}'].value)

# 1. AC-EXT-CERT-01: probabilità inerente senza controlli
for r in find('AC-EXT-CERT-01'):
    mark(f'O{r}', 0.6, 'Era 0.05. La probabilità inerente si stima SENZA controlli: senza onlyAttestor chiunque può chiamare la funzione di registrazione. Con 0.05-0.3 il R.o.C. min del controllo principale era negativo e la regola avrebbe portato a tollerare il rischio.')
    mark(f'P{r}', 0.9, 'Era 0.3 (vedi O).')
# 2. ID duplicato
r = [r for r in find('AC-EXT-LOGIN-03') if 'DoS against' in str(ws[f'N{r}'].value)][0]
mark(f'D{r}', 'AC-EXT-LOGIN-04', 'Era AC-EXT-LOGIN-03, già usato nella riga sopra per un attacco diverso (flooding vs DoS). Un ID per attacco.')
# 3. Impatto su Code oltre il valore dell'asset
for r in find('AC-INT-CODE-01'):
    for col, v in (('Q', 6), ('R', 10), ('AC', 6), ('AD', 10)):
        old = ws[f'{col}{r}'].value
        mark(f'{col}{r}', v, f'Era {old}. Code vale 5-10: un impatto superiore al valore dell\'asset non è coerente. Impatto limitato a 6-10 (residuo uguale: il controllo agisce sulla probabilità).')
# 7. Attore generico
r = find('AC-INT-LOGIN-01')[0]
mark(f'N{r}', str(ws[f'N{r}'].value).replace('[Internal Attacker]', '[Malicious Requester]'),
     'Era [Internal Attacker] generico. Ogni caso deve avere un tipo di attaccante concreto: un utente autenticato che usa la sessione di un altro = Malicious Requester. Da confermare nel gruppo.')
# 8. LLM attribuito a Verifier Interface
r = find('AC-INT-CODE-01')
for rr in r:
    v = str(ws[f'N{rr}'].value).replace('passed from Off-Chain Oracle to Verifier Interface LLM analyzer',
                                         'dispatched by Verifier Interface to the LLM Security Analyzer')
    mark(f'N{rr}', v, 'Nell\'AD il Verifier Interface smista il codice, l\'analizzatore LLM è il Security Analyzer (fuori dal System).')
# 9. riferimenti mancanti
r = find('MC-CLU-LOGIN-01')[0]
mark(f'N{r}', str(ws[f'N{r}'].value).rstrip('. ') + ' (CAPEC-560; ATT&CK T1078; CWE-521, CWE-1391)',
     'Mancavano i riferimenti ai cataloghi, richiesti per ogni minaccia.')

# Priorità con soglie dichiarate (formula)
for r in range(first, last+1):
    old = ws[f'U{r}'].value
    new = f'=IF(T{r}>=9,"High",IF(T{r}>=4.5,"Medium","Low"))'
    ws[f'U{r}'].value = new
    ws[f'U{r}'].comment = Comment(f'Priorità calcolata dal rischio inerente max (T) con le soglie della nota in fondo. Valore precedente: {old}.', AUTH, width=300, height=80)

# Colonna di selezione (regola del prof con R.o.C. min)
NC = ci('AK')
for rr, txt in ((5, 'Control selection'), (6, 'R.o.C. min rule')):
    src, dst = ws.cell(rr, ci('W')), ws.cell(rr, NC)
    dst.value = txt; dst.font, dst.fill, dst.border, dst.alignment = copy(src.font), copy(src.fill), copy(src.border), copy(src.alignment)
ws.column_dimensions['AK'].width = 30
r = first
while r <= last:
    g1 = r
    while g1 + 1 <= last and ws[f'D{g1+1}'].value == ws[f'D{r}'].value: g1 += 1
    for k in range(r, g1+1):
        c = ws.cell(k, NC); s = ws.cell(k, ci('W'))
        c.font, c.border, c.alignment = copy(s.font), copy(s.border), copy(s.alignment)
        c.value = (f'=IF(MAX(AG${r}:AG${g1})<=0,"TOLERATE (no positive R.o.C. min)",'
                   f'IF(AND(AG{k}>0,Z{k}+AF{k}<B{k},AG{k}=MAX(AG${r}:AG${g1})),"SELECTED","alternative"))')
    r = g1 + 1

note = last + 2
ws.cell(note, 1).value = 'Note'
ws.cell(note, 4).value = (
    'Risk appetite and tolerance (inherent max risk T): T < 4.5 = Low, within risk appetite (accept or monitor); '
    '4.5 <= T < 9 = Medium, within risk tolerance only if a control is selected or the risk is monitored; '
    'T >= 9 = High, must be avoided, transferred or mitigated. '
    'Control selection (official step 7): among feasible controls of the same threat choose the one with the highest R.o.C. min (pessimistic: '
    '(min inherent risk - max residual risk) / max cost - 1); adopt it only if R.o.C. min > 0 and overall cost (max cost + max residual risk) '
    '< min asset value, otherwise the risk is tolerated. Yellow cells: changes of the 08/12 review, reason in the cell comment. '
    'Threat IDs are the same in the abuse/misuse i* diagrams and in the report (Chapter 3).')
ws.cell(note, 4).alignment = Alignment(wrap_text=True, vertical='top')
ws.merge_cells(start_row=note, start_column=4, end_row=note, end_column=23)
ws.row_dimensions[note].height = 110
wb.save(DST); print('rows', first, last, 'note', note)
