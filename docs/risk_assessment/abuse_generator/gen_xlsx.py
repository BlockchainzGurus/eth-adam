from gen import *
import openpyxl
from copy import copy as ccopy
from openpyxl.utils import get_column_letter, column_index_from_string as ci

SRC = sys.argv[1]; DST = sys.argv[2]
wb = openpyxl.load_workbook(SRC)
ws = wb['Threat Model']
NCOL = ci('AK')

# stile della prima riga dati come modello
style = {}
for col in range(1, ci('AJ')+1):
    c = ws.cell(7, col)
    style[col] = (ccopy(c.font), ccopy(c.fill), ccopy(c.border), ccopy(c.alignment), c.number_format)
style[NCOL] = style[ci('W')]

# righe MC esistenti (decisioni del gruppo, mantenute così come sono)
old = []
for r in range(7, ws.max_row+1):
    vals = {col: ws.cell(r, col).value for col in range(1, ci('AJ')+1)}
    if vals[ci('D')] and str(vals[ci('D')]).startswith('MC-'):
        old.append(vals)
# pulizia
for r in range(7, ws.max_row+60):
    for col in range(1, NCOL+1):
        ws.cell(r, col).value = None

def put(r, col, v):
    if isinstance(col, str): col = ci(col)
    cell = ws.cell(r, col); cell.value = v
    f, fi, b, a, nf = style[col]
    cell.font, cell.fill, cell.border, cell.alignment, cell.number_format = ccopy(f), ccopy(fi), ccopy(b), ccopy(a), nf

def formulas(r, g0, g1):
    put(r,'S',f'=O{r}*Q{r}'); put(r,'T',f'=P{r}*R{r}')
    put(r,'AE',f'=AA{r}*AC{r}'); put(r,'AF',f'=AB{r}*AD{r}')
    put(r,'AG',f'=IF(AND(Y{r}=0,Z{r}=0),0,IF(Z{r}>0,IF(Y{r}<0,"ERROR",IF(AF{r}>S{r},-1,(S{r}-AF{r})/Z{r}-1)),"ERROR"))')
    put(r,'AH',f'=IF(AND(Y{r}=0,Z{r}=0),0,IF(Z{r}>0,IF(Y{r}>0,(T{r}-AE{r})/Y{r}-1,IF(Y{r}=0,"+∞","ERROR")),"ERROR"))')
    put(r,'AI',f'=IF(Z{r}=0,B{r}-T{r},B{r}-Z{r}-AF{r})'); put(r,'AJ',f'=IF(Z{r}=0,C{r}-S{r},C{r}-Y{r}-AE{r})')
    put(r,'AK',f'=IF(MAX(AG${g0}:AG${g1})<=0,"TOLERATE (no positive R.o.C.)",'
               f'IF(AND(AG{r}>0,Z{r}+AF{r}<B{r},AG{r}=MAX(AG${g0}:AG${g1})),"SELECTED","alternative"))')

r = 7
order = ["LOGIN","CODE","SBOM","CERT"]
for a in order:
    name, vmin, vmax, _ = ASSETS[a]
    for c in [x for x in CASES if x['asset']==a]:
        S,T,rows,best = evaluate(c)
        g0, g1 = r, r+len(c['controls'])-1
        for k, ctl in enumerate(c['controls'], 1):
            n, nit, f, cmin, cmax, rp0, rp1, ri0, ri1 = ctl
            put(r,'A',name); put(r,'B',vmin); put(r,'C',vmax); put(r,'D',c['id'])
            for col in 'EFGHIJKLM': put(r,col,None)
            for ch in c['stride']: put(r, STRIDE_COLS[ch], 'X')
            put(r,'N',f"[{ACTORS[c['actor']]}] {c['title']} ({plain(c['refs'])}).")
            put(r,'O',c['p'][0]); put(r,'P',c['p'][1]); put(r,'Q',c['imp'][0]); put(r,'R',c['imp'][1])
            put(r,'U',priority(T)); put(r,'V',c['strategy']); put(r,'W',f"C{k} - {n}")
            put(r,'X',f); put(r,'Y',cmin); put(r,'Z',cmax); put(r,'AA',rp0); put(r,'AB',rp1); put(r,'AC',ri0); put(r,'AD',ri1)
            formulas(r, g0, g1); r += 1
    for v in [x for x in old if x[ci('A')] == name]:
        for col, val in v.items():
            put(r, col, val)
        formulas(r, r, r); r += 1
last = r-1
put(5,'AK','Control selection'); put(6,'AK','R.o.C. rule')
for rr in (5,6):
    src = ws.cell(rr, ci('W')); dst = ws.cell(rr, NCOL)
    dst.font, dst.fill, dst.border, dst.alignment = ccopy(src.font), ccopy(src.fill), ccopy(src.border), ccopy(src.alignment)
ws.column_dimensions['AK'].width = 30
note = r+1
ws.cell(note,1).value = 'Note'
ws.cell(note,4).value = ('AC rows: one row per alternative control (C1, C2, ...). Selection rule (official project steps): among feasible '
    'controls choose the one with the highest R.o.C.; adopt it only if R.o.C. > 0 and overall cost < asset value, otherwise tolerate. '
    'Pessimistic reading used here: R.o.C. min (col AG) and overall cost = max cost + max residual risk (Z+AF) compared with min value (B). '
    'Priority of AC rows from max inherent risk (T): Critical >= 8, High >= 6, Medium >= 3.5, Low < 3.5. '
    'Risk appetite: T < 3.5 (accept/monitor); risk tolerance: T < 6. Threat IDs map 1-to-1 to the abuse cases in the report (Chapter 3) '
    'and to the attack trees in the AD+Attackers i* diagram. MC rows unchanged from the team draft.')
ws.cell(note,4).alignment = openpyxl.styles.Alignment(wrap_text=True, vertical='top')
ws.merge_cells(start_row=note, start_column=4, end_row=note, end_column=23)
ws.row_dimensions[note].height = 90
for rr in range(7, last+1):
    ws.row_dimensions[rr].height = ws.row_dimensions[7].height

# Policy Objectives: nuovi asset e titolo
po = wb['Policy Objectives']
title = 'eth-adam — Oracles for Software Bill of Materials on DLT'
po['B1'] = title
ws['C1'] = title.replace(' — ', ': ')
scale = po['C10'].value
# Policy Objectives: Login aggiunto in testa (riga 6), gli altri asset scendono di una riga
rows = [('LOGIN',)] + [(k,) for k in ('CODE','SBOM','CERT')]
oldobj = {po[f'A{r}'].value: (po[f'B{r}'].value, po[f'C{r}'].value) for r in (6,7,8)}
for i, (a,) in enumerate(rows):
    rr = 6 + i
    name, vmin, vmax, obj = ASSETS[a]
    for col in 'ABC':
        src = po[f'{col}8']; dst = po[f'{col}{rr}']
        dst.font, dst.fill, dst.border, dst.alignment = ccopy(src.font), ccopy(src.fill), ccopy(src.border), ccopy(src.alignment)
    po[f'A{rr}'] = name; po[f'B{rr}'] = f'{vmin}-{vmax}'
    po[f'C{rr}'] = obj if obj else oldobj[name][1]
    po.row_dimensions[rr].height = po.row_dimensions[8].height
po['A10'] = None; po['C10'] = None
po['A12'] = 'Scale Note'; po['C12'] = scale
po['A12'].font = ccopy(po['A10'].font) if po['A10'].font else po['A12'].font
po['C12'].alignment = openpyxl.styles.Alignment(wrap_text=True, vertical='top')
po.row_dimensions[12].height = 60
wb.save(DST)
print('rows', 7, last)
