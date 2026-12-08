# -*- coding: utf-8 -*-
import json, re, copy, sys
from data import *
import os

STRIDE_NAME = {"S":"Spoofing","T":"Tampering","R":"Repudiation","I":"Information disclosure","D":"Denial of service",
               "E":"Elevation of privilege","N":"Danger","U":"Unreliability","A":"Absence of resilience"}
AN_NAME = {"R":"resistenza","A":"ambiguità","D":"debolezze","S":"sopravvivenza"}

def evaluate(c):
    V = ASSETS[c['asset']]
    S = c['p'][0]*c['imp'][0]; T = c['p'][1]*c['imp'][1]
    rows = []
    for ctl in c['controls']:
        n, nit, f, cmin, cmax, rp0, rp1, ri0, ri1 = ctl
        AE, AF = rp0*ri0, rp1*ri1
        r0 = -1 if AF > S else (S-AF)/cmax - 1
        r1 = (T-AE)/cmin - 1
        rows.append(dict(n=n, nit=nit, f=f, c=(cmin,cmax), rp=(rp0,rp1), ri=(ri0,ri1), R=(AE,AF), roc=(r0,r1),
                         ok=(r0 > 0 and cmax+AF < V[1])))
    cands = [r for r in rows if r['ok']]
    best = max(cands, key=lambda r: r['roc'][0]) if cands else None
    return S, T, rows, best

def priority(T):
    return 'Critical' if T >= 8 else 'High' if T >= 6 else 'Medium' if T >= 3.5 else 'Low'

def plain(s):  # da LaTeX a testo
    return s.replace('\\&','&').replace('\\_','_')
