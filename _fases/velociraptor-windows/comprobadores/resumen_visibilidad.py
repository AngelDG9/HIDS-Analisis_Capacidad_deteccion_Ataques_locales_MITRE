#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resumen de `visibilidad_campana.csv` (salida de analisis_visibilidad_windows.py): huellas vistas por tipo y ojo, union de ojos
de Velociraptor frente a Wazuh, y diferencias entre repeticion 1 y 2. Uso: python resumen_visibilidad.py <csv> <salida.txt>"""
import collections
import csv
import sys


def main(ent, sal):
    r = list(csv.DictReader(open(ent, encoding="utf-8")))
    out = ["filas=%d ventanas=%d (repeticion 1 para las tablas)" % (len(r), len({x["ventana"] for x in r}))]
    for ev in ("1", "2"):
        out.append("\n== evaluador %s: huellas vistas / huellas" % ev)
        t = collections.defaultdict(lambda: [0, 0])
        for x in r:
            if x["iter"] == "1" and x["evaluador"] == ev:
                k = (x["tipo"], x["fuente"])
                t[k][1] += 1
                t[k][0] += int(x["visto"])
        out.append("%-22s %9s %9s %9s" % ("tipo", "wazuh", "vr_evtx", "vr_etw"))
        tot = collections.defaultdict(lambda: [0, 0])
        for ti in sorted({k[0] for k in t}):
            fila = []
            for f in ("wazuh", "vr_evtx", "vr_etw"):
                a, b = t[(ti, f)]
                fila.append("%d/%d" % (a, b))
                tot[f][0] += a
                tot[f][1] += b
            out.append("%-22s %9s %9s %9s" % (ti, *fila))
        out.append("%-22s %9s %9s %9s" % ("TOTAL", *["%d/%d" % tuple(tot[f]) for f in ("wazuh", "vr_evtx", "vr_etw")]))
    vis = collections.defaultdict(dict)
    for x in r:
        if x["iter"] == "1":
            vis[(x["ata"], x["evaluador"], x["tipo"], x["patron"])][x["fuente"]] = int(x["visto"])
    c = collections.Counter()
    for d in vis.values():
        c["huellas"] += 1
        c["wazuh"] += d["wazuh"]
        c["velociraptor (evtx o etw)"] += int(bool(d["vr_evtx"] or d["vr_etw"]))
        c["alguno de los tres"] += int(any(d.values()))
        c["solo wazuh"] += int(bool(d["wazuh"]) and not (d["vr_evtx"] or d["vr_etw"]))
        c["solo velociraptor"] += int(not d["wazuh"] and bool(d["vr_evtx"] or d["vr_etw"]))
        c["ninguno"] += int(not any(d.values()))
    out.append("\n== huellas unicas (ataque, evaluador, huella), repeticion 1\n" + "\n".join("%s: %d" % kv for kv in c.items()))
    d1, d2 = {}, {}
    for x in r:
        (d1 if x["iter"] == "1" else d2)[(x["ata"], x["evaluador"], x["tipo"], x["patron"], x["fuente"])] = int(x["visto"])
    dif = [k for k in d1 if k in d2 and d1[k] != d2[k]]
    out.append("\n== determinismo: %d comparaciones entre repeticion 1 y 2, %d diferencias" % (len(d1), len(dif)))
    out += ["%s rep1=%d rep2=%d" % (k, d1[k], d2[k]) for k in dif]
    open(sal, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main(*sys.argv[1:3])
