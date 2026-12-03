#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resumen de un CSV de visibilidad (analisis_visibilidad_windows/linux.py): huellas vistas por tipo y fuente (repeticion 1, por
evaluador), union de las fuentes de Velociraptor frente a Wazuh, y diferencias entre repeticion 1 y 2. Generico: lee las fuentes del
propio fichero. Uso: python resumen_visibilidad.py <csv> <salida.txt>"""
import collections
import csv
import sys


def main(ent, sal):
    r = list(csv.DictReader(open(ent, encoding="utf-8")))
    fuentes = sorted({x["fuente"] for x in r}, key=lambda f: (f != "wazuh", f))
    out = ["filas=%d ventanas=%d fuentes=%s (repeticion 1 en las tablas)" % (len(r), len({x["ventana"] for x in r}), fuentes)]
    for ev in ("1", "2"):
        out.append("\n== evaluador %s: huellas vistas / huellas" % ev)
        t = collections.defaultdict(lambda: [0, 0])
        for x in r:
            if x["iter"] == "1" and x["evaluador"] == ev:
                t[(x["tipo"], x["fuente"])][1] += 1
                t[(x["tipo"], x["fuente"])][0] += int(x["visto"])
        out.append("%-22s " % "tipo" + " ".join("%10s" % f for f in fuentes))
        tot = collections.defaultdict(lambda: [0, 0])
        for ti in sorted({k[0] for k in t}):
            fila = []
            for f in fuentes:
                a, b = t[(ti, f)]
                fila.append("%d/%d" % (a, b))
                tot[f][0] += a
                tot[f][1] += b
            out.append("%-22s " % ti + " ".join("%10s" % c for c in fila))
        out.append("%-22s " % "TOTAL" + " ".join("%10s" % ("%d/%d" % tuple(tot[f])) for f in fuentes))
    vis = collections.defaultdict(dict)
    for x in r:
        if x["iter"] == "1":
            vis[(x["ata"], x["evaluador"], x["tipo"], x["patron"])][x["fuente"]] = int(x["visto"])
    vr = [f for f in fuentes if f != "wazuh"]
    c = collections.Counter()
    for d in vis.values():
        v = any(d.get(f, 0) for f in vr)
        c["huellas"] += 1
        c["wazuh"] += d.get("wazuh", 0)
        c["velociraptor (union de %s)" % "+".join(vr)] += int(v)
        c["alguno"] += int(v or d.get("wazuh", 0))
        c["solo wazuh"] += int(bool(d.get("wazuh", 0)) and not v)
        c["solo velociraptor"] += int(v and not d.get("wazuh", 0))
        c["ninguno"] += int(not (v or d.get("wazuh", 0)))
    out.append("\n== huellas unicas (ataque, evaluador, huella), repeticion 1\n" + "\n".join("%s: %d" % kv for kv in c.items()))
    d1, d2 = {}, {}
    for x in r:
        (d1 if x["iter"] == "1" else d2)[(x["ata"], x["evaluador"], x["tipo"], x["patron"], x["fuente"])] = int(x["visto"])
    dif = [k for k in d1 if k in d2 and d1[k] != d2[k]]
    out.append("\n== determinismo: %d comparaciones entre repeticion 1 y 2, %d diferencias" % (len(d1), len(dif)))
    out += ["%s rep1=%d rep2=%d" % (k, d1[k], d2[k]) for k in dif[:60]]
    open(sal, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("\n".join(out[:40]))


if __name__ == "__main__":
    main(*sys.argv[1:3])
