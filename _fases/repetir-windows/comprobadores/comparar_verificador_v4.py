# -*- coding: utf-8 -*-
"""Compara mi recuento v4 con la segunda implementacion independiente: celda a celda (caso, variante, nivel)
y alerta a alerta (ventana, regla, instante). Solo lee.
Uso (raiz): python _fases/repetir-windows/comprobadores/comparar_verificador_v4.py <carpeta salida del verificador>"""
import collections
import csv
import os
import sys


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


D = "_fases/repetir-windows/datos/recuento"
V = sys.argv[1]
mios = {(r["plataforma"], r["ata_id"], r["variante"]): r for r in leer(D + "/casos_por_variante.csv") if r["ventana"] == "canonica"}
suyos = {(r["plataforma"].strip().lower(), r["ata_id"], r["variante"]): r for r in leer(os.path.join(V, "casos.csv"))}
celdas = difieren = 0
for k, s in suyos.items():
    m = mios.get(k)
    for n in ("N0", "N3", "N7", "N10", "N12"):
        celdas += 1
        if m is None or m[n] != s[n]:
            difieren += 1
            print("  DIFIERE", k, n, "mio", None if m is None else m[n], "suyo", s[n])
print("celdas comparadas: %d | distintas: %d" % (celdas, difieren))

mias = leer(D + "/alertas_contadas.csv")
otras = leer(os.path.join(V, "alertas_contadas.csv"))
for so in ("linux", "windows"):
    for v in ("principal", "alta"):
        a = collections.Counter((x["tag"], x["rule_id"], x["ts"][:23]) for x in mias if x["plataforma"] == so and x["variante"] == v)
        b = collections.Counter((x["tag"], x["rule_id"], x["ts"][:23]) for x in otras
                                if x["plataforma"].strip().lower() == so and x["variante"] == v)
        print("  %-7s %-9s mias %5d  suyas %5d  en comun %5d  solo mias %3d  solo suyas %3d" % (
            so, v, sum(a.values()), sum(b.values()), sum((a & b).values()), sum((a - b).values()), sum((b - a).values())))
        solo = (a - b) + (b - a)
        nuevas = collections.Counter(k[0].split("_")[0] for k in solo.elements())
        if nuevas:
            print("      ATA con diferencias de alertas:", dict(nuevas))
