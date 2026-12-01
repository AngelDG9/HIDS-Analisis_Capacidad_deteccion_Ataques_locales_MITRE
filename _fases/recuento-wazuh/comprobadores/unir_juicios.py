# -*- coding: utf-8 -*-
"""Compone los juicios definitivos: los reutilizados (grupo identico) + los de la segunda ronda.
Uso: python unir_juicios.py <primera_ronda.csv> <segunda_ronda.csv> <reutilizados.csv> <salida.csv>"""
import csv
import sys


def leer(p):
    return list(csv.DictReader(open(p, encoding="utf-8-sig", newline="")))


r1 = {x["id"]: x for x in leer(sys.argv[1])}
r2 = leer(sys.argv[2])
reu = leer(sys.argv[3])
filas = [dict(r1[x["id_antes"]], id=x["id_nuevo"], ronda="1") for x in reu]
filas += [dict(x, ronda="2") for x in r2]
ids = [f["id"] for f in filas]
if len(ids) != len(set(ids)):
    raise SystemExit("ids repetidos al unir")
with open(sys.argv[4], "w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, ["id", "veredicto", "linea", "motivo", "ronda"], extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(sorted(filas, key=lambda f: f["id"]))
print("juicios unidos:", len(filas), "| de la 1.a ronda:", len(reu), "| de la 2.a:", len(r2))
