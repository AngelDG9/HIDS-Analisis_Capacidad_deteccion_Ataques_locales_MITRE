# -*- coding: utf-8 -*-
"""Prepara, para que la revise una PERSONA, una muestra de juicios de los evaluadores automaticos (semilla fija):
12 con SI de los dos, 12 con NO de los dos y 6 en que discrepan (si las hay). Solo lee.
Uso (raiz): python _fases/repetir-windows/comprobadores/muestra_humana.py > _fases/repetir-windows/revision_humana.md"""
import csv
import random

D = "_fases/repetir-windows/datos/recuento"


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


cand = {r["id"]: r for r in leer(D + "/extraccion/candidatos.csv")}
j1 = {r["id"]: r for r in leer(D + "/juicios_evaluador1.csv")}
j2 = {r["id"]: r for r in leer(D + "/juicios_evaluador2.csv")}
rng = random.Random(20261202)
si = sorted(i for i in cand if j1[i]["veredicto"] == "SI" and j2[i]["veredicto"] == "SI")
no = sorted(i for i in cand if j1[i]["veredicto"] == "NO" and j2[i]["veredicto"] == "NO")
disc = sorted(i for i in cand if j1[i]["veredicto"] != j2[i]["veredicto"])
mues = rng.sample(si, 12) + rng.sample(no, 12) + rng.sample(disc, min(6, len(disc)))
print("# Revisión humana de una muestra de juicios\n")
print("Los dos evaluadores automáticos decidieron, sin ver resultados, si **lo que cuenta cada aviso lo causó el ataque** (SI) o no (NO). "
      "Aquí tienes %d casos al azar (%d con SI de los dos, %d con NO de los dos y %d con desacuerdo). "
      "**Para cada uno marca si estás de acuerdo.** Con que revises unos 10 ya sirve; si varios te parecen mal, dímelo y se repasa ese tipo de aviso.\n" % (
          len(mues), 12, 12, len(mues) - 24))
print("Cómo leerlo: *Quién* = el programa que, según el registro, lo provocó. *Qué* = el objeto del aviso (fichero, registro, texto…).\n")
for n, i in enumerate(mues, 1):
    c = cand[i]
    a, b = j1[i]["veredicto"], j2[i]["veredicto"]
    print("### %d. %s · %s" % (n, c["sistema"].capitalize(), c["guion"].replace("_ataque", "").replace(".sh", "").replace(".ps1", "")))
    print("- **Aviso:** %s" % c["aviso"][:160])
    print("- **Qué:** %s" % c["objeto"][:330].replace("\n", " "))
    print("- **Quién:** %s · **Cuándo:** %s" % (c["quien"][:200], c["cuando"]))
    print("- **Evaluadores:** A = %s (%s) · B = %s (%s)" % (a, j1[i].get("motivo", "")[:110], b, j2[i].get("motivo", "")[:110]))
    print("- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______\n")
