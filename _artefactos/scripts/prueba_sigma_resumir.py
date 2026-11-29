#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prueba_sigma_resumir.py - resumen ORIENTATIVO de la prueba provisional (NO es TPR ni FPR).
Uso: python prueba_sigma_resumir.py <dir_analisis> <dir_resultado>
"""
import collections
import csv
import json
import os
import sys

out, res = sys.argv[1], sys.argv[2]
os.makedirs(res, exist_ok=True)


def leer(n):
    return [json.loads(l) for l in open(os.path.join(out, n), encoding="utf-8")]


atq, leg = leer("sigma_ataques.jsonl"), leer("sigma_legitimo.jsonl")
dur = [a for a in atq if a["_en_ataque"]]
casos_dur, casos_cualq = collections.defaultdict(set), collections.defaultdict(set)
for a in atq:
    c = a["_ventana"].split("_")[0]
    casos_cualq[c].add(a["regla"])
    if a["_en_ataque"]:
        casos_dur[c].add(a["regla"])
reglas = collections.defaultdict(lambda: {"durante_ataque": 0, "casos_durante": set(), "fuera_ataque": 0, "legitimo_72h": 0, "nivel": ""})
for a in atq:
    r = reglas[a["regla"]]
    r["nivel"] = a["nivel"]
    if a["_en_ataque"]:
        r["durante_ataque"] += 1
        r["casos_durante"].add(a["_ventana"].split("_")[0])
    else:
        r["fuera_ataque"] += 1
for a in leg:
    r = reglas[a["regla"]]
    r["nivel"] = a["nivel"]
    r["legitimo_72h"] += 1
with open(os.path.join(res, "prueba_sigma_por_regla.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["regla", "nivel", "avisos_durante_ataque", "casos_distintos_durante_ataque", "avisos_en_preparacion", "avisos_legitimo_72h", "ejemplo_comando_durante_ataque", "ejemplo_comando_legitimo"])
    for t, r in sorted(reglas.items(), key=lambda kv: -len(kv[1]["casos_durante"])):
        e1 = next((a["CommandLine"] for a in dur if a["regla"] == t), "")
        e2 = next((a["CommandLine"] for a in leg if a["regla"] == t), "")
        w.writerow([t, r["nivel"], r["durante_ataque"], len(r["casos_durante"]), r["fuera_ataque"], r["legitimo_72h"], e1[:200], e2[:200]])
with open(os.path.join(res, "prueba_sigma_por_caso.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["caso", "reglas_distintas_durante_ataque", "nombres"])
    for i in range(1, 56):
        c = "ATA%03d" % i
        w.writerow([c, len(casos_dur.get(c, ())), " | ".join(sorted(casos_dur.get(c, ())))])
todos = sorted({a["_ventana"].split("_")[0] for a in atq} | set(casos_dur))
print("reglas que disparan alguna vez:", len(reglas), "de 123")
print("avisos: durante el ataque %d | en la preparacion %d | legitimo 72 h %d" % (len(dur), len(atq) - len(dur), len(leg)))
print("casos (de 55) con >=1 aviso durante el ataque:", len(casos_dur))
print("casos con >=1 aviso de nivel high/critical durante el ataque:", len({a["_ventana"].split("_")[0] for a in dur if a["nivel"] in ("high", "critical")}))
print()
for titulo, clave in (("MAS AVISOS EN EL LEGITIMO", lambda r: r["legitimo_72h"]), ("MAS AVISOS EN LA PREPARACION", lambda r: r["fuera_ataque"]), ("EN MAS CASOS DE ATAQUE", lambda r: len(r["casos_durante"]))):
    print("==", titulo)
    for t, r in sorted(reglas.items(), key=lambda kv: -clave(kv[1]))[:9]:
        print("   %-68s %-8s ataque=%4d casos=%2d prep=%5d legit=%4d" % (t[:68], r["nivel"], r["durante_ataque"], len(r["casos_durante"]), r["fuera_ataque"], r["legitimo_72h"]))
print("DONE")
