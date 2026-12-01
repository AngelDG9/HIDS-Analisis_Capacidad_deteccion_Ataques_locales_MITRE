# -*- coding: utf-8 -*-
"""Tras corregir la agrupacion: un juicio anterior SOLO se reutiliza si el grupo nuevo tiene exactamente
las mismas alertas que uno ya juzgado y se le mostro a los evaluadores el mismo texto. Todo lo demas se
vuelve a juzgar. Uso: python reutilizar_juicios.py <extraccion_antes> <extraccion_nueva> <salida>"""
import collections
import csv
import gzip
import json
import os
import sys

antes, ahora, salida = sys.argv[1:4]


def leer(carpeta):
    grupos = collections.defaultdict(list)
    with gzip.open(os.path.join(carpeta, "rastro.jsonl.gz"), "rt", encoding="utf-8") as fh:
        for linea in fh:
            f = json.loads(linea)
            if f["grupo"] == "R5_candidato":
                grupos[f["candidato"]].append((f["tag"], f["rule_id"], f["ts"], f["seg"], f["nivel"]))
    filas = {r["id"]: r for r in csv.DictReader(open(os.path.join(carpeta, "candidatos.csv"), encoding="utf-8"))}
    return {i: collections.Counter(v) for i, v in grupos.items()}, filas


g0, f0 = leer(antes)
g1, f1 = leer(ahora)
por_conjunto = {frozenset(v.items()): i for i, v in g0.items()}
reutiliza, rejuzgar = {}, []
for i, v in g1.items():
    j = por_conjunto.get(frozenset(v.items()))
    if j and all(f1[i][k] == f0[j][k] for k in ("sistema", "guion", "aviso", "objeto", "quien", "cuando")):
        reutiliza[i] = j
    else:
        rejuzgar.append(i)
os.makedirs(salida, exist_ok=True)
with open(os.path.join(salida, "reutilizados.csv"), "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["id_nuevo", "id_antes"])
    w.writerows(sorted(reutiliza.items()))
with open(os.path.join(salida, "candidatos_ronda2.csv"), "w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, ["id", "sistema", "guion", "aviso", "objeto", "quien", "cuando"])
    w.writeheader()
    w.writerows(sorted((f1[i] for i in rejuzgar), key=lambda c: (c["sistema"], c["guion"], c["id"])))
print("grupos antes %d | ahora %d | juicio reutilizado %d | a juzgar de nuevo %d" % (
    len(g0), len(g1), len(reutiliza), len(rejuzgar)))
print("a juzgar por sistema:", dict(collections.Counter(f1[i]["sistema"] for i in rejuzgar)))
