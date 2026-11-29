#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prueba_sigma_origen.py - quien provoca cada aviso (prueba PROVISIONAL).
Legitimo: arbol de las 504 acciones simuladas / instrumentacion del laboratorio (keepalive del simulador) / resto del sistema.
Ataques: dentro de [t0,t1], arboles de proceso mas frecuentes detras de las reglas que "aciertan" en casi todos los casos.
Uso: python prueba_sigma_origen.py <dir_analisis> <dir_resultado>
"""
import collections
import csv
import json
import os
import sys

out, res = sys.argv[1], sys.argv[2]
acciones = {l["comando"].strip() for l in csv.DictReader(open(os.path.join(out, "A3_acciones.csv"), encoding="utf-8", newline=""))}

avisos = collections.defaultdict(list)
for l in open(os.path.join(out, "sigma_legitimo.jsonl"), encoding="utf-8"):
    a = json.loads(l)
    avisos[a["_id"]].append(a)


def clase(ev):
    c, p = ev["CommandLine"], ev["ParentCommandLine"] or ""
    if "tfg_keepalive" in c or "tfg_keepalive" in p or "client_ctl.sh" in c or "client_ctl.sh" in p:
        return "instrumentacion del laboratorio (vigilante del simulador)"
    if (c.startswith("bash -c ") and c[8:].strip() in acciones) or (p.startswith("bash -c ") and p[8:].strip() in acciones) or ev["ParentImage"].endswith("/ghosts.client.linux"):
        return "actividad simulada (las 504 acciones)"
    return "resto (sistema u otros)"


origen = collections.Counter()
por_regla = collections.defaultdict(collections.Counter)
for l in open(os.path.join(out, "v1l_eventos.jsonl"), encoding="utf-8"):
    ev = json.loads(l)
    for a in avisos.get(ev["_id"], ()):
        k = clase(ev)
        origen[k] += 1
        por_regla[a["regla"]][k] += 1
print("LEGITIMO 72 h - avisos por origen:", dict(origen))
for r, c in sorted(por_regla.items(), key=lambda kv: -sum(kv[1].values())):
    print("   %-52s %s" % (r[:52], dict(c)))

print("\nATAQUES - durante [t0,t1], quien lanza lo que casa (3 reglas presentes en casi todos los casos):")
objetivo = ("File and Directory Discovery - Linux", "Local System Accounts Discovery Attempt - Linux", "System Information Discovery")
quien = collections.defaultdict(collections.Counter)
casos = collections.defaultdict(lambda: collections.defaultdict(set))
for l in open(os.path.join(out, "sigma_ataques.jsonl"), encoding="utf-8"):
    a = json.loads(l)
    if a["_en_ataque"] and a["regla"] in objetivo:
        k = ((a["ParentCommandLine"] or "(padre desconocido)")[:90], a["CommandLine"][:60])
        quien[a["regla"]][k] += 1
        casos[a["regla"]][k].add(a["_ventana"].split("_")[0])
detalle = {}
for r in objetivo:
    print("  ==", r)
    detalle[r] = []
    for k, n in quien[r].most_common(5):
        print("     %4d avisos en %2d casos | padre: %s\n          cmd: %s" % (n, len(casos[r][k]), k[0], k[1]))
        detalle[r].append({"padre": k[0], "comando": k[1], "avisos": n, "casos": len(casos[r][k])})
json.dump({"legitimo_por_origen": origen, "legitimo_por_regla": por_regla, "ataques_reglas_genericas": detalle},
          open(os.path.join(res, "prueba_sigma_origen.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print("DONE")
