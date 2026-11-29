#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prueba_sigma_arbol_ataque.py - cuenta los avisos que provoca el PROPIO ataque (prueba PROVISIONAL).
Raiz del ataque = la ejecucion del script `ATAxxx_ataque.sh`; arbol = esa raiz y todo lo que desciende de ella (por PID de padre
resuelto, o el mismo PID cuando el proceso se transforma). Limite declarado: lo que el ataque haga ejecutar a OTRO servicio
(cron, systemd, at) queda fuera de este arbol. Uso: python prueba_sigma_arbol_ataque.py <dir_analisis> <dir_resultado>
"""
import collections
import csv
import json
import os
import re
import sys

out, res = sys.argv[1], sys.argv[2]
rx_raiz = re.compile(r"^(\S*/)?(bash|sh)( -\w+)* (\S*/)?(ATA\d{3})\w*_?ataque\w*\.sh( |$)")
arbol_ids, raices = set(), collections.Counter()
pids = collections.defaultdict(set)
for line in open(os.path.join(out, "v1_eventos.jsonl"), encoding="utf-8"):   # ya vienen en orden temporal por ventana
    e = json.loads(line)
    v = e["_ventana"]
    m = rx_raiz.match(e["CommandLine"])
    if m and m.group(5) == v.split("_")[0]:
        raices[v] += 1
        pids[v].add(e["_pid"])
        arbol_ids.add(e["_id"])
    elif pids[v] and (e["_pid"] in pids[v] or e["_ppid"] in pids[v] or e["_padre_pid"] in pids[v]):
        pids[v].add(e["_pid"])
        arbol_ids.add(e["_id"])
ventanas = sorted(pids)
sin_raiz = [v for v in ventanas if not raices[v]]
por_ventana = collections.defaultdict(list)
for line in open(os.path.join(out, "sigma_ataques.jsonl"), encoding="utf-8"):
    a = json.loads(line)
    if a["_id"] in arbol_ids:
        por_ventana[a["_ventana"]].append(a)
casos = ["ATA%03d" % i for i in range(1, 56)]
filas = []
for c in casos:
    r1 = {a["regla"] for a in por_ventana.get(c + "_iter1", [])}
    r2 = {a["regla"] for a in por_ventana.get(c + "_iter2", [])}
    nivel = {a["regla"]: a["nivel"] for it in ("_iter1", "_iter2") for a in por_ventana.get(c + it, [])}
    utiles = sorted(r for r in r1 | r2 if nivel[r] in ("medium", "high", "critical"))
    filas.append([c, raices[c + "_iter1"], raices[c + "_iter2"], len(r1), len(r2), int(r1 == r2), " | ".join(sorted(r1 | r2)), " | ".join(utiles)])
with open(os.path.join(res, "prueba_sigma_por_caso.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["caso", "raices_iter1", "raices_iter2", "reglas_iter1", "reglas_iter2", "mismas_reglas_en_las_dos", "reglas_del_arbol_del_ataque", "de_nivel_medio_o_mas"])
    w.writerows(filas)
resumen = {
    "ventanas": len(ventanas), "ventanas_sin_raiz_del_ataque": sin_raiz, "ejecuciones_en_los_arboles": len(arbol_ids),
    "casos_con_algun_aviso_del_ataque": sum(1 for f in filas if f[3] or f[4]),
    "casos_con_aviso_en_las_dos_repeticiones": sum(1 for f in filas if f[3] and f[4]),
    "casos_con_aviso_nivel_medio_o_mas": sum(1 for f in filas if f[7]),
    "casos_con_aviso_nivel_alto_o_critico": len({a["_ventana"].split("_")[0] for l in por_ventana.values() for a in l if a["nivel"] in ("high", "critical")}),
    "casos_con_las_mismas_reglas_en_las_dos_repeticiones": sum(f[5] for f in filas),
    "reglas_distintas_que_disparan_en_arboles_de_ataque": collections.Counter(r for f in filas for r in f[6].split(" | ") if r).most_common(),
}
json.dump(resumen, open(os.path.join(res, "prueba_sigma_arbol_ataque.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print(json.dumps(resumen, indent=1, ensure_ascii=False))
print("casos sin ningun aviso del ataque:", [f[0] for f in filas if not (f[3] or f[4])])
print("casos donde las repeticiones difieren:", [f[0] for f in filas if not f[5]])
print("DONE")
