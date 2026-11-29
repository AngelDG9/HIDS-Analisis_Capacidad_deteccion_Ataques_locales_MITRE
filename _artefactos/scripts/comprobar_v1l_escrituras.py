#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""comprobar_v1l_escrituras.py - A3b: las acciones que NO lanzan programas (solo el shell escribe) dejan rastro?
Busca en EBPF security_file_open hecho por el MISMO pid del `bash -c` sobre el fichero de destino de la redireccion.
Ademas: control del control negativo (que accion empareja al desplazar 67 min). Solo lee.
Uso: python comprobar_v1l_escrituras.py <cosecha> <dir_analisis>
"""
import collections
import csv
import datetime as dt
import glob
import gzip
import json
import os
import re
import sys

cosecha, out = sys.argv[1], sys.argv[2]
UTC = dt.timezone.utc


def epoch(s):
    base, _, frac = s.rstrip("Z").partition(".")
    t = dt.datetime.strptime(base.replace(" ", "T"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC).timestamp()
    return t + (float("0." + frac) if frac else 0.0)


filas = list(csv.DictReader(open(os.path.join(out, "A3_acciones.csv"), encoding="utf-8", newline="")))
sin = [r for r in filas if r["hijos_ebpf"] == "0"]
execs = collections.defaultdict(list)
with gzip.open(os.path.join(out, "ebpf_exec.jsonl.gz"), "rt", encoding="utf-8", errors="replace") as f:
    for line in f:
        d = json.loads(line)
        a = d["EventData"].get("argv") or []
        if len(a) == 3 and a[1] == "-c" and os.path.basename(a[0]) == "bash":
            execs[a[2].strip()].append((epoch(d["System"]["Timestamp"]), d["System"]["ProcessID"]))
busco = {}
for r in sin:
    t = epoch(r["hora_libro_utc"])
    c = [x for x in execs[r["comando"].strip()] if -5 <= x[0] - t <= 30]
    t_x, pid = min(c, key=lambda x: abs(x[0] - t))
    busco[pid] = {"t": t_x, "cmd": r["comando"], "abiertos": set()}
rx_pid = re.compile(rb'"ProcessID":(\d+),')
pids = {str(p).encode() for p in busco}
for p in sorted(glob.glob(os.path.join(cosecha, "crudo_servidor", "monitoring", "Linux.Events.EBPF", "2026-11-2[5-7].json"))):
    with open(p, "rb") as f:
        for line in f:
            if b'"security_file_open"' not in line:
                continue
            m = rx_pid.search(line)
            if not m or m.group(1) not in pids:
                continue
            d = json.loads(line)
            reg = busco[d["System"]["ProcessID"]]
            if 0 <= epoch(d["System"]["Timestamp"]) - reg["t"] <= 60:
                reg["abiertos"].add((d["EventData"].get("pathname"), d["EventData"].get("flags", 0)))
    print(os.path.basename(p), "leido", flush=True)
con = 0
faltan = []
for pid, reg in busco.items():
    # destinos de redireccion del comando (> o >>), sin /dev/null ni descriptores
    destinos = [m.group(1) for m in re.finditer(r">>?\s*(/[^\s;&|)]+)", reg["cmd"]) if not m.group(1).startswith("/dev/")]
    escritos = {p for p, fl in reg["abiertos"] if fl & 3}                      # O_WRONLY u O_RDWR
    fijos = [x for x in destinos if "$" not in x]
    patron = [x.split("$")[0] for x in destinos if "$" in x]                    # nombres con fecha: se compara el prefijo
    ok = bool(destinos) and all(x in escritos for x in fijos) and all(any(e.startswith(q) for e in escritos) for q in patron)
    con += ok
    if not ok:
        faltan.append({"cmd": reg["cmd"][:220], "destinos": destinos, "escritos_por_el_shell": sorted(escritos)[:6]})
# control negativo: que accion empareja al desplazar 67 min
neg = []
for r in filas:
    t = epoch(r["hora_libro_utc"]) + 4020
    if any(-5 <= x[0] - t <= 30 for x in execs[r["comando"].strip()]):
        neg.append((r["hora_libro_utc"], r["comando"][:120], [dt.datetime.fromtimestamp(x[0], UTC).strftime("%d %H:%M:%S") for x in execs[r["comando"].strip()]][:8]))
res = {"acciones_sin_programas_hijos": len(busco), "con_la_escritura_vista_en_EBPF": con, "sin_ver": faltan,
       "control_negativo_67min_coincidencias": neg}
json.dump(res, open(os.path.join(out, "A3b_escrituras.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print(json.dumps(res, indent=1, ensure_ascii=False)[:5000])
print("DONE")
