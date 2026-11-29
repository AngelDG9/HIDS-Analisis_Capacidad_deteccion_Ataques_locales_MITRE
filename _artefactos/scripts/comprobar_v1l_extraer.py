#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""comprobar_v1l_extraer.py - paso A1 de la comprobacion de V1-L (codigo NUEVO, no usa el exportador de la cosecha).
Recorre TODOS los ficheros diarios de Linux.Events.EBPF (cortando por la hora del EVENTO, no por el dia de recepcion),
cuenta las filas de [t0,t1], busca lineas duplicadas exactas y deja aparte las de ejecucion (sched_process_exec) y red.
Solo lee el crudo. Uso: python comprobar_v1l_extraer.py <cosecha> <salida>
"""
import collections
import glob
import gzip
import hashlib
import json
import os
import re
import sys

T0, T1 = "2026-11-25T00:00:00", "2026-11-28T00:00:00"
cosecha, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
rx_ts = re.compile(rb'^\{"System":\{"Timestamp":"([0-9T:\-]{19})(\.\d+)?Z"')
rx_ev = re.compile(rb'"EventName":"([^"]+)"')
tipos = collections.Counter()
fuera = malas = total = dup = 0
vistas = set()
f_exec = gzip.open(os.path.join(out, "ebpf_exec.jsonl.gz"), "wb", compresslevel=3)
f_net = gzip.open(os.path.join(out, "ebpf_connect.jsonl.gz"), "wb", compresslevel=3)
ficheros = sorted(glob.glob(os.path.join(cosecha, "crudo_servidor", "monitoring", "Linux.Events.EBPF", "*.json")))
for p in ficheros:
    n_f = 0
    with open(p, "rb") as f:
        for line in f:
            m = rx_ts.match(line)
            if not m:
                malas += 1
                continue
            ts, frac = m.group(1).decode(), (m.group(2) or b"")
            if ts < T0 or ts > T1 or (ts == T1 and frac.strip(b".0")):
                fuera += 1
                continue
            e = rx_ev.search(line)
            nombre = e.group(1).decode() if e else "?"
            h = hashlib.blake2b(line.rstrip(b"\r\n"), digest_size=8).digest()
            if h in vistas:
                dup += 1
            else:
                vistas.add(h)
            tipos[nombre] += 1
            total += 1
            n_f += 1
            if nombre == "sched_process_exec":
                f_exec.write(line)
            elif nombre == "security_socket_connect":
                f_net.write(line)
    print(os.path.basename(p), "filas en ventana:", n_f, flush=True)
f_exec.close()
f_net.close()
res = {"ficheros": [os.path.basename(p) for p in ficheros], "filas_en_ventana": total, "filas_fuera": fuera,
       "lineas_ilegibles": malas, "duplicadas_exactas": dup, "por_tipo": dict(tipos.most_common())}
json.dump(res, open(os.path.join(out, "A1_recuento.json"), "w", encoding="utf-8"), indent=1)
print(json.dumps(res, indent=1))
print("DONE")
