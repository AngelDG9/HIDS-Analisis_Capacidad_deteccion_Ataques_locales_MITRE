#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_sin_dobles.py - en los ATAQUES, un aviso repetido cuenta una vez, como ya se hacia en las 72 h normales.

Dos repeticiones que inflaban las alertas TP de las reglas externas (los casos detectados no cambian):
  1. Windows: el motor emite dos lineas identicas (misma regla, mismo suceso) en algunos sucesos de PowerShell.
     Linux y las 72 h ya las quitaban («una regla avisa una vez por suceso»); `c3_windows` no.
  2. Linux con sensores propios: la misma ejecucion vista por auditd y por EBPF (misma regla, mismo PID, < 2 s).
Este programa copia los intermedios a D:\\TFG-VMs\\c3_sin_dobles\\<sistema>, quita las repetidas y repite `rastro` y
`contar` con los programas originales. No toca D:\\TFG-VMs\\c3.

Uso (raiz del repo): python _artefactos/scripts/c3_sin_dobles.py [linux|windows]      (necesita pyyaml)
"""
import collections
import csv
import json
import os
import shutil
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import c3_linux as CL          # noqa: E402
import c3_windows as CW        # noqa: E402

ORIGEN = r"D:\TFG-VMs\c3"
DESTINO = r"D:\TFG-VMs\c3_sin_dobles"
EBPF = "velociraptor_ebpf"


def quitar_dobles(ruta_entrada, ruta_salida, por_proceso):
    vistos, previas = set(), collections.defaultdict(list)
    n = quitadas = 0
    with open(ruta_entrada, encoding="utf-8") as e, open(ruta_salida, "w", encoding="utf-8", newline="\n") as s:
        for l in e:
            a = json.loads(l)
            k = (a.get("_ventana"), a["regla_id"], a.get("_ref"), a.get("_categoria", ""))
            if k in vistos:
                quitadas += 1
                continue
            vistos.add(k)
            if por_proceso and a.get("_categoria") == "process_creation":
                ta = float(a.get("_t") or 0)
                v = previas[(a.get("_ventana"), a["regla_id"], a.get("_pid"))]
                if any(abs(ta - x) < 2 for x in v):
                    quitadas += 1
                    continue
                v.append(ta)
            s.write(l)
            n += 1
    return n, quitadas


def contados(ruta):
    with open(ruta, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def hacer(so):
    origen, destino = os.path.join(ORIGEN, so), os.path.join(DESTINO, so)
    if os.path.isdir(destino):
        shutil.rmtree(destino)
    shutil.copytree(origen, destino)
    modulo = CL if so == "linux" else CW
    fuentes = ("wazuh", "velociraptor", EBPF) if so == "linux" else CW.FUENTES
    for fuente in fuentes:
        nombre = "avisos_%s.jsonl" % fuente
        n, q = quitar_dobles(os.path.join(origen, nombre), os.path.join(destino, nombre), so == "linux" and fuente == EBPF)
        print("%s %s: quedan %d avisos, repetidos quitados %d" % (so, fuente, n, q), flush=True)
    modulo.f_rastro(destino)
    modulo.f_contar(destino, origen)                   # mismos juicios de los evaluadores
    antes = contados(os.path.join(origen, "avisos_contados.csv"))
    despues = contados(os.path.join(destino, "avisos_contados.csv"))
    for fuente in fuentes:
        for nivel in (3, 7, 10, 12):
            for variante in ("principal", "alta"):
                def medir(filas):
                    mias = [r for r in filas if r["fuente"] == fuente and r["variante"] == variante and r["tag"].endswith("_iter1")
                            and int(r["nivel"]) >= nivel]
                    return len(mias), {r["tag"].split("_")[0] for r in mias}
                (a0, c0), (a1, c1) = medir(antes), medir(despues)
                if variante == "principal":
                    print("RESULTADO %s %-18s nivel>=%-2d alertas %4d -> %4d | casos %2d -> %2d" % (so, fuente, nivel, a0, a1, len(c0), len(c1)), flush=True)
                if c0 != c1:
                    raise SystemExit("NO CUADRA: cambian los casos %s %s %s %d: fuera %s dentro %s" % (so, fuente, variante, nivel,
                                     sorted(c0 - c1), sorted(c1 - c0)))


if __name__ == "__main__":
    for so in (sys.argv[1:] or ("linux", "windows")):
        hacer(so)
