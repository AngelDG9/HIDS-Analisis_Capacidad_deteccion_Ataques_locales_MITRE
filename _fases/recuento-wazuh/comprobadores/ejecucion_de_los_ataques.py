# -*- coding: utf-8 -*-
"""¿Se ejecuto cada ataque? Lee la salida que dejo cada guion en las 236 ventanas vigentes (v2) y, para
comparar, en las de la version 1. Solo lee. Uso (raiz del repo): python ejecucion_de_los_ataques.py [salida.csv]"""
import collections
import csv
import glob
import json
import os
import re
import sys

W = "Dataset/Ataques/Resultados/Wazuh"
# marcas de que el guion se paro o de que una parte no se hizo
PARADA = re.compile(r"GUARDARRAIL|^\s*ERROR:|ABORTAD|no pre-staged|ausente|PRESTAGE=FALLO", re.I | re.M)
FALLO = re.compile(r"\b\w*(FALLO|FAIL|FALLIDO)\b|=\s*NO\b|=\s*False\b|\berror\b|no se pudo|denied|denegado|not recognized|no se reconoce|command not found|No such file|FullyQualifiedErrorId", re.I)


def textos(carpeta):
    out = {}
    for raiz, _d, fs in os.walk(carpeta):
        for f in fs:
            if f.endswith((".txt", ".out", ".log")) and f not in ("extraccion.out", "times.log", "sha256_artefacto.txt",
                                                                 "times.log.orquestador", "prestage.out"):
                with open(os.path.join(raiz, f), "rb") as fh:
                    b = fh.read()
                enc = "utf-16" if b[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
                out[f] = b.decode(enc, "replace").replace("\r", "")
    return out


def revisar(carpeta):
    t = textos(carpeta)
    todo = "\n".join(t.values())
    parada = [l.strip() for l in todo.split("\n") if PARADA.search(l)]
    fallos = [l.strip() for l in todo.split("\n") if FALLO.search(l) and not PARADA.search(l)]
    return t, parada, fallos


filas = []
for so in ("linux", "windows"):
    for d in sorted(glob.glob("%s/%s_v2/Logs/ATA*" % (W, so))):
        tag = os.path.basename(d)
        t, parada, fallos = revisar(d)
        rc = ""
        lj = os.path.join(d, "lanzamiento.json")
        if os.path.isfile(lj):
            with open(lj, encoding="utf-8-sig") as fh:
                j = json.load(fh)
            rc = j.get("lanzamiento_rc", j.get("tarea_run_rc", ""))
        filas.append({"plataforma": so, "tag": tag, "ficheros": len(t), "bytes": sum(map(len, t.values())), "rc": rc,
                      "paradas": " || ".join(parada)[:300], "otros_fallos": " || ".join(fallos[:4])[:300]})
if len(sys.argv) > 1:
    with open(sys.argv[1], "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, list(filas[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(filas)
for so in ("linux", "windows"):
    fs = [f for f in filas if f["plataforma"] == so]
    print("\n== %s: %d ventanas | sin ningun texto de salida: %d | rc distinto de 0: %s" % (
        so, len(fs), sum(f["ficheros"] == 0 or f["bytes"] == 0 for f in fs),
        dict(collections.Counter((f["tag"], f["rc"]) for f in fs if str(f["rc"]) not in ("0", ""))) or "ninguno"))
    print("-- ventanas con marca de PARADA:", sum(bool(f["paradas"]) for f in fs))
    for f in fs:
        if f["paradas"]:
            print("   %-13s rc=%s %s" % (f["tag"], f["rc"], f["paradas"][:170]))
    print("-- otras ventanas con alguna linea de fallo (para mirar):")
    for f in fs:
        if f["otros_fallos"] and not f["paradas"]:
            print("   %-13s %s" % (f["tag"], f["otros_fallos"][:200]))
    print("-- ventanas sin texto de salida:", [f["tag"] for f in fs if f["bytes"] == 0][:20])
