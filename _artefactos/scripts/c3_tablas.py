#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_tablas.py - bloque `reglas-externas`, paso E6: tablas de la capa C3 a partir de lo que dejan c3_windows/c3_linux (fase
contar) y c3_legitimo. Escribe en --salida (normalmente `_fases/reglas-externas/datos/`):

  deteccion_c3.csv     plataforma, hids, conjunto, umbral -> casos detectados (ventana canonica = repeticion 1), principal y
                       alta; los mismos casos en la repeticion 2; y la lectura «solo reglas que NO saltan en las 72 h normales»
  falsas_alarmas_c3.csv copia de c3_legitimo (avisos por origen, por hora y por accion de la receta)
  por_caso_c3.csv      un caso por fila: tecnica, Wazuh C1 (de las tablas vigentes), y C3 de cada HIDS (principal, todos los
                       conjuntos) en los tres umbrales
Uso: python c3_tablas.py --windows D:\\TFG-VMs\\c3\\windows --linux D:\\TFG-VMs\\c3\\linux --legitimo D:\\TFG-VMs\\c3\\legitimo
        --salida _fases/reglas-externas/datos
"""
from __future__ import annotations

import argparse
import collections
import csv
import glob
import os
import shutil
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
C1 = os.path.join(REPO, "_fases", "repetir-windows", "datos", "recuento", "casos_por_variante.csv")
UMBRALES = ("low+", "medium+", "high+")
NORMAL = {("windows", "wazuh"): "wazuh_windows", ("windows", "velociraptor"): "vr_windows", ("windows", "velociraptor_etw"): "vr_windows_ojo",
          ("linux", "wazuh"): "wazuh_linux", ("linux", "velociraptor"): "vr_linux", ("linux", "velociraptor_ebpf"): "vr_linux_ojo"}
ORDEN = ("wazuh", "velociraptor", "velociraptor_etw", "velociraptor_ebpf")      # velociraptor_* = .evtx/auditd MAS su ojo propio


def leer(p):
    with open(p, encoding="utf-8-sig") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


def tecnicas():
    out = {}
    for p in glob.glob(os.path.join(REPO, "Dataset", "Ataques", "Comandos", "**", "ATA*_ataque*.*"), recursive=True):
        ata = os.path.basename(p)[:6]
        out.setdefault(ata, os.path.basename(os.path.dirname(p)).split("-")[0])
    return out


def c1_wazuh():
    """Casos detectados por Wazuh C1 (vigente, principal, ventana canonica): {plataforma: {umbral: set(ata)}}."""
    out = collections.defaultdict(lambda: collections.defaultdict(set))
    for r in leer(C1):
        if r["variante"] != "principal" or r["ventana"] != "canonica":
            continue
        for u, col in (("cualquiera", "N0"), ("7+", "N7"), ("10+", "N10")):
            if int(r[col]) > 0:
                out[r["plataforma"]][u].add(r["ata_id"])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", required=True)
    ap.add_argument("--linux", required=True)
    ap.add_argument("--legitimo", required=True)
    ap.add_argument("--salida", required=True)
    a = ap.parse_args(argv)
    os.makedirs(a.salida, exist_ok=True)
    normal = collections.defaultdict(set)              # fuente normal -> reglas que saltan (cualquier origen, sin informativas)
    pn = os.path.join(a.legitimo, "reglas_en_normal.csv")
    for r in leer(pn):
        if r["origen"] == "*" and r["umbral"] == "low+":
            normal[r["fuente"]].add(r["regla"])
    fuentes_normales = {r["fuente"] for r in leer(pn)}
    filas, por_caso = [], collections.defaultdict(dict)
    for pl, d in (("windows", a.windows), ("linux", a.linux)):
        av = leer(os.path.join(d, "avisos_contados.csv"))
        det = collections.defaultdict(set)
        for r in av:
            if not r["tag"].endswith("_iter1"):
                continue
            nv = int(r["nivel"])
            ata = r["tag"].split("_")[0]
            for u, n in (("low+", 3), ("medium+", 7), ("high+", 10)):
                if nv < n:
                    continue
                for conj in (r["conjunto"], "TODOS"):
                    det[(r["fuente"], conj, r["variante"], u, "todas")].add(ata)
                    if r["rule_id"] not in normal.get(NORMAL[(pl, r["fuente"])], set()):
                        det[(r["fuente"], conj, r["variante"], u, "sin_reglas_del_normal")].add(ata)
        rep = {(x["fuente"], x["conjunto"], x["variante"], x["umbral"]): x for x in leer(os.path.join(d, "casos_detectados.csv"))}
        conjs = sorted({k[1] for k in det} | {"TODOS"})
        for fuente in [f for f in ORDEN if f in {r["fuente"] for r in av} or f in ("wazuh", "velociraptor")]:
            normal_ok = NORMAL[(pl, fuente)] in fuentes_normales
            for conj in conjs:
                for u in UMBRALES:
                    p = det[(fuente, conj, "principal", u, "todas")]
                    al = det[(fuente, conj, "alta", u, "todas")]
                    p2 = det[(fuente, conj, "principal", u, "sin_reglas_del_normal")]
                    x = rep.get((fuente, conj, "principal", u), {})
                    filas.append([pl, fuente, conj, u, len(p), len(al), x.get("casos_rep2", ""), x.get("coinciden_rep1_rep2", ""),
                                  len(p2) if normal_ok else "pendiente (72 h sin grabar)", " ".join(sorted(p))])
                    if conj == "TODOS":
                        for ata in p:
                            por_caso[(pl, ata)]["c3_%s_%s" % (fuente, u)] = 1
    with open(os.path.join(a.salida, "deteccion_c3.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["plataforma", "hids", "conjunto", "umbral", "casos_principal", "casos_alta", "casos_rep2", "coinciden_rep1_rep2",
                    "casos_principal_sin_reglas_que_saltan_en_normal", "casos"])
        w.writerows(filas)
    shutil.copyfile(os.path.join(a.legitimo, "falsas_alarmas.csv"), os.path.join(a.salida, "falsas_alarmas_c3.csv"))
    tec = tecnicas()
    c1 = c1_wazuh()
    with open(os.path.join(a.salida, "por_caso_c3.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        cols = ["c3_%s_%s" % (f, u) for f in ORDEN for u in UMBRALES]
        w.writerow(["plataforma", "ata", "tecnica", "wazuh_c1_cualquiera", "wazuh_c1_7+", "wazuh_c1_10+"] + cols)
        for pl, rango in (("linux", range(1, 56)), ("windows", range(56, 110))):
            for n in rango:
                ata = "ATA%03d" % n
                w.writerow([pl, ata, tec.get(ata, "")] + [int(ata in c1[pl][u]) for u in ("cualquiera", "7+", "10+")] +
                           [por_caso[(pl, ata)].get(c, 0) for c in cols])
    for f in filas:
        if f[2] == "TODOS":
            print(f[:9])
    return 0


if __name__ == "__main__":
    sys.exit(main())
