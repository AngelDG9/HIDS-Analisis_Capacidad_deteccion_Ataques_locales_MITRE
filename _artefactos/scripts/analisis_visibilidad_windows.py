#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""analisis_visibilidad_windows.py - huellas vistas por Wazuh y por Velociraptor en Windows, ventana a ventana.

Para cada ventana de Velociraptor Windows (carpeta de resultados) y la ventana equivalente de Wazuh Windows (v2/v4), lee los
sucesos con `visibilidad_comun`, toma la ventana [inicio del guion, t1 + 2 s] y comprueba cada huella de los DOS evaluadores.
Salida: CSV una fila por (ventana, evaluador, huella, tipo, fuente: wazuh | vr_evtx | vr_etw) con visto 0/1, y un resumen.
Uso:  python analisis_visibilidad_windows.py --vr-out <.../Velociraptor/windows_v1> --vr-raw <raw> --salida <csv> [--solo ATA070,...]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import visibilidad_comun as VC     # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
VR_EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
SENALES = {1: os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "senales_evaluador1.csv"),
           2: os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "senales_evaluador2.csv")}
WAZUH = {  # carpeta de resultados y de crudo de Wazuh por caso: v4 para los repetidos el 1-dic, v2 para el resto
    "v2": (os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", "windows_v2"), r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw"),
    "v4": (os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", "windows_v4"), r"D:\TFG-VMs\repetir-windows-2026-12\raw"),
}
REPETIDOS_V4 = {"ATA058", "ATA078", "ATA080", "ATA091", "ATA098", "ATA099", "ATA100", "ATA101", "ATA102", "ATA106"}


def ventana_wazuh(ata, it):
    ver = "v4" if ata in REPETIDOS_V4 else "v2"
    out, raw = WAZUH[ver]
    tag = "%s_iter%d" % (ata, it)
    lj = json.load(open(os.path.join(out, "Logs", tag, "lanzamiento.json"), encoding="utf-8"))
    su = VC.sucesos_wazuh_windows(os.path.join(raw, "%s_archives_002.jsonl.gz" % tag))
    return su, VC.epoch(lj["t1"]), tag


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vr-out", required=True)
    ap.add_argument("--vr-raw", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--solo", default="")
    ap.add_argument("--tmp", default=r"D:\TFG-VMs\vr-windows-campana\tmp_evtx")
    a = ap.parse_args()
    sen = {n: VC.leer_senales(SENALES[n]) for n in (1, 2)}
    solo = {x for x in a.solo.split(",") if x}
    filas = []
    for tag in sorted(os.listdir(os.path.join(a.vr_out, "Logs"))):
        ata, it = tag.split("_iter")
        it = int(it)
        if solo and ata not in solo:
            continue
        lj = json.load(open(os.path.join(a.vr_out, "Logs", tag, "lanzamiento.json"), encoding="utf-8"))
        if lj.get("estado") not in ("OK", "NO_VALIDO"):
            continue
        t1 = VC.epoch(lj["t1"])
        fuentes = {}
        w, t1w, _ = ventana_wazuh(ata, it)
        fuentes["wazuh"] = (w, t1w)
        rawd = os.path.join(a.vr_raw, tag)
        ev = VC.sucesos_vr_evtx(os.path.join(rawd, "evtx"), VC.epoch(lj["t0"]) - 120, t1 + 30, VR_EXE, a.tmp)
        fuentes["vr_evtx"] = (ev, t1)
        fuentes["vr_etw"] = (VC.sucesos_vr_etw(rawd), t1)
        for fuente, (su, t1f) in fuentes.items():
            ini = VC.inicio_guion(su, ata)
            if ini is None:                    # el ojo no ve ni el arranque del guion: se usa el t0 del orquestador
                ini = VC.epoch(lj["t0"])
                origen_ini = "t0_orquestador"
            else:
                origen_ini = "guion"
            for n in (1, 2):
                for s in sen[n].get(ata, []):
                    v, c = VC.huella_vista(s, su, ini - 0.5, t1f + 2)
                    filas.append([tag, ata, it, n, s["tipo"], s["patron"], fuente, int(v), c, origen_ini, len(su)])
        print(tag, {f: sum(1 for x in filas if x[0] == tag and x[6] == f and x[7]) for f in fuentes}, flush=True)
    with open(a.salida, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["ventana", "ata", "iter", "evaluador", "tipo", "patron", "fuente", "visto", "n", "inicio_desde", "sucesos_fuente"])
        w.writerows(filas)


if __name__ == "__main__":
    main()
