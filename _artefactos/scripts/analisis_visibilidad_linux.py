#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""analisis_visibilidad_linux.py - huellas vistas por Wazuh y por Velociraptor en LINUX, ventana a ventana (bloque `analisis-final`, A1).

Misma idea y mismo criterio que `analisis_visibilidad_windows.py`: huellas escritas por DOS evaluadores a ciegas desde el codigo de
cada guion (`_fases/velociraptor-windows/datos/senales_evaluador*.csv`, que cubren tambien los guiones de Linux) buscadas en lo que
guardo cada sistema, en la ventana [arranque del guion, t1 + 2 s]. Fuentes:
  wazuh     auditd tal como lo guardo Wazuh (`archives`)
  vr_audit  el `audit.log` que subio Velociraptor (mismos bytes que leia Wazuh)
  vr_ebpf   el sensor propio de Velociraptor (EBPF)
Ventanas: las 110 `_iter1/_iter2` (mismo guion en los dos HIDS; ATA049 repetido el 1-dic).
Uso: python analisis_visibilidad_linux.py --salida <csv>
"""
from __future__ import annotations

import argparse
import csv
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import visibilidad_comun as VC     # noqa: E402
import c3_linux as CL              # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
SENALES = {1: os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "senales_evaluador1.csv"),
           2: os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "senales_evaluador2.csv")}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--salida", required=True)
    ap.add_argument("--solo", default="")
    a = ap.parse_args(argv)
    sen = {n: VC.leer_senales(SENALES[n]) for n in (1, 2)}
    solo = {x for x in a.solo.split(",") if x}
    filas = []
    for tag in CL.ventanas():
        ata, it = tag.split("_iter")
        if solo and ata not in solo:
            continue
        fuentes = {}
        _, wraw = CL.wazuh_origen(tag)
        tw0, tw1 = CL.tiempos("wazuh", tag)
        fuentes["wazuh"] = (VC.sucesos_wazuh_linux(sorted(glob.glob(os.path.join(wraw, "%s_archives_001*.jsonl.gz" % tag)))), tw0, tw1)
        _, vraw = CL.vr_origen(tag)
        tv0, tv1 = CL.tiempos("velociraptor", tag)
        fuentes["vr_audit"] = (VC.sucesos_vr_audit(sorted(glob.glob(os.path.join(vraw, tag, "audit.log*.gz"))), tv0 - 60, tv1 + 120), tv0, tv1)
        eb = os.path.join(vraw, tag, "Linux.Events.EBPF.jsonl.gz")
        fuentes["vr_ebpf"] = (VC.sucesos_vr_ebpf(eb) if os.path.isfile(eb) else [], tv0, tv1)
        for fuente, (su, t0, t1) in fuentes.items():
            ini = VC.inicio_guion(su, ata)
            origen = "guion"
            if ini is None:
                ini, origen = t0, "t0_orquestador"
            for n in (1, 2):
                for s in sen[n].get(ata, []):
                    v, c = VC.huella_vista(s, su, ini - 0.5, t1 + 2)
                    filas.append([tag, ata, int(it), n, s["tipo"], s["patron"], fuente, int(v), c, origen, len(su)])
        print(tag, {f: sum(1 for x in filas if x[0] == tag and x[6] == f and x[7]) for f in fuentes}, flush=True)
    with open(a.salida, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["ventana", "ata", "iter", "evaluador", "tipo", "patron", "fuente", "visto", "n", "inicio_desde", "sucesos_fuente"])
        w.writerows(filas)


if __name__ == "__main__":
    main()
