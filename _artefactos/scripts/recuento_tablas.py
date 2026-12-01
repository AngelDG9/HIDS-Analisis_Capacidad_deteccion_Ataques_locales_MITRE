#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_tablas.py - genera las tablas del bloque `recuento-wazuh` con los PROGRAMAS DE TABLAS DE SIEMPRE
(sin modificarlos). Antes, `--modo reproducir` regenera las v2 a partir de los auditados v2 y comprueba que el
cuerpo sale identico: asi las diferencias de las v3 vienen solo de la regla de recuento.

Uso (desde la raiz):  python _artefactos/scripts/recuento_tablas.py --modo reproducir --tmp CARPETA
                      python _artefactos/scripts/recuento_tablas.py --modo v3
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

W = "Dataset/Ataques/Resultados/Wazuh"
PLATAFORMAS = {
    "linux": {"suf": "", "indice": "Hojas/ATA_index.csv", "t3": "Hojas/T3_legitimo.csv",
              "catalogo": "Dataset/Legitimo/legitimo_72h/analisis/catalogo_ruido_72h.csv",
              "eventos": "Dataset/Legitimo/legitimo_72h/analisis/eventos_alerta_72h.csv.gz"},
    "windows": {"suf": "_windows", "indice": "Hojas/ATA_index_windows_b2.csv", "t3": "Hojas/T3_legitimo_windows.csv",
                "catalogo": "Dataset/Legitimo/windows/legitimo_72h/analisis/catalogo_ruido_windows.csv",
                "eventos": "Dataset/Legitimo/windows/legitimo_72h/analisis/eventos_alerta_windows.csv.gz"},
}


def ejecutar(script, *args):
    cmd = [sys.executable, os.path.join("_artefactos", "scripts", script)] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1"))
    if r.returncode:
        raise SystemExit("FALLA %s %s\n%s\n%s" % (script, " ".join(args), r.stdout[-2000:], r.stderr[-2000:]))
    return r.stdout.strip()


def tablas(so, auditado, bitacora, destino, version, nota, salida):
    p = PLATAFORMAS[so]
    s = p["suf"]
    n = {k: "%s/%s%s_%s.csv" % (destino, k, s, version) for k in
         ("T2_ataques", "T4_rendimiento", "T5_pruning", "T5_steps", "T5_doble_uso")}
    salida.append(ejecutar("tabla2_ataques.py", "--auditado", auditado, "--ata-index", p["indice"], "--bitacora", bitacora,
                           "--ficha-dir", "%s/%s" % (W, so), "--nota", nota, "--out", n["T2_ataques"]))
    salida.append(ejecutar("tabla4_rendimiento.py", "--t2", n["T2_ataques"], "--t3", p["t3"], "--auditado", auditado,
                           "--out", n["T4_rendimiento"]))
    salida.append(ejecutar("tabla5_pruning.py", "--t2", n["T2_ataques"], "--t3", p["t3"], "--auditado", auditado,
                           "--out", n["T5_pruning"], "--steps", n["T5_steps"]))
    salida.append(ejecutar("cruzar_doble_uso.py", "--catalogo", p["catalogo"], "--indice", p["eventos"],
                           "--auditado", auditado, "--out", n["T5_doble_uso"]))
    return n


def cuerpo(ruta):
    with open(ruta, "rb") as fh:
        return [l for l in fh.read().decode("utf-8-sig", "replace").splitlines() if not l.startswith("#")]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modo", choices=("reproducir", "v3", "alta", "v4", "v4_alta"), required=True)
    ap.add_argument("--tmp", default="")
    a = ap.parse_args(argv)
    salida = []
    if a.modo == "reproducir":
        malas = 0
        destino = a.tmp.replace("\\", "/")
        os.makedirs(destino, exist_ok=True)
        for so in PLATAFORMAS:
            n = tablas(so, "%s/%s_v2/M1b/Auditado" % (W, so), "%s/%s_v2/Bitacora" % (W, so), destino, "v2", "", salida)
            for k, ruta in n.items():
                original = "Hojas/" + os.path.basename(ruta)
                if not os.path.isfile(original):
                    print("  (no hay original) %s" % original)
                    continue
                x, y = cuerpo(original), cuerpo(ruta)
                dif = sum(1 for i in range(max(len(x), len(y))) if i >= len(x) or i >= len(y) or x[i] != y[i])
                malas += bool(dif)
                print("  %-40s %s" % (original, "IDENTICO" if not dif else "DIFIERE en %d lineas" % dif))
        print("tablas con diferencias:", malas)
        return 0
    carpeta, version, destino = {"v3": ("Auditado", "v3", "Hojas"), "alta": ("Auditado_alta", "v3_alta", "Hojas"),
                                 "v4": ("Auditado", "v4", "Hojas"), "v4_alta": ("Auditado_alta", "v4_alta", "Hojas")}[a.modo]
    suf = "v4" if a.modo.startswith("v4") else "v3"
    alta = a.modo in ("alta", "v4_alta")
    nota = ("recuento-wazuh: pertenencia causal v1 (%s); sustituye al orden de decision de la fase 3 solo en el plano "
            "ataque; formulas, casos y ventanas sin cambios; ver Soporte/Metrica/anexo_pertenencia_causal.md" %
            ("principal: exige los dos evaluadores" if not alta else "alta: basta un evaluador"))
    for so in PLATAFORMAS:
        tablas(so, "%s/%s_%s/%s" % (W, so, suf, carpeta), "%s/%s_%s/Bitacora" % (W, so, suf), destino, version, nota, salida)
    print("\n".join(salida))
    return 0


if __name__ == "__main__":
    sys.exit(main())
