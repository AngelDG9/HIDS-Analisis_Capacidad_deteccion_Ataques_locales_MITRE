#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_comparacion.py - tabla Linux <-> Windows del recuento, con las MISMAS funciones de
`comparar_linux_windows_v2.py` (sin modificarlo). Antes de escribir la v3 comprueba que, con las entradas v2,
reproduce el cuerpo de la tabla v2.  Uso (desde la raiz): python _artefactos/scripts/recuento_comparacion.py"""
import csv
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import comparar_linux_windows_v2 as V2  # noqa: E402

COLS = ["plataforma", "config", "umbral", "TPR", "FPR", "TNR", "Precision", "FP_unidades", "FP_por_hora",
        "FP_por_accion", "M_unidades"]
T3 = {"linux": "T3_legitimo.csv", "windows": "T3_legitimo_windows.csv"}


def filas(t4):
    out = []
    for so in ("linux", "windows"):
        d4, d3 = V2.t4(t4[so]), V2.t3(T3[so])
        for cfg in ("C0", "C1"):
            for u in V2.UMBRALES:
                k = "wazuh_%s_N%d" % (cfg, u)
                a = d3.get((cfg, u), {})
                out.append([so, cfg, u, d4["TPR"].get(k, ""), d4["FPR"].get(k, ""), d4["TNR"].get(k, ""),
                            (d4.get("Precisión") or d4.get("Precision") or {}).get(k, ""), a.get("#Unidades_FP", ""),
                            a.get("FP_por_hora", ""), a.get("FP_por_accion", ""), a.get("#Unidades", "")])
    return out


def cuerpo(fs):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COLS)
    w.writerows(fs)
    return buf.getvalue()


def main():
    viejo = cuerpo(filas({"linux": "T4_rendimiento_v2.csv", "windows": "T4_rendimiento_windows_v2.csv"}))
    with open(os.path.join(V2.H, "comparacion_linux_windows_v2.csv"), encoding="utf-8") as fh:
        original = "".join(l for l in fh.read().replace("\r\n", "\n").splitlines(True) if not l.startswith("#"))
    if viejo != original:
        raise SystemExit("NO reproduce la tabla v2; no se escribe nada")
    print("tabla v2 reproducida: identica")
    suf = os.environ.get("TFG_RECUENTO_SUFIJO", "v3")
    ent = {"linux": "T4_rendimiento_%s.csv" % suf, "windows": "T4_rendimiento_windows_%s.csv" % suf}
    aviso = ("AVISO: en Windows 10 de los 54 casos NO se ejecutaron (sus guiones se pararon); aqui cuentan en N=54 "
             "como no detectados y NO son una medida valida" if suf == "v3" else
             "los 54 casos de Windows se ejecutaron (10 repetidos el 1-dic-2026); parciales declarados: ATA063, ATA091, "
             "ATA106; Linux 55 casos (ATA049 repetido con el receptor correcto)")
    cab = ("# comparacion_linux_windows_%s.csv | recuento-wazuh (pertenencia causal v1) | NO comparar M en bruto | %s | "
           % (suf, aviso)
           + " | ".join("sha256_%s=%s" % (f.split(".")[0], V2.sha(f)) for f in list(ent.values()) + list(T3.values())))
    with open(os.path.join(V2.H, "comparacion_linux_windows_%s.csv" % suf), "w", encoding="utf-8", newline="") as fh:
        fh.write(cab + "\n" + cuerpo(filas(ent)))
    print("escrita Hojas/comparacion_linux_windows_%s.csv" % suf)


if __name__ == "__main__":
    main()
