#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t4_reglas_externas.py - metricas de la capa de reglas externas (C3), con las mismas formulas que T4 de Wazuh.

Por sistema, fuente y nivel minimo (bajo >= 3, medio >= 7, alto >= 10), lectura principal:
  TPR = casos detectados / casos        (ventana canonica = primera ejecucion; debe coincidir con deteccion_c3.csv)
  A_TP = avisos contados en esas ventanas;  A_FP = avisos en las 72 h de actividad normal (falsas_alarmas_c3.csv)
  Precision = A_TP / (A_TP + A_FP) ; F1 = 2·P·TPR / (P + TPR) ; Usabilidad = A_FP / A_TP
NO se calculan FPR ni GM: entre HIDS no hay un denominador de «unidades» comun (la metrica manda comparar por hora).
Uso (raiz del repo): python _artefactos/scripts/t4_reglas_externas.py
"""
import csv
import os

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
C3 = r"D:\TFG-VMs\c3_sin_dobles"        # avisos de ataque sin repetidos (c3_sin_dobles.py)
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
SALIDA = os.path.join(REPO, "_fases", "analisis-final", "datos", "t4_reglas_externas.csv")
CASOS = {"linux": 55, "windows": 54}
UMBRAL = (("low+", "bajo o mas", 3), ("medium+", "medio o mas", 7), ("high+", "alto o mas", 10))
NORMAL = {("linux", "wazuh"): "wazuh_linux", ("linux", "velociraptor"): "vr_linux", ("linux", "velociraptor_ebpf"): "vr_linux_ojo",
          ("windows", "wazuh"): "wazuh_windows", ("windows", "velociraptor"): "vr_windows", ("windows", "velociraptor_etw"): "vr_windows_ojo"}
NOMBRE = {"wazuh": "wazuh", "velociraptor": "velociraptor (registros del sistema)",
          "velociraptor_ebpf": "velociraptor (con sus sensores propios)", "velociraptor_etw": "velociraptor (con sus sensores propios)"}


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(l for l in f if not l.startswith("# ")))


def main():
    fa = {(r["fuente"], r["umbral"]): int(r["avisos"]) for r in leer(os.path.join(RE, "falsas_alarmas_c3.csv")) if r["conjunto"] == "TODOS"}
    det = {(r["plataforma"], r["hids"], r["umbral"]): int(r["casos_principal"]) for r in leer(os.path.join(RE, "deteccion_c3.csv")) if r["conjunto"] == "TODOS"}
    filas = []
    for so in ("linux", "windows"):
        av = [r for r in leer(os.path.join(C3, so, "avisos_contados.csv")) if r["variante"] == "principal" and r["tag"].split("_", 1)[1] == "iter1"]
        for (s, fuente), normal in NORMAL.items():
            if s != so:
                continue
            for u, texto, nivel in UMBRAL:
                mios = [r for r in av if r["fuente"] == fuente and int(r["nivel"]) >= nivel]
                tp_casos = len({r["tag"].split("_")[0] for r in mios})
                if tp_casos != det[(so, fuente, u)]:
                    raise SystemExit("no cuadra con deteccion_c3: %s %s %s: %d frente a %d" % (so, fuente, u, tp_casos, det[(so, fuente, u)]))
                a_tp, a_fp = len(mios), fa.get((normal, u), 0)
                tpr = tp_casos / CASOS[so]
                p = a_tp / (a_tp + a_fp) if a_tp + a_fp else 0.0
                f1 = 2 * p * tpr / (p + tpr) if p + tpr else 0.0
                filas.append([so, NOMBRE[fuente], texto, CASOS[so], tp_casos, round(tpr, 6), a_tp, a_fp, round(a_fp / 72, 3),
                              round(p, 6), round(f1, 6), round(a_fp / a_tp, 4) if a_tp else "no aplica"])
    with open(SALIDA, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sistema", "hids", "nivel_de_la_regla", "casos", "casos_detectados", "TPR", "alertas_TP", "alertas_FP_72h",
                    "FP_por_hora", "Precision", "F1", "Usabilidad"])
        w.writerows(filas)
    for r in filas:
        print(r)
    print("escrito", SALIDA)


if __name__ == "__main__":
    main()
