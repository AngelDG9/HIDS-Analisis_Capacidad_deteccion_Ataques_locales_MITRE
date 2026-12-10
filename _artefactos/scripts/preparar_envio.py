#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""preparar_envio.py - carpeta para enviar al tutor: el resumen en PDF y los resultados (Excel, tablas y graficas).

Solo copia (y reune en Excel) ficheros vigentes del repositorio; no calcula nada nuevo. Uso:
python preparar_envio.py [carpeta]   (por defecto Escritorio\\envio). Necesita openpyxl.
"""
import csv
import os
import re
import shutil
import sys

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exportar_hoja_final import llano  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AF = os.path.join(REPO, "_fases", "analisis-final")
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
HOJAS = os.path.join(REPO, "Hojas")

PDF = "Resumen_TFG_Angel_Donet_Granado.pdf"
T = [  # (fichero en Hojas/, nombre de la pestaña)
    ("T1_clasificacion.csv", "T1_clasificacion"),
    ("T2_ataques_v4.csv", "T2_ataques_Linux"), ("T2_ataques_windows_v4.csv", "T2_ataques_Windows"),
    ("T3_legitimo.csv", "T3_legitimo_Linux"), ("T3_legitimo_windows.csv", "T3_legitimo_Windows"),
    ("T4_rendimiento_v4.csv", "T4_rendimiento_Linux"), ("T4_rendimiento_windows_v4.csv", "T4_rendimiento_Windows"),
    ("T5_pruning_v4.csv", "T5_poda_Linux"), ("T5_pruning_windows_v4.csv", "T5_poda_Windows"),
    ("T5_steps_v4.csv", "T5_pasos_Linux"), ("T5_steps_windows_v4.csv", "T5_pasos_Windows"),
    ("T5_doble_uso_v4.csv", "T5_doble_uso_Linux"), ("T5_doble_uso_windows_v4.csv", "T5_doble_uso_Windows"),
    ("comparacion_linux_windows_v4.csv", "Linux_vs_Windows"),
]
COMPARATIVA = [os.path.join(AF, "datos", n) for n in (
    "tabla_maestra.csv", "por_tactica.csv", "por_caso.csv", "coste.csv", "t4_reglas_externas.csv", "origen_ataques.csv",
    "cobertura_p1_windows.csv")] + [os.path.join(RE, n) for n in ("deteccion_c3.csv", "falsas_alarmas_c3.csv", "por_caso_c3.csv")]

LEEME = """RESULTADOS DEL TFG - Angel Donet Granado
Primero, el PDF de la carpeta de arriba.

  Comparativa_Wazuh_vs_Velociraptor.xlsx   Los dos programas: detección, falsas alarmas, espacio y cada ataque.
  Wazuh_tablas_T1-T5.xlsx                  Las tablas T1 a T5 de Wazuh, con requisitos y leyenda.
  tablas_T1-T5/                            Las mismas tablas de Wazuh, una por fichero (CSV).
  comparativa/                             Los datos de la comparación (CSV).
  graficas/                                Las cinco gráficas.

Dos cosas al leer las tablas:
  - Rastro que ve Wazuh en Windows: 87 % contando la vigilancia extra que se puso sobre la carpeta de los ataques;
    sin ella, 61 % (la cifra del resumen).
  - Una usabilidad de 0 cuando no se detecta nada significa «no aplica».

Código y documentación: https://github.com/AngelDG9/HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE
"""


def filas_csv(ruta):
    # comentario = linea que empieza por «# »; las filas de datos de T4 empiezan por «#Casos», «#Alertas»… y se conservan
    with open(ruta, encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))


def con_windows(filas):
    """T1 solo marca la cobertura de Linux: se le añaden dos columnas con la de Windows (no se toca el original)."""
    with open(os.path.join(AF, "datos", "cobertura_p1_windows.csv"), encoding="utf-8-sig", newline="") as f:
        win = {r["tecnica"]: r for r in csv.DictReader(f)}
    cab = filas[0]
    i_t, i_s = cab.index("id_tecnica"), cab.index("id_subtecnica")
    i_cub, i_est = cab.index("cubierta_en_corpus"), cab.index("estado_cobertura")
    cab = [("casos_Linux" if c == "cubierta_en_corpus" else "estado_Linux" if c == "estado_cobertura" else c) for c in cab]
    out = [cab[:i_est + 1] + ["estado_Windows", "casos_Windows"] + cab[i_est + 1:]]
    for f_ in filas[1:]:
        clave = f_[i_s] if f_[i_s] not in ("", "—") else f_[i_t]
        if clave.startswith("."):
            clave = f_[i_t] + clave
        w = win.get(clave, {})
        out.append(f_[:i_est + 1] + [w.get("estado_en_windows", ""), w.get("detalle", "")] + f_[i_est + 1:])
    return out


def valor(v):
    if v == "":
        return None
    for t in (int, float):
        try:
            return t(v)
        except ValueError:
            pass
    return "'" + v if v.startswith("=") else llano(v)


def copiar_csv(ruta, destino, filas=None):
    with open(os.path.join(destino, os.path.basename(ruta)), "w", encoding="utf-8-sig", newline="") as f:
        csv.writer(f).writerows([[llano(v) for v in fila] for fila in (filas or filas_csv(ruta))])


def excel_t(destino):
    wb = Workbook()
    wb.remove(wb.active)
    cab = PatternFill("solid", fgColor="DDE7F3")
    hojas = [(os.path.join(HOJAS, f), n) for f, n in T]
    hojas += [(os.path.join(AF, "datos", "requisitos_estudio_v2.csv"), "Requisitos"), (os.path.join(HOJAS, "leyenda.csv"), "Leyenda")]
    for ruta, nombre in hojas:
        filas = filas_csv(ruta)
        if nombre == "T1_clasificacion":
            filas = con_windows(filas)
        if nombre == "Leyenda":
            filas = [[re.sub(r"^R\d §[\d.]+$", "—", c) for c in f] for f in filas]
        s = wb.create_sheet(nombre[:31])
        for i, fila in enumerate(filas):
            s.append([llano(v) for v in fila] if i == 0 else [valor(v) for v in fila])
        for c in s[1]:
            c.font = Font(bold=True)
            c.fill = cab
        s.freeze_panes = "A2"
        for i in range(1, len(filas[0]) + 1):
            ancho = max((len(str(f[i - 1])) for f in filas[:150] if len(f) >= i), default=8)
            s.column_dimensions[get_column_letter(i)].width = max(8, min(55, ancho + 2))
    wb.save(destino)


def main():
    envio = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.expanduser("~"), "Desktop", "envio")
    res = os.path.join(envio, "resultados")
    tablas, comp, graf = (os.path.join(res, d) for d in ("tablas_T1-T5", "comparativa", "graficas"))
    shutil.rmtree(os.path.join(res, "datos_csv"), ignore_errors=True)   # nombre de una version anterior
    for d in (tablas, comp, graf):
        os.makedirs(d, exist_ok=True)
    shutil.copy2(os.path.join(REPO, "docs", "resumen-tfg.pdf"), os.path.join(envio, PDF))
    shutil.copy2(os.path.join(REPO, "Estudio-Velociraptor", "TFG_HIDS_Wazuh_vs_Velociraptor.xlsx"),
                 os.path.join(res, "Comparativa_Wazuh_vs_Velociraptor.xlsx"))
    excel_t(os.path.join(res, "Wazuh_tablas_T1-T5.xlsx"))
    for fichero, _ in T:
        ruta = os.path.join(HOJAS, fichero)
        copiar_csv(ruta, tablas, con_windows(filas_csv(ruta)) if fichero.startswith("T1_") else None)
    for ruta in COMPARATIVA:
        copiar_csv(ruta, comp)
    for f in sorted(os.listdir(os.path.join(AF, "graficas"))):
        if f.endswith(".png"):
            shutil.copy2(os.path.join(AF, "graficas", f), os.path.join(graf, f))
    with open(os.path.join(res, "LEEME.txt"), "w", encoding="utf-8-sig", newline="\r\n") as f:
        f.write(LEEME)
    n = sum(len(fs) for _r, _d, fs in os.walk(envio))
    tam = sum(os.path.getsize(os.path.join(r, f)) for r, _d, fs in os.walk(envio) for f in fs)
    print("envio preparado en %s: %d ficheros, %.1f MB" % (envio, n, tam / 1e6))


if __name__ == "__main__":
    main()
