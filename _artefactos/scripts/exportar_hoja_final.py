#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exportar_hoja_final.py - hoja de calculo final del TFG (Wazuh frente a Velociraptor, Linux y Windows).

El CSV es la fuente de verdad; el `.xlsx` es una exportacion: se regenera con una orden y no se edita a mano.
Lee las tablas vigentes de `_fases/analisis-final/datos/` y `_fases/reglas-externas/datos/` (solo lee) y escribe
`Estudio-Velociraptor/TFG_HIDS_Wazuh_vs_Velociraptor.xlsx` (hojas: Leeme, Resumen, Por_tactica, Por_caso, Falsas_alarmas,
Deteccion_C3, Metricas, Volumen, Origen_ataques, Requisitos, Leyenda).
Uso: python _artefactos/scripts/exportar_hoja_final.py   (necesita openpyxl)
"""
import csv
import datetime as dt
import os

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AF = os.path.join(REPO, "_fases", "analisis-final", "datos")
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
VW = os.path.join(REPO, "_fases", "velociraptor-windows", "datos")
HO = os.path.join(REPO, "Hojas")
SALIDA = os.path.join(REPO, "Estudio-Velociraptor", "TFG_HIDS_Wazuh_vs_Velociraptor.xlsx")

HOJAS = [
    ("Resumen", AF, "tabla_maestra.csv", "Lo principal en una tabla: ataques detectados, rastro que queda y falsas alarmas por hora."),
    ("Por_tactica", AF, "por_tactica.csv", "Lo mismo según el tipo de ataque (recolección, exfiltración, impacto)."),
    ("Por_caso", AF, "por_caso.csv", "Una fila por cada ataque (ATA001 a ATA109)."),
    ("Falsas_alarmas", RE, "falsas_alarmas_c3.csv", "Alarmas de las reglas externas durante el uso normal, y quién las provocó."),
    ("Deteccion_C3", RE, "deteccion_c3.csv", "Ataques detectados con cada conjunto de reglas externas."),
    ("Metricas_reglas_externas", AF, "t4_reglas_externas.csv", "TPR, precisión, F1 y usabilidad de las reglas externas."),
    ("Volumen", AF, "coste.csv", "Cuántos datos guarda cada programa."),
    ("Origen_ataques", AF, "origen_ataques.csv", "De dónde sale cada ataque."),
    ("Requisitos", AF, "requisitos_estudio_v2.csv", "Requisitos del estudio y cómo los cumple cada programa."),
]

LEYENDA = [
    ("Término", "Significado"),
    ("C1 / de fábrica", "Alarmas de Wazuh con las reglas que trae. Velociraptor no trae reglas de aviso."),
    ("C3 / reglas externas", "Reglas públicas (SigmaHQ y Hayabusa) aplicadas después, con un mismo programa, a lo que guardó cada uno."),
    ("bajo+ / medio+ / alto+", "Nivel mínimo de la regla externa. No es la misma escala que la de Wazuh."),
    ("cualquiera / 7+ / 10+", "Nivel mínimo de la alarma de Wazuh."),
    ("Ataque detectado", "Hay una alarma provocada por el propio ataque, no una que salte por casualidad mientras se ataca."),
    ("sensor propio (ETW / eBPF)", "Sensores de Velociraptor que observan ficheros y red: ETW en Windows y eBPF en Linux."),
    ("huellas_vistas", "Pistas del ataque que quedan guardadas. En Windows, la cifra de Wazuh incluye una vigilancia extra sobre la carpeta de los ataques: sin ella ve el 61 % en vez del 87 %."),
    ("receta", "Alarmas provocadas por el usuario simulado: todas son falsas."),
    ("instrumentacion", "Alarmas provocadas por las herramientas del laboratorio."),
    ("hids", "Alarmas provocadas por el propio programa de vigilancia."),
    ("sistema / sin_proceso / sin_arbol", "Alarmas del sistema operativo, o sin un programa al que atribuirlas."),
    ("receta_por_accion", "Alarmas del usuario simulado divididas entre sus acciones."),
    ("MB_por_hora", "Datos guardados por hora, sin comprimir."),
    ("Pruebas de 72 horas", "Wazuh Linux 2-5 nov, Wazuh Windows 17-20 nov, Velociraptor Linux 25-28 nov y Velociraptor Windows 7-10 dic de 2026."),
]


def leer(carpeta, nombre):
    with open(os.path.join(carpeta, nombre), encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))


# nombres internos -> nombres que se entienden, solo en lo que se presenta (los datos de origen no cambian)
LLANO = (("con su ojo propio", "con sus sensores propios"), ("con el ojo propio de Velociraptor", "con los sensores propios de Velociraptor"),
         ("c3_vr_ojo_propio_", "c3_vr_sensor_propio_"), ("c3_vr_ojo_", "c3_vr_sensor_propio_"), ("vr_ojo_propio", "vr_sensor_propio"),
         ("vr_windows_ojo", "vr_windows_con_sensor_propio"), ("vr_linux_ojo", "vr_linux_con_sensor_propio"), ("ojo propio", "sensor propio"),
         ("en virgen", "de fábrica"), ("VIRGEN", "DE FÁBRICA"), ("Virgen", "De fábrica"), ("virgen", "de fábrica"))


def llano(texto):
    for a, b in LLANO:
        texto = texto.replace(a, b)
    return texto


def valor(v):
    if v == "":
        return None
    try:
        return int(v)
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return llano(v)


def main():
    wb = Workbook()
    ws = wb.active
    ws.title = "Leeme"
    ws.append(["Detección de ataques locales con HIDS: Wazuh y Velociraptor, en Linux y Windows"])
    ws.append(["Angel Donet Granado. Resultados del Trabajo Fin de Grado."])
    ws.append([])
    ws.append(["Hoja", "Contenido"])
    for h, _c, _n, desc in HOJAS:
        ws.append([h, desc])
    ws.append(["Leyenda", "Qué significa cada término."])
    ws["A1"].font = Font(bold=True, size=13)
    cab = PatternFill("solid", fgColor="DDE7F3")
    for c in ws[4]:
        c.font = Font(bold=True); c.fill = cab
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 120
    for h, carpeta, nombre, _d in HOJAS:
        filas = leer(carpeta, nombre)
        s = wb.create_sheet(h)
        s.append([llano(c) for c in filas[0]])
        for fila in filas[1:]:
            s.append([valor(v) for v in fila])
        for c in s[1]:
            c.font = Font(bold=True); c.fill = cab; c.alignment = Alignment(wrap_text=True, vertical="top")
        s.freeze_panes = "A2"
        for i, col in enumerate(zip(*filas), 1):
            ancho = min(60, max(len(str(x)) for x in col[:200]) + 2)
            s.column_dimensions[get_column_letter(i)].width = max(8, ancho)
        if h == "Requisitos":
            for r in s.iter_rows(min_row=2):
                for c in r:
                    c.alignment = Alignment(wrap_text=True, vertical="top")
    s = wb.create_sheet("Leyenda")
    for fila in LEYENDA:
        s.append(list(fila))
    for c in s[1]:
        c.font = Font(bold=True); c.fill = cab
    s.column_dimensions["A"].width = 44
    s.column_dimensions["B"].width = 120
    wb.properties.creator = "TFG HIDS"
    wb.properties.created = dt.datetime(2026, 12, 10)
    wb.properties.modified = dt.datetime(2026, 12, 10)
    wb.save(SALIDA)
    print("escrito", SALIDA)


if __name__ == "__main__":
    main()
