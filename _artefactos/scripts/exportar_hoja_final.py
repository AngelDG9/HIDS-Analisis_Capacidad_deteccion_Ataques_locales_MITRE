#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exportar_hoja_final.py - hoja de calculo final del TFG (Wazuh frente a Velociraptor, Linux y Windows).

El CSV es la fuente de verdad; el `.xlsx` es una exportacion: se regenera con una orden y no se edita a mano.
Lee las tablas vigentes de `_fases/analisis-final/datos/` y `_fases/reglas-externas/datos/` (solo lee) y escribe
`Estudio-Velociraptor/TFG_HIDS_Wazuh_vs_Velociraptor.xlsx` (hojas: Leeme, Resumen, Por_tactica, Por_caso, Falsas_alarmas,
Deteccion_C3, Volumen, Visibilidad_Linux, Origen_ataques, Cobertura_P1_Windows, Requisitos, Leyenda).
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
    ("Resumen", AF, "tabla_maestra.csv", "Una fila por sistema y HIDS: casos detectados (de fabrica y con reglas externas), huellas vistas y falsas alarmas por hora."),
    ("Por_tactica", AF, "por_tactica.csv", "Lo mismo por tactica de MITRE ATT&CK (Collection, Exfiltration, Impact)."),
    ("Por_caso", AF, "por_caso.csv", "Una fila por ataque (ATA001-ATA109): tecnica, deteccion y huellas."),
    ("Falsas_alarmas", RE, "falsas_alarmas_c3.csv", "Avisos de las reglas externas en las 72 h de actividad normal, por fuente, conjunto de reglas y nivel, y su origen."),
    ("Deteccion_C3", RE, "deteccion_c3.csv", "Casos detectados con las reglas externas, por conjunto y nivel (con la variante alta y la repeticion 2)."),
    ("Metricas_reglas_externas", AF, "t4_reglas_externas.csv", "TPR, precision, F1 y usabilidad de las reglas externas por sistema, HIDS y nivel (como T4; sin FPR ni GM: no hay denominador comun)."),
    ("Volumen", AF, "coste.csv", "Datos que guarda cada HIDS en 72 h de actividad normal (MB y eventos por hora, sin comprimir)."),
    ("Visibilidad_Linux", AF, "visibilidad_linux.csv", "Huella a huella: que ve Wazuh y que ve Velociraptor de cada ataque de Linux."),
    ("Visibilidad_Windows", VW, "visibilidad_campana.csv", "Huella a huella: que ve Wazuh y que ve Velociraptor de cada ataque de Windows."),
    ("Cobertura_P1_Linux", HO, "cobertura_p1_linux.csv", "Tecnicas P1 de Linux: medida o no factible."),
    ("Origen_ataques", AF, "origen_ataques.csv", "De donde sale cada ataque: Atomic Red Team tal cual, adaptado o propio."),
    ("Cobertura_P1_Windows", AF, "cobertura_p1_windows.csv", "Las 89 tecnicas P1 del catalogo frente a Windows: 77 tienen Windows como plataforma (54 medidas, 14 cubiertas por sus subtecnicas, 9 no factibles) y 12 no."),
    ("Requisitos", AF, "requisitos_estudio_v2.csv", "Requisitos del estudio y como los cumple cada HIDS."),
]

LEYENDA = [
    ("termino", "significado"),
    ("C1 / de fabrica", "Alertas que Wazuh genera con sus reglas de serie. Velociraptor no trae reglas de aviso: no tiene C1."),
    ("C3 / reglas externas", "Reglas publicadas (SigmaHQ core y threat hunting, Hayabusa) aplicadas fuera de linea, con el mismo motor, a lo que guardo cada HIDS."),
    ("bajo+ / medio+ / alto+ (low+, medium+, high+)", "Nivel minimo de la regla Sigma. Los niveles de Sigma y los de Wazuh no son la misma escala."),
    ("cualquiera / 7+ / 10+", "Casos con alguna alerta de Wazuh de cualquier nivel, de nivel 7 o mas, o de nivel 10 o mas."),
    ("Un caso se cuenta detectado", "Cuando un aviso pertenece al ataque segun la regla causal R1-R5 (origen, hora, programa de la tecnica, fichero del laboratorio y fondo); no por el simple hecho de que salte una alerta."),
    ("sensor propio (etw / ebpf)", "Sensores propios de Velociraptor: ETW en Windows (ficheros, red, DNS) y EBPF en Linux (ficheros, red), traducidos al mismo formato que los registros."),
    ("huellas_vistas", "Huellas del ataque (programas, ficheros, conexiones) que guarda cada HIDS, sobre las listas de los dos evaluadores sumadas (una huella que citan los dos cuenta dos veces). En Windows, Wazuh incluye la vigilancia de ficheros añadida sobre la carpeta de los ataques: sin ella ve 285 de 467 (61 %) en vez de 404."),
    ("receta", "Avisos causados por el simulador de actividad normal (GHOSTS); en una ventana sin ataques todos son falsas alarmas."),
    ("instrumentacion", "Avisos causados por el vigilante del laboratorio."),
    ("hids", "Avisos causados por el propio HIDS (por ejemplo el inventario del agente de Wazuh)."),
    ("sistema / sin_proceso / sin_arbol", "Avisos del sistema operativo; sin proceso asociado; y sin arbol de procesos para atribuirlos."),
    ("receta_por_accion", "Avisos de la receta divididos entre las acciones de la ventana (504)."),
    ("MB_por_hora", "Datos guardados por hora, sin comprimir. Wazuh: lo que recibe del equipo vigilado. Velociraptor: sus sensores (ETW en Windows, EBPF en Linux)."),
    ("Ventanas de 72 h", "Wazuh Linux 2-5 nov, Wazuh Windows 17-20 nov, Velociraptor Linux 25-28 nov y Velociraptor Windows 7-10 dic de 2026."),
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
    ws.append(["TFG: deteccion de ataques locales (MITRE ATT&CK) con dos HIDS, Wazuh y Velociraptor, en Linux y Windows"])
    ws.append(["Hoja de calculo final. Es una exportacion de los CSV de _fases/analisis-final/datos y _fases/reglas-externas/datos (la fuente de verdad); no se edita a mano."])
    ws.append(["Se regenera con: python _artefactos/scripts/exportar_hoja_final.py"])
    ws.append([])
    ws.append(["Hoja", "Contenido"])
    for h, _c, _n, desc in HOJAS:
        ws.append([h, desc])
    ws.append(["Leyenda", "Que significa cada termino y columna."])
    ws["A1"].font = Font(bold=True, size=13)
    cab = PatternFill("solid", fgColor="DDE7F3")
    for c in ws[5]:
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
