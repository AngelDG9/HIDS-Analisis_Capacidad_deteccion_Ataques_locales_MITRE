#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""resumen_pdf.py - resumen del TFG para el tutor (docs/resumen-tfg.pdf, 6 paginas, lenguaje llano).

Las cifras se leen de las tablas vigentes (Hojas/ T4 y T5 v4, el recuento v4, _fases/analisis-final/datos,
_fases/reglas-externas/datos, visibilidad de Linux y Windows, revision del autor y resumenes de acciones de las cuatro
ventanas de 72 h); las pocas que salen de un informe y no de una tabla van como constantes con su fuente al lado.
Las graficas se dibujan aqui. Genera un HTML y lo imprime con Microsoft Edge.
Uso: python _artefactos/scripts/resumen_pdf.py             -> escribe el PDF (despues, mirar que nada se salga de la pagina)
     python _artefactos/scripts/resumen_pdf.py --solo-html -> solo escribe el HTML (imprime su ruta; con ?p=N muestra una pagina)
"""
import collections
import csv
import glob
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AF = os.path.join(REPO, "_fases", "analisis-final", "datos")
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
REC = os.path.join(REPO, "_fases", "repetir-windows", "datos", "recuento")
HOJAS = os.path.join(REPO, "Hojas")
SALIDA = os.path.join(REPO, "docs", "resumen-tfg.pdf")
# Edge: si se desinstala o se esta actualizando, el ejecutable habitual no esta; EdgeCore guarda otra copia
_MS = r"C:\Program Files (x86)\Microsoft"
EDGE = next((r for r in [os.path.join(_MS, "Edge", "Application", "msedge.exe")] + sorted(glob.glob(os.path.join(_MS, "EdgeCore", "*", "msedge.exe")), reverse=True)
             if os.path.isfile(r)), "msedge.exe")
AZUL, VERDE, NAVY = "#257de0", "#00a884", "#0f2a4a"
PAGINAS = 6

# constantes con su fuente (informes, no tablas)
GENERICO = 47            # casos de Linux apoyados solo en «se ha ejecutado un programa» (_fases/recuento-wazuh/RESULTADO.md §3)
EFECTO_SECUNDARIO = 2    # casos graves de Windows por un efecto de compilar, ATA073 y ATA097 (idem, §3)
SIN_AUDITD = 3           # casos de Linux sin las reglas de auditoria: configuracion C0 de T4 (0,0545 x 55)


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))


def n(x, d=0):
    return f"{x:,.{d}f}".replace(",", "§").replace(".", ",").replace("§", "\u00a0")


def pct(x):
    """0.963636 -> 96 %; las cifras muy pequeñas con los decimales que hagan falta (0.000006 -> 0,0006 %)."""
    v = 100 * x
    d = 0 if v == 0 or v >= 1 else 1 if v >= 0.1 else 2 if v >= 0.01 else 4
    return n(v, d) + "\u00a0%"


# ---------------------------------------------------------------- datos
M = {(r["sistema"], r["hids"]): r for r in leer(os.path.join(AF, "tabla_maestra.csv"))}
SO = ("linux", "windows")
NOMBRE = {"linux": "Linux", "windows": "Windows"}
W, VR, VRS = "wazuh", "velociraptor (registros del sistema)", "velociraptor (con su ojo propio)"
casos = {s: int(M[(s, W)]["casos"]) for s in SO}
total_casos = sum(casos.values())
orig = leer(os.path.join(AF, "origen_ataques.csv"))
tecnicas = len({r["tecnica"] for r in orig})
cnt_orig = collections.Counter(r["origen"] for r in orig)
T4 = {s: {r["metrica"]: r for r in leer(os.path.join(HOJAS, "T4_rendimiento_v4.csv" if s == "linux" else "T4_rendimiento_windows_v4.csv"))} for s in SO}


def t4(s, metrica, nivel):
    return float(T4[s][metrica]["wazuh_C1_N%d" % nivel])


# tipos de ataque: el caso mixto de Linux («Credential Access; Collection») cuenta como recoleccion
TIPOS = ("Exfiltration", "Collection", "Impact", "Credential Access")
tipo_casos, tipo_det = collections.Counter(), collections.Counter()
for r in leer(os.path.join(AF, "por_tactica.csv")):
    t = "Collection" if "Collection" in r["tactica"] else r["tactica"]
    tipo_casos[(r["sistema"], t)] += int(r["casos"])
    tipo_det[(r["sistema"], t)] += int(r["c3_wazuh_medio+"])
total_tipo = {t: sum(tipo_casos[(s, t)] for s in SO) for t in TIPOS}
fa = {(r["fuente"], r["conjunto"], r["umbral"]): r for r in leer(os.path.join(RE, "falsas_alarmas_c3.csv"))}
fam = {(s, h): float(fa[(f"{h}_{s}", "TODOS", "medium+")]["avisos_por_hora"]) for s in SO for h in ("wazuh", "vr")}
coste = leer(os.path.join(AF, "coste.csv"))


def mb(s, h, que=""):
    return float([r for r in coste if r["sistema"] == s and r["hids"] == h and que in r["que"]][0]["MB_por_hora"])


MB = {("linux", "w"): mb("linux", "wazuh"), ("linux", "v"): mb("linux", "velociraptor", "EBPF"),
      ("windows", "w"): mb("windows", "wazuh"), ("windows", "v"): mb("windows", "velociraptor")}
acciones = {}
for clave in ("wazuh_linux", "wazuh_windows", "vr_linux", "vr_windows"):
    ruta = glob.glob(os.path.join(REPO, "_fases", "velociraptor-windows-legit", "datos", f"resultado_acciones_{clave}_*_resumen.txt"))[0]
    acciones[clave] = int(re.search(r"acciones=(\d+)", open(ruta, encoding="utf-8").read()).group(1))
VIS = {"linux": os.path.join(AF, "visibilidad_linux.csv"),
       "windows": os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "visibilidad_campana.csv")}
FV = {"linux": ("wazuh", "vr_audit", "vr_ebpf"), "windows": ("wazuh", "vr_evtx", "vr_etw")}


def visibilidad(s):
    """{tipo: [vistas Wazuh, vistas Velociraptor, total]} (primera ejecucion; huellas de los dos evaluadores)."""
    por = collections.defaultdict(dict)
    for r in leer(VIS[s]):
        if r["iter"] == "1":
            por[(r["ata"], r["evaluador"], r["tipo"], r["patron"])][r["fuente"]] = int(r["visto"])
    w, e, o = FV[s]
    out = collections.defaultdict(lambda: [0, 0, 0])
    for (_a, _ev, tipo, _p), d in por.items():
        out[tipo][0] += d.get(w, 0)
        out[tipo][1] += int(bool(d.get(e, 0) or d.get(o, 0)))
        out[tipo][2] += 1
    out["TOTAL"] = [sum(v[i] for v in out.values()) for i in range(3)]
    return out


V = {s: visibilidad(s) for s in SO}
SIN_FIM = {r["tipo"]: (int(r["huellas_vistas"]), int(r["huellas"]))
           for r in leer(os.path.join(AF, "visibilidad_windows_wazuh_sin_fim.csv")) if r["vigilancia_sobre_la_carpeta_de_ataques"] == "sin"}


def vp(s, tipo, i):
    d = V[s][tipo]
    return round(100 * d[i] / d[2])


def vw(s, tipo="TOTAL"):
    """% de Wazuh «de fabrica»: en Windows, sin la vigilancia de ficheros añadida."""
    if s == "windows":
        return round(100 * SIN_FIM[tipo][0] / SIN_FIM[tipo][1])
    return vp(s, tipo, 0)


revision = json.load(open(os.path.join(REPO, "_fases", "revision-humana", "resultado.json"), encoding="utf-8"))
poda = {}
for s, f in (("linux", "T5_pruning_v4.csv"), ("windows", "T5_pruning_windows_v4.csv")):
    for r in leer(os.path.join(HOJAS, f)):
        if r["variante"] == "Generalized Conservative" and r["config"] == "C1" and r["umbral"] == "0":
            poda[s] = round(float(r["%Deteccion_casos"]) * casos[s] / 100)
# casos de fabrica cuya deteccion depende solo de avisos juzgados por los evaluadores
canon = {r["ata_id"]: r["ventana_canonica"] for f in ("T2_ataques_v4.csv", "T2_ataques_windows_v4.csv") for r in leer(os.path.join(HOJAS, f))}
grupos = collections.defaultdict(set)
for r in leer(os.path.join(REC, "alertas_contadas.csv")):
    ata, v = r["tag"].split("_", 1)
    if r["variante"] == "principal" and canon.get(ata) == v:
        grupos[(r["plataforma"], ata)].add(r["grupo"])
solo_juzgados = {s: sum(1 for (so, _a), g in grupos.items() if so == s and g == {"R5_candidato"}) for s in SO}


def det(s, h, col):
    return int(M[(s, h)][col])


# ---------------------------------------------------------------- piezas
def barras(filas, maximo, alto=17):
    """filas = [(etiqueta, [(valor, color, texto)])]"""
    out = ['<div class="bars">']
    for etiqueta, series in filas:
        out.append(f'<div class="bl">{etiqueta}</div><div>')
        for valor, color, texto in series:
            ancho = max(0.6, 100 * valor / maximo * 0.68)
            out.append(f'<div class="br" style="height:{alto}px"><span style="width:{ancho:.1f}%;background:{color}"></span><b>{texto}</b></div>')
        out.append("</div>")
    out.append("</div>")
    return "".join(out)


def leyenda(vr="Velociraptor"):
    return f'<div class="ley"><i style="background:{AZUL}"></i>Wazuh<i style="background:{VERDE}"></i>{vr}</div>'


def svg_lab():
    def caja(x, y, color, titulo, texto):
        return (f'<rect x="{x}" y="{y}" width="164" height="56" rx="8" fill="#fff" stroke="{color}" stroke-width="1.5"/>'
                f'<text x="{x + 12}" y="{y + 23}" font-size="12.5" font-weight="700" fill="{NAVY}">{titulo}</text>'
                f'<text x="{x + 12}" y="{y + 42}" font-size="11" fill="#333">{texto}</text>')
    return ('<svg viewBox="0 0 520 140" width="100%">'
            + caja(4, 8, "#54657c", "Ordenador Linux", "el que recibe los ataques")
            + caja(4, 76, "#54657c", "Ordenador Windows", "el que recibe los ataques")
            + caja(352, 8, AZUL, "Wazuh", "vigila y da la alarma")
            + caja(352, 76, VERDE, "Velociraptor", "recoge información")
            + f'<path d="M180 70 L340 70" stroke="#8a3b0a" stroke-width="2" marker-start="url(#f)" marker-end="url(#f)"/>'
            + '<defs><marker id="f" markerWidth="7" markerHeight="7" refX="3.5" refY="3.5" orient="auto-start-reverse"><path d="M0 0 L7 3.5 L0 7 z" fill="#8a3b0a"/></marker></defs>'
            + '<text x="260" y="56" font-size="11.5" fill="#8a3b0a" text-anchor="middle" font-weight="700">Un programa cada vez</text>'
            + '<text x="260" y="88" font-size="11" fill="#555" text-anchor="middle">máquinas virtuales en una red</text><text x="260" y="102" font-size="11" fill="#555" text-anchor="middle">privada, sin salida a internet</text></svg>')


CSS = f"""
@page {{ size: A4; margin: 0 }}
* {{ box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact }}
body {{ margin: 0; font-family: 'Segoe UI', Arial, sans-serif; color: #17202b; font-size: 11.6pt; line-height: 1.5 }}
.page {{ width: 210mm; height: 297mm; padding: 14mm 16mm 12mm; page-break-after: always; position: relative; overflow: hidden }}
.page:last-child {{ page-break-after: auto }}
h1 {{ font-size: 27pt; margin: 8px 0 4px; color: #fff; line-height: 1.12 }}
h2 {{ font-size: 17pt; color: {NAVY}; margin: 0 0 12px; padding-bottom: 6px; border-bottom: 3px solid {AZUL} }}
h3 {{ font-size: 12.6pt; color: {NAVY}; margin: 18px 0 7px }}
p {{ margin: 0 0 8px }}
.cover {{ background: {NAVY}; color: #fff; margin: -14mm -16mm 18px; padding: 19mm 16mm 12mm }}
.cover p {{ color: #cfe0f5; margin: 2px 0 }}
.tiles {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0 4px }}
.tile {{ background: #f1f6fd; border-radius: 10px; padding: 11px 6px; text-align: center; border-top: 4px solid {AZUL} }}
.tile b {{ display: block; font-size: 23pt; color: {NAVY}; line-height: 1.1 }}
.tile span {{ font-size: 10pt; color: #444; line-height: 1.3; display: block }}
.hallazgo {{ display: grid; grid-template-columns: 32px 1fr; gap: 11px; margin: 0 0 13px; align-items: start }}
.hallazgo i {{ width: 30px; height: 30px; border-radius: 50%; background: {AZUL}; color: #fff; font-style: normal; font-weight: 700; display: flex; align-items: center; justify-content: center }}
.card {{ background: #f6f8fc; border: 1px solid #d8e2ef; border-radius: 10px; padding: 10px 13px }}
.card b.t {{ display: block; color: {NAVY}; font-size: 12.4pt; margin-bottom: 3px }}
table {{ border-collapse: collapse; width: 100%; font-size: 11pt }}
th {{ background: {NAVY}; color: #fff; text-align: center; padding: 6px 7px; font-weight: 600 }}
th:first-child, td:first-child {{ text-align: left }}
td {{ padding: 5px 7px; border-bottom: 1px solid #dde5f0; text-align: center }}
td.g {{ font-size: 15.5pt; font-weight: 700; color: {NAVY} }}
td.g small {{ font-size: 9.5pt; font-weight: 400; color: #555 }}
.caja {{ background: #fff6ec; border-left: 4px solid #f08a24; padding: 10px 13px; border-radius: 7px; margin: 12px 0 }}
.sub {{ font-weight: 600; color: {NAVY}; margin: 0 0 4px 54px }}
.bars {{ display: grid; grid-template-columns: 112px 1fr; row-gap: 9px; column-gap: 9px; align-items: center; margin: 4px 0 }}
.bl {{ font-size: 11pt; text-align: right; color: #333 }}
.br {{ display: flex; align-items: center; gap: 7px; margin: 2px 0 }}
.br span {{ display: block; height: 100%; border-radius: 0 4px 4px 0 }}
.br b {{ font-size: 10.8pt; white-space: nowrap }}
.ley {{ font-size: 10.8pt; color: #333; margin: 2px 0 6px 107px }}
.ley i {{ display: inline-block; width: 12px; height: 12px; border-radius: 3px; margin: 0 6px 0 15px; vertical-align: -1px }}
.dos {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px }}
.dos .bars {{ grid-template-columns: 66px 1fr }}
ul {{ margin: 4px 0 6px 19px; padding: 0 }} li {{ margin: 6px 0 }}
.pie {{ position: absolute; left: 16mm; right: 16mm; bottom: 7mm; font-size: 8.6pt; color: #7a828d; display: flex; justify-content: space-between }}
"""


def pie(k):
    return f'<div class="pie"><span>Detección de ataques locales con HIDS · Angel Donet Granado</span><span>{k} / {PAGINAS}</span></div>'


w_l, w_w = M[("linux", W)], M[("windows", W)]
x_lin = MB[("linux", "v")] / MB[("linux", "w")]
x_win = MB[("windows", "v")] / MB[("windows", "w")]
PODA = {s: {r["variante"]: r for r in leer(os.path.join(HOJAS, "T5_pruning_v4.csv" if s == "linux" else "T5_pruning_windows_v4.csv"))
            if r["config"] == "C1" and r["umbral"] == "0"} for s in SO}
CONJ = {(r["plataforma"], r["hids"], r["conjunto"], r["umbral"]): int(r["casos_principal"]) for r in leer(os.path.join(RE, "deteccion_c3.csv"))}


def modo(s, c, metrica, nivel):
    return float(T4[s][metrica]["wazuh_%s_N%d" % (c, nivel)])


def fila_modo(nombre, s, c):
    celdas = ""
    for nivel in (0, 7):
        celdas += f"<td class='g'>{int(modo(s, c, '#Casos_TP', nivel))}<small> de {casos[s]}</small></td><td>{pct(modo(s, c, 'FPR', nivel))}</td>"
    return f"<tr><td><b>{nombre}</b></td>{celdas}</tr>"


def fila_poda(nombre, variante):
    celdas = ""
    for s in SO:
        r = PODA[s][variante]
        celdas += f"<td class='g'>{round(float(r['%Deteccion_casos']) * casos[s] / 100)}</td><td>{n(int(r['#Alertas_FP']))}</td>"
    return f"<tr><td>{nombre}</td>{celdas}</tr>"


p1 = f"""
<div class="page">
 <div class="cover">
  <p>Trabajo Fin de Grado · Universidad de Sevilla · Departamento de Ingeniería Telemática</p>
  <h1>Detección de ataques locales con HIDS</h1>
  <p style="font-size:14pt;color:#fff">Wazuh y Velociraptor, en Linux y en Windows</p>
  <p style="margin-top:11px"><b style="color:#fff">Angel Donet Granado</b> · Tutor: D. F. Javier Muñoz Calle · Diciembre de 2026</p>
 </div>
 <p style="font-size:13pt">Un <b>HIDS</b> es un programa que vigila un ordenador desde dentro. He atacado ordenadores de pruebas para ver <b>qué detectan</b> dos de ellos, Wazuh y Velociraptor, y <b>cuántas veces dan la alarma sin motivo</b>.</p>
 <div class="tiles">
  <div class="tile"><b>{total_casos}</b><span>ataques ({casos['linux']} en Linux y {casos['windows']} en Windows)</span></div>
  <div class="tile"><b>{tecnicas}</b><span>técnicas y subtécnicas de MITRE ATT&amp;CK</span></div>
  <div class="tile"><b>2 × 2</b><span>programas y sistemas</span></div>
  <div class="tile"><b>4 × 72 h</b><span>de uso normal sin ataques</span></div>
 </div>
 <h2 style="margin-top:22px">Conclusiones</h2>
 <div class="hallazgo"><i>1</i><div><b>Wazuh, sin añadirle reglas de alarma, no basta.</b> Si se miran todas sus alarmas, detecta el {pct(t4('linux','TPR',3))} de los ataques en Linux y el {pct(t4('windows','TPR',3))} en Windows, pero entre ellas hay muchísimas falsas. Si se miran solo las de nivel alto (7 o más), se le escapan casi todos.</div></div>
 <div class="hallazgo"><i>2</i><div><b>Con las mismas reglas externas (SigmaHQ y Hayabusa), los dos detectan lo mismo:</b> {det('linux', W, 'c3_bajo+')} de {casos['linux']} ataques en Linux y {det('windows', W, 'c3_bajo+')} de {casos['windows']} en Windows.</div></div>
 <div class="hallazgo"><i>3</i><div><b>Velociraptor guarda muchas más pistas de cada ataque.</b> A cambio, sus datos ocupan mucho más.</div></div>
 <div class="hallazgo"><i>4</i><div><b>Con las reglas externas, las falsas alarmas de nivel medio o más solo cambian en Windows,</b> donde Wazuh da más.</div></div>
 <div class="caja" style="margin-top:20px"><b>En resumen:</b> con reglas públicas se escapan más de la mitad de los ataques. Wazuh sirve mejor para avisar y Velociraptor para investigar después, porque guarda muchas más pistas.</div>
 {pie(1)}
</div>"""

p2 = f"""
<div class="page">
 <h2>Cómo lo he hecho</h2>
 <div>{svg_lab()}</div>
 <h3>Los ataques</h3>
 <p>Son {total_casos} ataques que se ejecutan dentro del propio ordenador. Casi todos intentan una de estas tres cosas:</p>
 <ul>
  <li><b>Reunir información</b> (recolección): {total_tipo['Collection']} ataques, como copiar correos o documentos.</li>
  <li><b>Sacarla fuera</b> (exfiltración): {total_tipo['Exfiltration']}, como enviarla por internet o copiarla a un USB.</li>
  <li><b>Hacer daño</b> (impacto): {total_tipo['Impact']}, como cifrar, borrar o apagar el equipo.</li>
 </ul>
 <p>De los {total_casos}, {cnt_orig['ART_tal_cual']} son de Atomic Red Team (una colección pública de ataques de prueba) tal cual, {cnt_orig['ART_adaptado']} están adaptados de ella y {cnt_orig['propio']} se han creado para este trabajo. Cada uno se ejecutó dos veces. En Windows apagué el antivirus, para medir los dos programas y no el antivirus.</p>
 <h3>El uso normal</h3>
 <p>Para contar las falsas alarmas, el programa <b>GHOSTS</b> imita a una persona usando el ordenador durante 72 horas: navega, abre documentos y escribe órdenes. Como no hay ningún ataque, <b>toda alarma es falsa</b>.</p>
 <table>
  <tr><th>Prueba</th><th>Fechas (2026)</th><th>Acciones del usuario simulado</th></tr>
  <tr><td>Wazuh en Linux</td><td>2 al 5 de noviembre</td><td>{acciones['wazuh_linux']}</td></tr>
  <tr><td>Wazuh en Windows</td><td>17 al 20 de noviembre</td><td>{acciones['wazuh_windows']}</td></tr>
  <tr><td>Velociraptor en Linux</td><td>25 al 28 de noviembre</td><td>{acciones['vr_linux']}</td></tr>
  <tr><td>Velociraptor en Windows</td><td>7 al 10 de diciembre</td><td>{acciones['vr_windows']}</td></tr>
 </table>
 <h3>Cuándo cuenta un ataque como detectado</h3>
 <div class="caja">Solo si la alarma la ha provocado el ataque. Se decide con un criterio fijo, con apoyo de inteligencia artificial en los casos dudosos. Revisé una muestra, con ayuda de IA para entender cada caso, y coincidí en {revision['coincide_cuando_ambos']} de {revision['ambos_de_acuerdo']}.</div>
 {pie(2)}
</div>"""

p3 = f"""
<div class="page">
 <h2>Wazuh con sus propias reglas</h2>
 <p>He probado Wazuh 4.14.7 sin añadirle reglas de alarma. Para saber qué pasa, usa registros del sistema: en Linux, la <b>auditoría</b> (apunta qué programas se abren y qué ficheros se tocan), sobre la que Wazuh tiene reglas propias; en Windows, los registros de siempre más <b>Sysmon</b> (con la configuración pública de SwiftOnSecurity). A cada alarma le pone un nivel: cuanto más alto, más seria.</p>
 <h3>Cuánto detecta y cuánto avisa sin motivo</h3>
 <table>
  <tr><th></th><th colspan="2">Todas las alarmas</th><th colspan="2">Solo nivel 7 o más</th></tr>
  <tr><th></th><th>Ataques<br>detectados</th><th>Actividad normal<br>con alarma</th><th>Ataques<br>detectados</th><th>Actividad normal<br>con alarma</th></tr>
  {fila_modo('Linux sin las reglas de auditoría', 'linux', 'C0')}
  {fila_modo('Linux con ellas', 'linux', 'C1')}
  {fila_modo('Windows', 'windows', 'C1')}
 </table>
 <p style="margin-top:8px">En Linux, casi todo lo que detecta Wazuh sale de sus reglas sobre la auditoría. Con ellas detecta casi todo, pero también salta con casi cualquier cosa.</p>
 <div class="caja"><b>El {pct(t4('linux','TPR',3))} de Linux engaña.</b> En casi todos los casos la única alarma dice «se ha ejecutado un programa», y esa salta también sin ataques.</div>
 <h3>Qué pasa si se quitan las reglas ruidosas (poda)</h3>
 <table>
  <tr><th></th><th colspan="2">Linux (de {casos['linux']})</th><th colspan="2">Windows (de {casos['windows']})</th></tr>
  <tr><th></th><th>Ataques<br>detectados</th><th>Falsas alarmas<br>en 72 h</th><th>Ataques<br>detectados</th><th>Falsas alarmas<br>en 72 h</th></tr>
  {fila_poda('Sin quitar ninguna', 'No Pruning')}
  {fila_poda('Quitando las de más de 500 falsas alarmas', 'Pruning 500')}
  {fila_poda('Quitando todas las que saltan sin ataque', 'Generalized Conservative')}
 </table>
 <p style="margin-top:8px">Al limpiar el ruido bajan las falsas alarmas, pero también las detecciones. Las reglas se eligen mirando las mismas 72 horas en las que se mide, así que el cero es el mejor caso posible.</p>
 {pie(3)}
</div>"""


def panel(col):
    return barras([(NOMBRE[s], [(det(s, W, col), AZUL, f"{det(s, W, col)} de {casos[s]}"), (det(s, VR, col), VERDE, f"{det(s, VR, col)} de {casos[s]}")]) for s in SO], 55)


def fila_conj(nombre, conjunto, negrita=False):
    celdas = ""
    for s in SO:
        for u in ("low+", "medium+"):
            v = CONJ.get((s, "wazuh", conjunto, u))
            if v is None:
                texto = "—" if (s == "linux" and conjunto == "S3_hayabusa") else "0"
            else:
                texto = str(v)
                v_vr = CONJ.get((s, "velociraptor", conjunto, u), 0)
                if v_vr != v:
                    texto += f" <small>(Velociraptor {v_vr})</small>"
            celdas += f"<td{' class=g' if negrita else ''}>{texto}</td>"
    return f"<tr><td>{nombre}</td>{celdas}</tr>"


def fila_tipo(nombre, t):
    return f"<tr><td>{nombre}</td>" + "".join(f"<td class='g'>{pct(tipo_det[(s, t)] / tipo_casos[(s, t)])}</td>" for s in SO) + "</tr>"


mas = det('linux', VRS, 'c3_bajo+') - det('linux', VR, 'c3_bajo+')
p4 = f"""
<div class="page">
 <h2>Los dos con las mismas reglas externas</h2>
 <p>Velociraptor, tal como lo he usado, no da alarmas. Para compararlos, apliqué a lo que guardó cada uno las mismas reglas públicas: <b>SigmaHQ</b> (sus colecciones principal y de búsqueda de sospechas) y <b>Hayabusa</b> (solo Windows). Estas reglas tienen sus propios niveles (bajo, medio, alto…), que no equivalen a los números de Wazuh.</p>
 {leyenda()}
 <div class="dos"><div><p class="sub">Todas las alarmas</p>{panel('c3_bajo+')}</div><div><p class="sub">Nivel medio o más</p>{panel('c3_medio+')}</div></div>
 <div class="caja">Detectan <b>los mismos ataques</b>. Velociraptor tiene además sensores propios; con ellos encuentra {mas} ataques más en Linux.</div>
 <h3>Qué aporta cada colección (ataques detectados)</h3>
 <table>
  <tr><th></th><th colspan="2">Linux</th><th colspan="2">Windows</th></tr>
  <tr><th></th><th>Todas</th><th>Medio o más</th><th>Todas</th><th>Medio o más</th></tr>
  {fila_conj('SigmaHQ principal', 'S1_sigma_core')}
  {fila_conj('SigmaHQ búsqueda de sospechas', 'S2_sigma_threat_hunting')}
  {fila_conj('Hayabusa', 'S3_hayabusa')}
  {fila_conj('<b>Las tres juntas</b>', 'TODOS', True)}
 </table>
 <h3>Qué tipo de ataque se detecta mejor (nivel medio o más)</h3>
 <table><tr><th></th><th>Linux</th><th>Windows</th></tr>
 {fila_tipo('Sacar información (exfiltración)', 'Exfiltration')}{fila_tipo('Hacer daño (impacto)', 'Impact')}{fila_tipo('Reunir información (recolección)', 'Collection')}</table>
 {pie(4)}
</div>"""

p5 = f"""
<div class="page">
 <h2>Pistas, falsas alarmas y espacio</h2>
 <h3 style="margin-top:0">Cuántas pistas de cada ataque quedan guardadas</h3>
 {leyenda('Velociraptor con sus sensores')}
 {barras([(NOMBRE[s], [(vw(s), AZUL, f"{vw(s)} %"), (vp(s, 'TOTAL', 1), VERDE, f"{vp(s, 'TOTAL', 1)} %")]) for s in SO], 100)}
 <table style="margin-top:10px">
  <tr><th></th><th colspan="2">Linux</th><th colspan="2">Windows</th></tr>
  <tr><th>Tipo de pista</th><th>Wazuh</th><th>Velociraptor</th><th>Wazuh</th><th>Velociraptor</th></tr>
  <tr><td>Programas que se ejecutan</td><td>{vw('linux','proceso')}&nbsp;%</td><td>{vp('linux','proceso',1)}&nbsp;%</td><td>{vw('windows','proceso')}&nbsp;%</td><td>{vp('windows','proceso',1)}&nbsp;%</td></tr>
  <tr><td>Cambios en ficheros</td><td>{vw('linux','fichero')}&nbsp;%</td><td>{vp('linux','fichero',1)}&nbsp;%</td><td>{vw('windows','fichero')}&nbsp;%</td><td>{vp('windows','fichero',1)}&nbsp;%</td></tr>
  <tr><td>Conexiones de red</td><td>{vw('linux','red')}&nbsp;%</td><td>{vp('linux','red',1)}&nbsp;%</td><td>{vw('windows','red')}&nbsp;%</td><td>{vp('windows','red',1)}&nbsp;%</td></tr>
 </table>
 <h3>Falsas alarmas y espacio</h3>
 {leyenda()}
 <div class="dos">
  <div><p class="sub">Falsas alarmas por hora<br>(reglas externas, medio o más)</p>
  {barras([(NOMBRE[s], [(fam[(s, 'wazuh')], AZUL, n(fam[(s, 'wazuh')], 1)), (fam[(s, 'vr')], VERDE, n(fam[(s, 'vr')], 1))]) for s in SO], max(fam.values()))}</div>
  <div><p class="sub">Espacio que ocupan, MB por hora<br>(Velociraptor: sus sensores)</p>
  {barras([(NOMBRE[s], [(MB[(s, 'w')], AZUL, n(MB[(s, 'w')], 1)), (MB[(s, 'v')], VERDE, n(MB[(s, 'v')]))]) for s in SO], max(MB.values()))}</div>
 </div>
 <p style="margin-top:8px">En Linux las falsas alarmas son casi iguales; en Windows, Wazuh da más, y la mitad de esa diferencia son avisos sobre su propio programa al funcionar. La gran diferencia está en el espacio: los sensores de Velociraptor ocupan casi {math.ceil(x_lin)} veces más en Linux y más de {n(int(x_win // 10) * 10)} veces más en Windows.</p>
 {pie(5)}
</div>"""

p6 = f"""
<div class="page">
 <h2>Límites y trabajo futuro</h2>
 <h3 style="margin-top:0">Lo que este trabajo no cubre</h3>
 <ul>
  <li><b>Los ataques no intentan esconderse.</b> Falta ver cómo responden los dos programas ante técnicas de evasión.</li>
  <li><b>El uso normal es simulado.</b> GHOSTS imita a una persona, pero no es actividad de usuarios reales.</li>
  <li><b>Es un laboratorio,</b> con un ordenador Linux y otro Windows unidos por una red privada, sin salida a internet.</li>
  <li><b>Algunos ataques no se han podido reproducir,</b> como los que necesitan servicios en la nube o equipos especiales.</li>
 </ul>
 <h3>Me gustaría continuarlo en un TFM. Posibles líneas:</h3>
 <ul>
  <li>Repetir los ataques con técnicas de evasión y ver qué se sigue detectando.</li>
  <li>Medir las falsas alarmas con una actividad más realista, a ser posible de usuarios reales.</li>
  <li>Escribir reglas propias que aprovechen los sensores de Velociraptor.</li>
 </ul>
 <h3>Junto a este resumen</h3>
 <p>Acompañan a este resumen un Excel con todas las tablas, los ficheros de salida y la configuración para repetirlo. El código y la documentación están en<br>github.com/AngelDG9/HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE</p>
 {pie(6)}
</div>"""

VER = """<script>var m=location.search.match(/p=([0-9]+)/);if(m){document.querySelectorAll(".page").forEach(function(e,i){if(String(i+1)!==m[1])e.style.display="none";});}</script>"""
HTML = ('<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TFG: detección de ataques locales con HIDS</title><style>'
        + CSS + "</style></head><body>" + p1 + p2 + p3 + p4 + p5 + p6 + VER + "</body></html>")


def main():
    d = tempfile.mkdtemp(prefix="resumen_tfg_")
    ruta = os.path.join(d, "resumen.html")
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(HTML)
    if "--solo-html" in sys.argv:
        print(ruta)
        return
    url = "file:///" + ruta.replace("\\", "/")
    if os.path.exists(SALIDA):
        os.remove(SALIDA)
    r = subprocess.run([EDGE, "--headless=new", "--disable-gpu", f"--user-data-dir={os.path.join(d, 'perfil')}",
                        "--no-pdf-header-footer", f"--print-to-pdf={SALIDA}", url], capture_output=True, timeout=180)
    # Edge puede terminar su proceso principal antes de acabar de escribir el PDF: esperar a que exista y no cambie de tamano
    antes, estable = -1, 0
    for _ in range(120):
        t = os.path.getsize(SALIDA) if os.path.exists(SALIDA) else -1
        estable = estable + 1 if (t == antes and t > 0) else 0
        if estable >= 3:
            break
        antes = t
        time.sleep(1)
    if estable < 3:
        raise SystemExit("Edge no genero el PDF (rc %s)" % r.returncode)
    print("PDF ->", SALIDA, os.path.getsize(SALIDA), "bytes")


if __name__ == "__main__":
    main()
