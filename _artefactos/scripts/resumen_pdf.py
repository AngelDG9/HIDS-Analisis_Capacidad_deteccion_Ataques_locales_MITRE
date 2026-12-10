#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""resumen_pdf.py - resumen del TFG para el tutor (docs/resumen-tfg.pdf, 5 paginas, lenguaje llano).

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
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
AZUL, VERDE, NAVY = "#257de0", "#00a884", "#0f2a4a"
PAGINAS = 5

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
    v = 100 * x
    if v == 0:
        return "0\u00a0%"
    if v < 0.01:
        return "menos del 0,01\u00a0%"
    if v < 1:
        return n(v, 1) + "\u00a0%"
    return n(v) + "\u00a0%"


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
    return f'''<svg viewBox="0 0 520 168" width="100%">
<rect x="2" y="2" width="516" height="164" rx="12" fill="#f7f9fc" stroke="#9db4d3" stroke-width="1.4"/>
<text x="14" y="20" font-size="11" font-weight="700" fill="{NAVY}">Un solo PC con máquinas virtuales, en una red aislada y sin internet</text>
<rect x="16" y="32" width="156" height="56" rx="8" fill="#fff" stroke="#54657c" stroke-width="1.3"/>
<text x="26" y="52" font-size="11.5" font-weight="700" fill="{NAVY}">Equipo Linux atacado</text><text x="26" y="68" font-size="9.6" fill="#333">Ubuntu Server 24.04</text>
<rect x="16" y="98" width="156" height="56" rx="8" fill="#fff" stroke="#54657c" stroke-width="1.3"/>
<text x="26" y="118" font-size="11.5" font-weight="700" fill="{NAVY}">Equipo Windows atacado</text><text x="26" y="134" font-size="9.6" fill="#333">Windows 10 Pro 22H2</text>
<rect x="348" y="32" width="156" height="56" rx="8" fill="#fff" stroke="{AZUL}" stroke-width="1.6"/>
<text x="358" y="52" font-size="11.5" font-weight="700" fill="{NAVY}">Servidor de Wazuh</text><text x="358" y="68" font-size="9.6" fill="#333">analiza y avisa con sus reglas</text>
<rect x="348" y="98" width="156" height="56" rx="8" fill="#fff" stroke="{VERDE}" stroke-width="1.6"/>
<text x="358" y="118" font-size="11.5" font-weight="700" fill="{NAVY}">Servidor de Velociraptor</text><text x="358" y="134" font-size="9.6" fill="#333">recoge y guarda información</text>
<path d="M174 60 L346 60" stroke="{AZUL}" stroke-width="2" stroke-dasharray="5 4"/><path d="M174 126 L346 126" stroke="{VERDE}" stroke-width="2" stroke-dasharray="5 4"/>
<text x="260" y="89" font-size="10" fill="#8a3b0a" text-anchor="middle" font-weight="700">Las dos herramientas</text><text x="260" y="102" font-size="10" fill="#8a3b0a" text-anchor="middle">nunca a la vez</text>
</svg>'''


CSS = f"""
@page {{ size: A4; margin: 0 }}
* {{ box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact }}
body {{ margin: 0; font-family: 'Segoe UI', Arial, sans-serif; color: #17202b; font-size: 10.4pt; line-height: 1.4 }}
.page {{ width: 210mm; height: 297mm; padding: 13mm 15mm 12mm; page-break-after: always; position: relative; overflow: hidden }}
.page:last-child {{ page-break-after: auto }}
h1 {{ font-size: 25pt; margin: 6px 0 2px; color: #fff; line-height: 1.12 }}
h2 {{ font-size: 15.5pt; color: {NAVY}; margin: 0 0 8px; padding-bottom: 5px; border-bottom: 3px solid {AZUL} }}
h3 {{ font-size: 11.4pt; color: {NAVY}; margin: 12px 0 5px }}
p {{ margin: 0 0 7px }}
.cover {{ background: {NAVY}; color: #fff; margin: -13mm -15mm 15px; padding: 17mm 15mm 10mm }}
.cover p {{ color: #cfe0f5; margin: 2px 0 }}
.tiles {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 9px; margin: 6px 0 4px }}
.tile {{ background: #f1f6fd; border-radius: 10px; padding: 10px 6px; text-align: center; border-top: 4px solid {AZUL} }}
.tile b {{ display: block; font-size: 22pt; color: {NAVY}; line-height: 1.1 }}
.tile span {{ font-size: 8.8pt; color: #444; line-height: 1.3; display: block }}
.hallazgo {{ display: grid; grid-template-columns: 30px 1fr; gap: 10px; margin: 0 0 11px; align-items: start }}
.hallazgo i {{ width: 28px; height: 28px; border-radius: 50%; background: {AZUL}; color: #fff; font-style: normal; font-weight: 700; display: flex; align-items: center; justify-content: center }}
.card {{ background: #f6f8fc; border: 1px solid #d8e2ef; border-radius: 10px; padding: 8px 11px; font-size: 9.6pt }}
.card b.t {{ display: block; color: {NAVY}; font-size: 10.6pt; margin-bottom: 3px }}
table {{ border-collapse: collapse; width: 100%; font-size: 9.6pt }}
th {{ background: {NAVY}; color: #fff; text-align: center; padding: 4px 7px; font-weight: 600 }}
th:first-child, td:first-child {{ text-align: left }}
td {{ padding: 4px 7px; border-bottom: 1px solid #dde5f0; text-align: center }}
td.g {{ font-size: 15pt; font-weight: 700; color: {NAVY} }}
.caja {{ background: #fff6ec; border-left: 4px solid #f08a24; padding: 8px 11px; border-radius: 7px; margin: 9px 0 }}
.nota {{ font-size: 9pt; color: #5c6673 }}
.bars {{ display: grid; grid-template-columns: 112px 1fr; row-gap: 7px; column-gap: 8px; align-items: center; margin: 3px 0 }}
.bl {{ font-size: 9.6pt; text-align: right; color: #333 }}
.br {{ display: flex; align-items: center; gap: 6px; margin: 2px 0 }}
.br span {{ display: block; height: 100%; border-radius: 0 4px 4px 0 }}
.br b {{ font-size: 9.4pt; white-space: nowrap }}
.ley {{ font-size: 9.4pt; color: #333; margin: 2px 0 4px 106px }}
.ley i {{ display: inline-block; width: 11px; height: 11px; border-radius: 3px; margin: 0 5px 0 14px; vertical-align: -1px }}
.dos {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px }}
.dos .bars {{ grid-template-columns: 54px 1fr }}
ul {{ margin: 3px 0 6px 18px; padding: 0 }} li {{ margin: 3px 0 }}
.pie {{ position: absolute; left: 15mm; right: 15mm; bottom: 6mm; font-size: 8pt; color: #7a828d; display: flex; justify-content: space-between }}
"""


def pie(k):
    return f'<div class="pie"><span>Detección de ataques locales con HIDS · Angel Donet Granado</span><span>{k} / {PAGINAS}</span></div>'


w_l, w_w = M[("linux", W)], M[("windows", W)]
x_lin = MB[("linux", "v")] / MB[("linux", "w")]
x_win = MB[("windows", "v")] / MB[("windows", "w")]

p1 = f"""
<div class="page">
 <div class="cover">
  <p>Trabajo Fin de Grado · Universidad de Sevilla · Departamento de Ingeniería Telemática</p>
  <h1>Detección de ataques locales con HIDS</h1>
  <p style="font-size:13pt;color:#fff">Wazuh y Velociraptor, en Linux y en Windows</p>
  <p style="margin-top:9px"><b style="color:#fff">Angel Donet Granado</b> · Tutor: D. F. Javier Muñoz Calle · Resumen del trabajo, diciembre de 2026</p>
 </div>
 <h2>De qué va</h2>
 <p>Un <b>HIDS</b> es un programa que vigila un ordenador desde dentro. He lanzado ataques contra equipos de laboratorio para saber <b>cuáles detectan</b> dos HIDS libres, Wazuh y Velociraptor, y <b>cuántas falsas alarmas dan</b> cuando no hay ningún ataque.</p>
 <div class="tiles">
  <div class="tile"><b>{total_casos}</b><span>ataques<br>({casos['linux']} en Linux, {casos['windows']} en Windows)</span></div>
  <div class="tile"><b>{tecnicas}</b><span>técnicas y subtécnicas del catálogo MITRE ATT&amp;CK</span></div>
  <div class="tile"><b>4 × 72 h</b><span>de uso normal simulado, sin ataques</span></div>
  <div class="tile"><b>2 × 2</b><span>herramientas × sistemas operativos</span></div>
 </div>
 <h2 style="margin-top:16px">Lo que he encontrado</h2>
 <div class="hallazgo"><i>1</i><div><b>Wazuh, tal como viene, obliga a elegir.</b> Contando cualquier aviso detecta el {pct(t4('linux','TPR',3))} de los ataques en Linux y el {pct(t4('windows','TPR',3))} en Windows, pero también avisa continuamente con el uso normal. Quedándose solo con los avisos graves, casi no detecta ({pct(t4('linux','TPR',7))} y {pct(t4('windows','TPR',7))}).</div></div>
 <div class="hallazgo"><i>2</i><div><b>Con las mismas reglas públicas, de lo que guarda cada herramienta salen los mismos ataques.</b> Además, dan avisos serios en más ataques que Wazuh de fábrica: {det('linux', W, 'c3_medio+')} frente a {w_l['c1_7+']} en Linux y {det('windows', W, 'c3_medio+')} frente a {w_w['c1_7+']} en Windows.</div></div>
 <div class="hallazgo"><i>3</i><div><b>Velociraptor, con sus sensores propios, conserva más rastro de cada ataque</b> ({vp('linux','TOTAL',1)}&nbsp;% frente a {vw('linux')}&nbsp;% en Linux; {vp('windows','TOTAL',1)}&nbsp;% frente a {vw('windows')}&nbsp;% en Windows), a cambio de guardar muchos más datos.</div></div>
 <div class="hallazgo"><i>4</i><div><b>Con las mismas reglas, las falsas alarmas son del mismo orden.</b> Wazuh da más, en buena parte por la actividad de su propio programa instalado en el equipo.</div></div>
 <div class="caja" style="margin-top:20px"><b>Qué me llevo.</b> Ninguna de las dos basta tal como viene. Lo que recoge Wazuh permite detectar más de lo que sus reglas avisan. Velociraptor no avisa por sí solo, pero es la que más rastro deja para investigar lo ocurrido.</div>
 {pie(1)}
</div>"""

p2 = f"""
<div class="page">
 <h2>Cómo lo he hecho</h2>
 <div>{svg_lab()}</div>
 <h3>Los ataques</h3>
 <p>Son ataques <b>locales</b> (se ejecutan dentro del equipo): <b>recolectar</b> información ({total_tipo['Collection']} casos), <b>sacarla</b> fuera o exfiltrar ({total_tipo['Exfiltration']}), <b>hacer daño</b> como cifrar, borrar o apagar ({total_tipo['Impact']}) y robar credenciales ({total_tipo['Credential Access']}). Cada uno se ejecuta dos veces y se comprueba que de verdad ocurrió.</p>
 <p class="nota">Origen: {cnt_orig['ART_tal_cual']} de la colección pública Atomic Red Team tal cual, {cnt_orig['ART_adaptado']} adaptados de ella y {cnt_orig['propio']} escritos para este trabajo (sobre todo en Linux, donde la colección trae pocas pruebas).</p>
 <h3>El uso normal</h3>
 <p>Para medir las falsas alarmas, un programa (GHOSTS) hace de usuario durante <b>72 horas</b>: navega, abre documentos, usa la consola. Como no hay ataques, <b>todo aviso es una falsa alarma</b>.</p>
 <table>
  <tr><th>Prueba de 72 horas</th><th>Fechas de 2026</th><th>Acciones del usuario simulado</th></tr>
  <tr><td>Wazuh en Linux</td><td>2 al 5 de noviembre</td><td>{acciones['wazuh_linux']}</td></tr>
  <tr><td>Wazuh en Windows</td><td>17 al 20 de noviembre</td><td>{acciones['wazuh_windows']}</td></tr>
  <tr><td>Velociraptor en Linux</td><td>25 al 28 de noviembre</td><td>{acciones['vr_linux']}</td></tr>
  <tr><td>Velociraptor en Windows</td><td>7 al 10 de diciembre</td><td>{acciones['vr_windows']}</td></tr>
 </table>
 <h3>Las dos herramientas</h3>
 <div class="dos">
  <div class="card" style="border-top:4px solid {AZUL}"><b class="t">Wazuh 4.14.7</b>Trae reglas y avisa sola. «De fábrica» aquí significa: sin reglas de aviso añadidas, con los registros habituales activados (auditd en Linux, Sysmon en Windows) y, en Windows, vigilancia de la carpeta de los ataques.</div>
  <div class="card" style="border-top:4px solid {VERDE}"><b class="t">Velociraptor 0.77.3</b>Herramienta de investigación: recoge información del equipo, incluida la de sus propios sensores de ficheros y red, pero no trae reglas de aviso.</div>
 </div>
 <h3>¿Cuándo cuento un ataque como detectado?</h3>
 <div class="caja">No basta con que salte un aviso mientras se ataca: <b>el aviso tiene que estar causado por el ataque</b>. Lo deciden reglas fijas (quién hizo la acción, cuándo y con qué programa) y, donde no bastan, dos evaluadores de inteligencia artificial por separado. Como control revisé {revision['revisados']} de sus decisiones al azar (con ayuda de la IA para entenderlas): en las {revision['ambos_de_acuerdo']} en que ellos coincidían, opiné igual en {revision['coincide_cuando_ambos']} ({revision['primera_sin_ayuda_coincide']} de {revision['primera_sin_ayuda_ambos']} en mi primera respuesta).</div>
 {pie(2)}
</div>"""

p3 = f"""
<div class="page">
 <h2>Wazuh tal como viene de fábrica</h2>
 <p>Qué parte de los ataques detecta y qué parte de los sucesos registrados durante el uso normal le hace avisar. Wazuh pone a cada aviso un nivel de gravedad; aquí «grave» es nivel 7 o más.</p>
 <table>
  <tr><th></th><th colspan="2">Contando cualquier aviso</th><th colspan="2">Solo los avisos graves</th></tr>
  <tr><th></th><th>Ataques detectados (TPR)</th><th>Sucesos normales con aviso (FPR)</th><th>Ataques detectados (TPR)</th><th>Sucesos normales con aviso (FPR)</th></tr>
  <tr><td><b>Linux</b></td><td class="g">{pct(t4('linux','TPR',3))}</td><td class="g">{pct(t4('linux','FPR',3))}</td><td class="g">{pct(t4('linux','TPR',7))}</td><td>{pct(t4('linux','FPR',7))}</td></tr>
  <tr><td><b>Windows</b></td><td class="g">{pct(t4('windows','TPR',3))}</td><td class="g">{pct(t4('windows','FPR',3))}</td><td class="g">{pct(t4('windows','TPR',7))}</td><td class="g">{pct(t4('windows','FPR',7))}</td></tr>
 </table>
 <p class="nota" style="margin-top:5px">En casos: Linux, {w_l['c1_cualquiera']} de {casos['linux']} con cualquier aviso y {w_l['c1_7+']} grave (dudoso); Windows, {w_w['c1_cualquiera']} de {casos['windows']} y {w_w['c1_7+']} graves ({EFECTO_SECUNDARIO} de ellos por un efecto secundario). Con cualquier aviso, por cada aviso acertado hay {n(t4('linux','Usabilidad',0))} falsos en Linux y {n(t4('windows','Usabilidad',0))} en Windows. El resto de métricas (precisión, F1, GM) está en la tabla T4 adjunta.</p>
 <div class="caja"><b>El {pct(t4('linux','TPR',3))} de Linux hay que leerlo con cuidado.</b> En {GENERICO} de los {w_l['c1_cualquiera']} casos el único aviso es «se ha ejecutado un programa», que salta igual con el uso normal. Contando solo las reglas que nunca saltaron sin ataques, quedan <b>{poda['linux']} ataques detectados en Linux y {poda['windows']} en Windows</b>. Además, ese resultado necesita las reglas de auditoría activadas: sin ellas serían {SIN_AUDITD} de {casos['linux']}.</div>
 <h3>Cuántos avisos serían en la práctica, con uso normal</h3>
 <div class="ley"><i style="background:#6b85a8"></i>Cualquier aviso <i style="background:#f08a24"></i>Solo graves</div>
 {barras([("Linux", [(float(w_l['c1_alarmas_hora_cualquiera']), '#6b85a8', n(float(w_l['c1_alarmas_hora_cualquiera'])) + ' por hora'), (float(w_l['c1_alarmas_hora_7+']), '#f08a24', 'menos de 1 al día')]),
          ("Windows", [(float(w_w['c1_alarmas_hora_cualquiera']), '#6b85a8', n(float(w_w['c1_alarmas_hora_cualquiera'])) + ' por hora'), (float(w_w['c1_alarmas_hora_7+']), '#f08a24', n(float(w_w['c1_alarmas_hora_7+'])) + ' por hora')])],
         float(w_l['c1_alarmas_hora_cualquiera']))}
 {pie(3)}
</div>"""


def panel(col):
    return barras([(NOMBRE[s], [(det(s, W, col), AZUL, f"{det(s, W, col)} de {casos[s]}"), (det(s, VR, col), VERDE, f"{det(s, VR, col)} de {casos[s]}")]) for s in SO], 55)


def fila_tipo(nombre, t):
    celdas = "".join(f"<td><b>{tipo_det[(s, t)]}</b> de {tipo_casos[(s, t)]}</td>" if tipo_casos[(s, t)] else "<td>—</td>" for s in SO)
    return f"<tr><td>{nombre}</td>{celdas}</tr>"


mas = det('linux', VRS, 'c3_bajo+') - det('linux', VR, 'c3_bajo+')
mas_m = det('linux', VRS, 'c3_medio+') - det('linux', VR, 'c3_medio+')
p4 = f"""
<div class="page">
 <h2>Wazuh frente a Velociraptor, en igualdad de condiciones</h2>
 <p>Velociraptor no trae reglas de aviso. Para compararlos apliqué después, a lo que guardó cada uno, <b>las mismas reglas públicas</b> (las colecciones SigmaHQ y, solo en Windows, Hayabusa), todas juntas y con el mismo programa; cada ataque cuenta una vez.</p>
 <h3>Ataques detectados con las mismas reglas</h3>
 {leyenda()}
 <div class="dos"><div><p class="nota" style="margin-left:48px"><b>Cualquier nivel</b></p>{panel('c3_bajo+')}</div><div><p class="nota" style="margin-left:48px"><b>Nivel medio o más</b></p>{panel('c3_medio+')}</div></div>
 <div class="caja">De los registros que guardan los dos salen <b>los mismos casos</b>. Con sus sensores propios, Velociraptor detecta además {mas} en Linux ({mas_m} de nivel medio o más); las reglas públicas apenas aprovechan esa información extra.</div>
 <h3>Según el tipo de ataque (nivel medio o más)</h3>
 <table><tr><th>Tipo</th><th>Linux</th><th>Windows</th></tr>
 {fila_tipo('Exfiltrar información', 'Exfiltration')}{fila_tipo('Recolectar información', 'Collection')}{fila_tipo('Hacer daño', 'Impact')}{fila_tipo('Robar credenciales', 'Credential Access')}</table>
 <p class="nota" style="margin-top:4px">La exfiltración es la que mejor sale; en Linux, sobre todo gracias a una regla sobre el programa <i>curl</i> que también salta con el uso normal.</p>
 <h3>Rastro de los ataques que queda guardado, avise o no</h3>
 {leyenda('Velociraptor con sus sensores')}
 {barras([(NOMBRE[s], [(vw(s), AZUL, f"{vw(s)} %" + (f" ({vp(s, 'TOTAL', 0)} % con la vigilancia añadida)" if s == 'windows' else "")), (vp(s, 'TOTAL', 1), VERDE, f"{vp(s, 'TOTAL', 1)} %")]) for s in SO], 100)}
 <p>La diferencia está en las <b>conexiones de red</b> y en los <b>ficheros</b>. Red: {vw('linux','red')}&nbsp;% frente a {vp('linux','red',1)}&nbsp;% en Linux y {vw('windows','red')}&nbsp;% frente a {vp('windows','red',1)}&nbsp;% en Windows. Ficheros: {vw('linux','fichero')}&nbsp;% frente a {vp('linux','fichero',1)}&nbsp;% en Linux y {vw('windows','fichero')}&nbsp;% frente a {vp('windows','fichero',1)}&nbsp;% en Windows.</p>
 {pie(4)}
</div>"""

p5 = f"""
<div class="page">
 <h2>Falsas alarmas, datos guardados y límites</h2>
 {leyenda()}
 <div class="dos">
  <div><p class="nota" style="margin-left:48px"><b>Falsas alarmas por hora</b><br>(mismas reglas, nivel medio o más)</p>
  {barras([(NOMBRE[s], [(fam[(s, 'wazuh')], AZUL, n(fam[(s, 'wazuh')], 1)), (fam[(s, 'vr')], VERDE, n(fam[(s, 'vr')], 1))]) for s in SO], max(fam.values()))}</div>
  <div><p class="nota" style="margin-left:48px"><b>Datos guardados del equipo</b><br>(MB por hora; Velociraptor, sus sensores)</p>
  {barras([(NOMBRE[s], [(MB[(s, 'w')], AZUL, n(MB[(s, 'w')], 1)), (MB[(s, 'v')], VERDE, n(MB[(s, 'v')]))]) for s in SO], max(MB.values()))}</div>
 </div>
 <p>Las falsas alarmas son del mismo orden; en Windows, Wazuh da más ({n(fam[('windows','wazuh')])} frente a {n(fam[('windows','vr')])} por hora). Los datos no: los sensores de Velociraptor guardan <b>casi {math.ceil(x_lin)} veces más</b> en Linux y <b>unas {n(round(x_win / 5) * 5)} veces más</b> en Windows.</p>
 <h3>Limitaciones</h3>
 <ul>
  <li>Los dos evaluadores son la misma inteligencia artificial y no fueron del todo ciegos. En Windows, {solo_juzgados['windows']} de los {w_w['c1_cualquiera']} ataques detectados dependen de su decisión.</li>
  <li>La regla para decidir qué cuenta como detección se fijó después de ver los primeros datos.</li>
  <li>Ataques sin técnicas para esconderse, en un laboratorio sin red real y con el antivirus de Windows parado.</li>
  <li>Algunas técnicas no se pueden reproducir en un laboratorio así (nube, dispositivos de red, hardware).</li>
  <li>Los niveles de gravedad de las reglas públicas y los de Wazuh no son la misma escala.</li>
 </ul>
 <h3>Cómo se podría continuar</h3>
 <p>Repetir los ataques intentando que no se detecten (evasión) y escribir reglas que aprovechen los sensores propios de Velociraptor.</p>
 <h3>Material que acompaña a este resumen</h3>
 <table>
  <tr><th>Qué</th><th style="text-align:left">Dónde</th></tr>
  <tr><td>Comparación Wazuh y Velociraptor, caso a caso</td><td style="text-align:left">resultados / Comparativa_Wazuh_vs_Velociraptor.xlsx</td></tr>
  <tr><td>Tablas T1 a T5 de Wazuh, con su leyenda</td><td style="text-align:left">resultados / Wazuh_tablas_T1-T5.xlsx</td></tr>
  <tr><td>Código, documentación y detalle de cada cifra</td><td style="text-align:left">github.com/AngelDG9/HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE</td></tr>
 </table>
 {pie(5)}
</div>"""

VER = """<script>var m=location.search.match(/p=([0-9]+)/);if(m){document.querySelectorAll(".page").forEach(function(e,i){if(String(i+1)!==m[1])e.style.display="none";});}</script>"""
HTML = ('<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TFG: detección de ataques locales con HIDS</title><style>'
        + CSS + "</style></head><body>" + p1 + p2 + p3 + p4 + p5 + VER + "</body></html>")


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
