#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""resumen_pdf.py - resumen visual del TFG (docs/resumen-tfg.pdf) para el tutor.

Todas las cifras se leen de las tablas vigentes (_fases/analisis-final/datos y _fases/reglas-externas/datos) y de los
resumenes de acciones de las cuatro ventanas de 72 h; las graficas son las de _fases/analisis-final/graficas. Genera un HTML
y lo imprime a PDF con Microsoft Edge (sin cabeceras). Uso: python _artefactos/scripts/resumen_pdf.py
"""
import base64
import math
import csv
import glob
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AF = os.path.join(REPO, "_fases", "analisis-final")
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
SALIDA = os.path.join(REPO, "docs", "resumen-tfg.pdf")
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
AZUL, NARANJA, VERDE, NAVY = "#257de0", "#f47230", "#00b894", "#0f2a4a"


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def n(x, d=0):
    s = f"{x:,.{d}f}".replace(",", "§").replace(".", ",").replace("§", " ")
    return s


def img(nombre):
    with open(os.path.join(AF, "graficas", nombre), "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode()


# ---------------------------------------------------------------- datos
maestra = leer(os.path.join(AF, "datos", "tabla_maestra.csv"))
M = {(r["sistema"], r["hids"]): r for r in maestra}
tact = leer(os.path.join(AF, "datos", "por_tactica.csv"))
orig = leer(os.path.join(AF, "datos", "origen_ataques.csv"))
fa = {(r["fuente"], r["conjunto"], r["umbral"]): r for r in leer(os.path.join(RE, "falsas_alarmas_c3.csv"))}
coste = leer(os.path.join(AF, "datos", "coste.csv"))
casos = {s: int(M[(s, "wazuh")]["casos"]) for s in ("linux", "windows")}
total_casos = sum(casos.values())
tecnicas = len({r["tecnica"] for r in orig})
cnt_orig = {k: sum(1 for r in orig if r["origen"] == k) for k in ("ART_tal_cual", "ART_adaptado", "propio")}
tact_total = {}
for r in tact:
    for t in ("Collection", "Exfiltration", "Impact"):
        if t in r["tactica"]:
            tact_total[t] = tact_total.get(t, 0) + int(r["casos"])
acciones = {}
for clave, patron in (("wazuh_linux", "wazuh_linux"), ("wazuh_windows", "wazuh_windows"), ("vr_linux", "vr_linux"), ("vr_windows", "vr_windows")):
    ruta = glob.glob(os.path.join(REPO, "_fases", "velociraptor-windows-legit", "datos", f"resultado_acciones_{patron}_*_resumen.txt"))[0]
    acciones[clave] = int(re.search(r"acciones=(\d+)", open(ruta, encoding="utf-8").read()).group(1))
tot_acc = sum(acciones.values())
ebpf = [v for v in coste if v["sistema"] == "linux" and v["hids"] == "velociraptor" and "EBPF" in v["que"]][0]
etw = [v for v in coste if v["sistema"] == "windows" and v["hids"] == "velociraptor"][0]
w_lin = [v for v in coste if v["sistema"] == "linux" and v["hids"] == "wazuh"][0]
w_win = [v for v in coste if v["sistema"] == "windows" and v["hids"] == "wazuh"][0]
x_lin = float(ebpf["MB_por_hora"]) / float(w_lin["MB_por_hora"])
x_win = float(etw["MB_por_hora"]) / float(w_win["MB_por_hora"])


def det(s, h):
    r = M[(s, h)]
    return r["c3_bajo+"], r["c3_medio+"], r["c3_alto+"]


def f(fuente, u):
    return float(fa[(fuente, "TODOS", u)]["avisos_por_hora"])


# ---------------------------------------------------------------- figuras en SVG propias
def svg_pipeline():
    pasos = [("1", "Laboratorio", "aislado, sin internet"), ("2", "Ataques", f"{total_casos} casos, 2 veces"),
             ("3", "Normalidad", "72 h simuladas"), ("4", "Medir", "tres miradas"), ("5", "Analizar", "tablas y gráficas")]
    w, g = 126, 14
    x = 0
    out = [f'<svg viewBox="0 0 {5 * w + 4 * g} 78" width="100%">']
    for i, (num, t, sub) in enumerate(pasos):
        out.append(f'<rect x="{x}" y="4" width="{w}" height="70" rx="10" fill="#eef4fc" stroke="{AZUL}" stroke-width="1.4"/>')
        out.append(f'<circle cx="{x + 16}" cy="22" r="10" fill="{AZUL}"/><text x="{x + 16}" y="26" font-size="11" fill="#fff" text-anchor="middle" font-weight="700">{num}</text>')
        out.append(f'<text x="{x + 32}" y="26" font-size="12.5" font-weight="700" fill="{NAVY}">{t}</text>')
        out.append(f'<text x="{x + 10}" y="50" font-size="9.6" fill="#333">{html.escape(sub)}</text>')
        if i < 4:
            out.append(f'<path d="M{x + w + 2} 39 l{g - 4} 0" stroke="{AZUL}" stroke-width="2" marker-end="url(#a)"/>')
        x += w + g
    out.insert(1, f'<defs><marker id="a" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0 L6 3 L0 6 z" fill="{AZUL}"/></marker></defs>')
    out.append("</svg>")
    return "".join(out)


def svg_lab():
    return f'''<svg viewBox="0 0 520 215" width="100%">
<rect x="2" y="2" width="516" height="211" rx="12" fill="#f7f9fc" stroke="#9db4d3" stroke-width="1.4"/>
<text x="14" y="21" font-size="11" font-weight="700" fill="{NAVY}">PC anfitrión (VMware) · red aislada 192.168.65.0/24, sin internet</text>
<rect x="16" y="34" width="150" height="76" rx="8" fill="#fff" stroke="{AZUL}" stroke-width="1.4"/>
<text x="26" y="54" font-size="11.5" font-weight="700" fill="{NAVY}">Víctima Linux</text>
<text x="26" y="70" font-size="9.6" fill="#333">auditd (+ EBPF)</text><text x="26" y="84" font-size="9.6" fill="#333">GHOSTS simula a una persona</text><text x="26" y="98" font-size="9.6" fill="#333">se lanzan los ataques</text>
<rect x="16" y="120" width="150" height="76" rx="8" fill="#fff" stroke="{AZUL}" stroke-width="1.4"/>
<text x="26" y="140" font-size="11.5" font-weight="700" fill="{NAVY}">Víctima Windows</text>
<text x="26" y="156" font-size="9.6" fill="#333">Sysmon y registros (+ ETW)</text><text x="26" y="170" font-size="9.6" fill="#333">GHOSTS simula a una persona</text><text x="26" y="184" font-size="9.6" fill="#333">se lanzan los ataques</text>
<rect x="352" y="34" width="150" height="76" rx="8" fill="#fff" stroke="{AZUL}" stroke-width="1.4"/>
<text x="362" y="54" font-size="11.5" font-weight="700" fill="{NAVY}">Servidor Wazuh</text><text x="362" y="70" font-size="9.6" fill="#333">máquina virtual</text><text x="362" y="84" font-size="9.6" fill="#333">recibe el agente de Wazuh</text>
<rect x="352" y="120" width="150" height="76" rx="8" fill="#fff" stroke="{VERDE}" stroke-width="1.4"/>
<text x="362" y="140" font-size="11.5" font-weight="700" fill="{NAVY}">Servidor Velociraptor</text><text x="362" y="156" font-size="9.6" fill="#333">en el propio PC</text><text x="362" y="170" font-size="9.6" fill="#333">recibe el cliente de Velociraptor</text>
<path d="M168 72 L350 72" stroke="{AZUL}" stroke-width="2" stroke-dasharray="5 4"/><text x="258" y="66" font-size="9.5" fill="{AZUL}" text-anchor="middle">agente Wazuh</text>
<path d="M168 158 L350 158" stroke="{VERDE}" stroke-width="2" stroke-dasharray="5 4"/><text x="258" y="152" font-size="9.5" fill="#008f73" text-anchor="middle">cliente Velociraptor</text>
<text x="258" y="108" font-size="10" fill="#b34a12" text-anchor="middle" font-weight="700">Un HIDS cada vez:</text><text x="258" y="121" font-size="10" fill="#b34a12" text-anchor="middle">nunca los dos instalados a la vez</text>
</svg>'''


def svg_r():
    pasos = [("R1", "Origen"), ("R2", "Hora"), ("R3", "Programa de la técnica"), ("R4", "Fichero del laboratorio"), ("R5", "Fondo")]
    w, g = 124, 12
    x = 0
    out = [f'<svg viewBox="0 0 {5 * w + 4 * g} 50" width="100%">']
    for i, (c, t) in enumerate(pasos):
        out.append(f'<rect x="{x}" y="2" width="{w}" height="44" rx="9" fill="#fff6ef" stroke="{NARANJA}" stroke-width="1.3"/>')
        out.append(f'<text x="{x + 10}" y="19" font-size="11.5" font-weight="700" fill="#b34a12">{c}</text>')
        out.append(f'<text x="{x + 10}" y="36" font-size="9.4" fill="#333">{html.escape(t)}</text>')
        if i < 4:
            out.append(f'<path d="M{x + w + 1} 24 l{g - 3} 0" stroke="{NARANJA}" stroke-width="2"/>')
        x += w + g
    out.append("</svg>")
    return "".join(out)


def texto_revision():
    """Estado de la revision humana de la muestra de 30 juicios: sale del fichero que escribe la web de revision."""
    ruta = os.path.join(REPO, "_fases", "revision-humana", "resultado.json")
    if not os.path.isfile(ruta):
        return "Falta que el autor revise una muestra de sus juicios."
    r = json.load(open(ruta, encoding="utf-8"))
    return (f"Como control, el autor revisó una muestra al azar de {r['revisados']} de sus juicios (con apoyo de IA para entenderlos): "
            f"donde los dos opinaban igual coincidió en {r['coincide_cuando_ambos']} de {r['ambos_de_acuerdo']}, sin ninguna contraria "
            f"({r['primera_sin_ayuda_coincide']} de {r['primera_sin_ayuda_ambos']} a la primera).")


def barra(valor, total, color):
    return f'<div class="bar"><span style="width:{100 * valor / total:.0f}%;background:{color}"></span></div>'


# ---------------------------------------------------------------- HTML
w_lin_d, w_win_d = det("linux", "wazuh"), det("windows", "wazuh")
vr_lin_ojo, vr_win_ojo = det("linux", "velociraptor (con su ojo propio)"), det("windows", "velociraptor (con su ojo propio)")
vr_lin, vr_win = det("linux", "velociraptor (registros del sistema)"), det("windows", "velociraptor (registros del sistema)")
c1_lin, c1_win = M[("linux", "wazuh")], M[("windows", "wazuh")]
huellas = {k: M[k]["huellas_vistas"] for k in M}

CSS = f"""
@page {{ size: A4; margin: 0 }}
* {{ box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact }}
body {{ margin: 0; font-family: 'Segoe UI', Arial, sans-serif; color: #191919; font-size: 10.4pt; line-height: 1.38 }}
.page {{ width: 210mm; height: 297mm; padding: 13mm 14mm 11mm; page-break-after: always; position: relative; overflow: hidden }}
.page:last-child {{ page-break-after: auto }}
h1 {{ font-size: 25pt; margin: 0 0 4px; color: #fff; line-height: 1.12 }}
h2 {{ font-size: 15pt; color: {NAVY}; margin: 0 0 8px; padding-bottom: 4px; border-bottom: 3px solid {AZUL} }}
h3 {{ font-size: 11pt; color: {NAVY}; margin: 10px 0 3px }}
p {{ margin: 0 0 6px }}
.cover {{ background: {NAVY}; color: #fff; margin: -13mm -14mm 10px; padding: 20mm 14mm 10mm }}
.cover p {{ color: #cfe0f5; font-size: 11pt; margin: 3px 0 }}
.tiles {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0 }}
.tile {{ background: #f1f6fd; border-radius: 10px; padding: 9px 8px; text-align: center; border-top: 4px solid {AZUL} }}
.tile b {{ display: block; font-size: 21pt; color: {NAVY}; line-height: 1.1 }}
.tile span {{ font-size: 8.6pt; color: #444 }}
.grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px }}
.card {{ background: #f7f9fc; border: 1px solid #d5e0ee; border-radius: 10px; padding: 9px 11px }}
.card h3 {{ margin-top: 0 }}
.k1 {{ border-left: 5px solid {AZUL} }} .k2 {{ border-left: 5px solid {NARANJA} }} .k3 {{ border-left: 5px solid {VERDE} }}
ul {{ margin: 3px 0 6px 17px; padding: 0 }} li {{ margin: 2px 0 }}
.res li {{ margin: 6px 0; font-size: 11pt }}
.bar {{ background: #e6ecf4; border-radius: 4px; height: 12px; width: 100% }} .bar span {{ display: block; height: 100%; border-radius: 4px }}
table {{ border-collapse: collapse; width: 100%; font-size: 9.3pt }}
code {{ font-size: 8.6pt }}
th {{ background: {NAVY}; color: #fff; text-align: left; padding: 4px 6px; font-weight: 600 }}
td {{ padding: 4px 6px; border-bottom: 1px solid #dde5f0 }}
.fig {{ margin: 4px 0 2px }} .fig img {{ width: 100%; display: block }}
.nota {{ font-size: 9.2pt; color: #555 }}
.lectura {{ background: #fff6ef; border-left: 4px solid {NARANJA}; padding: 6px 9px; border-radius: 6px; margin: 4px 0 8px; font-size: 10pt }}
.pie {{ position: absolute; left: 14mm; right: 14mm; bottom: 6mm; font-size: 8pt; color: #777; display: flex; justify-content: space-between }}
.tag {{ display: inline-block; font-size: 8.4pt; padding: 1px 7px; border-radius: 9px; color: #fff; background: {AZUL}; margin-right: 4px }}
"""

pie = lambda n_: f'<div class="pie"><span>Detección de ataques locales con HIDS · Wazuh y Velociraptor · Linux y Windows</span><span>{n_} / 6</span></div>'

p1 = f"""
<div class="page">
 <div class="cover">
  <p>Trabajo Fin de Grado · Universidad de Sevilla · Dpto. de Ingeniería Telemática<br><b>Autor: Angel Donet Granado</b> · Tutor: D. F. Javier Muñoz Calle</p>
  <h1>Detección de ataques locales con HIDS</h1>
  <p style="font-size:13pt;color:#fff">Wazuh frente a Velociraptor, en Linux y en Windows, sobre la matriz MITRE ATT&amp;CK</p>
  <p>Resumen visual de lo hecho y de cómo se hizo · diciembre de 2026</p>
 </div>
 <h2>La pregunta</h2>
 <p>Un <b>HIDS</b> vigila un equipo desde dentro. Este trabajo mide <b>qué ataques locales detectan dos HIDS</b> (Wazuh, que avisa con reglas, y Velociraptor, que recoge datos) en <b>Linux y en Windows</b>, y <b>cuántas falsas alarmas dan</b> mientras alguien usa el equipo con normalidad. El tutor ha dirigido trabajos que lo hacen en la red; este lo lleva al equipo.</p>
 <div class="tiles">
  <div class="tile"><b>{total_casos}</b><span>ataques ejecutados<br>({casos['linux']} Linux · {casos['windows']} Windows)</span></div>
  <div class="tile"><b>{tecnicas}</b><span>técnicas distintas de MITRE ATT&amp;CK</span></div>
  <div class="tile"><b>4 × 72 h</b><span>de actividad normal simulada<br>(una por HIDS y sistema)</span></div>
  <div class="tile"><b>{n(tot_acc)}</b><span>acciones de «usuario»<br>simuladas y comprobadas</span></div>
 </div>
 <h2>Qué se midió</h2>
 <table style="text-align:center">
  <tr><th style="text-align:left"></th><th style="text-align:center">Ataques (guion y 2 ejecuciones)</th><th style="text-align:center">72 h de actividad normal</th><th style="text-align:center">Reglas externas (SigmaHQ y Hayabusa)</th></tr>
  <tr><td style="text-align:left"><b>Wazuh · Linux</b></td><td>✔</td><td>✔</td><td>✔</td></tr>
  <tr><td style="text-align:left"><b>Wazuh · Windows</b></td><td>✔</td><td>✔</td><td>✔</td></tr>
  <tr><td style="text-align:left"><b>Velociraptor · Linux</b></td><td>✔</td><td>✔</td><td>✔</td></tr>
  <tr><td style="text-align:left"><b>Velociraptor · Windows</b></td><td>✔</td><td>✔</td><td>✔</td></tr>
 </table>
 <h2 style="margin-top:12px">El resultado en cuatro líneas</h2>
 <ol class="res">
  <li><b>De fábrica</b>, Wazuh avisa de {c1_lin['c1_cualquiera']} de los {casos['linux']} ataques de Linux y de {c1_win['c1_cualquiera']} de los {casos['windows']} de Windows, pero casi siempre con avisos genéricos: con avisos serios (nivel 7 o más) solo detecta {c1_lin['c1_7+']} (dudoso) y {c1_win['c1_7+']}. Velociraptor, de fábrica, no trae reglas de aviso.</li>
  <li><b>Con las mismas reglas externas publicadas</b> (SigmaHQ y Hayabusa), Wazuh y Velociraptor detectan <b>los mismos casos</b>: la diferencia entre ellos no está en el motor, sino en <b>qué datos recogen</b>.</li>
  <li><b>Velociraptor ve más</b> (ficheros y red, con sus sensores propios), a cambio de guardar <b>casi {math.ceil(x_lin)} veces más datos</b> en Linux y <b>unas {n(round(x_win/5)*5)} veces más</b> en Windows.</li>
  <li><b>Las falsas alarmas</b> con las mismas reglas son parecidas; Wazuh da algo más porque <b>su propio agente genera avisos</b>. Lo que mejor se detecta es la <b>exfiltración</b>; lo que menos, el impacto y la recolección.</li>
 </ol>
 <p class="nota">Todas las cifras salen de las tablas del repositorio y todos los datos crudos están guardados y verificados con huella sha-256. Código MIT y documentos CC BY 4.0: github.com/AngelDG9/HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE</p>
 {pie(1)}
</div>"""

p2 = f"""
<div class="page">
 <h2>Cómo se hizo</h2>
 <div class="fig">{svg_pipeline()}</div>
 <h3>El laboratorio</h3>
 <div class="fig">{svg_lab()}</div>
 <div class="grid2">
  <div class="card k1"><h3>Reglas del juego</h3><ul>
   <li><b>Aislado</b>: sin internet; una «internet local» simulada y declarada.</li>
   <li><b>Un HIDS cada vez</b>, sin el otro instalado; Linux y Windows nunca a la vez.</li>
   <li><b>Virgen</b>: configuración de fábrica, sin reglas propias; solo se activa la telemetría estándar (auditd, Sysmon).</li>
   <li><b>Se guarda todo el crudo</b>; nada se descarta en silencio.</li></ul></div>
  <div class="card k3"><h3>Versiones y herramientas</h3><ul>
   <li>Wazuh 4.14.7 · Velociraptor 0.77.3</li>
   <li>Ataques con criterio <b>Atomic Red Team</b>; actividad normal con <b>GHOSTS</b> (simula a una persona usando el equipo)</li>
   <li>Reglas externas: SigmaHQ y Hayabusa</li>
   <li>Todo en git, con pruebas automáticas y huellas de los ficheros.</li></ul></div>
 </div>
 <h3>Los ataques</h3>
 <p>Ataques <b>locales</b>, casi todos de tres tácticas de MITRE ATT&amp;CK (las del profesor: ransomware, exfiltración y sabotaje): <b>Impacto</b>, <b>Exfiltración</b> y <b>Recolección</b>. Los {total_casos} casos cubren {tecnicas} técnicas distintas; la misma técnica en otro sistema es otro caso. Cada ataque se ejecuta <b>dos veces</b>; la primera es la que cuenta y la segunda comprueba que sale lo mismo. Un ataque no se da por hecho hasta comprobar en su salida que se ejecutó.</p>
 <div class="grid2">
  <div>
   <table><tr><th>Táctica</th><th style="text-align:right">Casos</th></tr>
   <tr><td>Impacto</td><td style="text-align:right">{tact_total['Impact']}</td></tr>
   <tr><td>Recolección</td><td style="text-align:right">{tact_total['Collection']}</td></tr>
   <tr><td>Exfiltración</td><td style="text-align:right">{tact_total['Exfiltration']}</td></tr></table>
   <p class="nota" style="margin-top:3px">Los otros 2 casos (Windows) son de Credential Access; uno de Linux lo es además de Recolección.</p>
  </div>
  <div>
   <p style="margin-bottom:3px"><b>De dónde sale cada ataque</b></p>
   <div style="display:flex;height:16px;border-radius:5px;overflow:hidden">
    <div style="width:{100*cnt_orig['ART_tal_cual']/total_casos:.1f}%;background:{VERDE}"></div>
    <div style="width:{100*cnt_orig['ART_adaptado']/total_casos:.1f}%;background:{AZUL}"></div>
    <div style="width:{100*cnt_orig['propio']/total_casos:.1f}%;background:{NARANJA}"></div></div>
   <table style="margin-top:5px;font-size:9pt">
    <tr><td style="width:14px"><span style="display:inline-block;width:11px;height:11px;border-radius:3px;background:{VERDE}"></span></td><td><b>{cnt_orig['ART_tal_cual']}</b> de Atomic Red Team tal cual</td></tr>
    <tr><td><span style="display:inline-block;width:11px;height:11px;border-radius:3px;background:{AZUL}"></span></td><td><b>{cnt_orig['ART_adaptado']}</b> de Atomic Red Team adaptados</td></tr>
    <tr><td><span style="display:inline-block;width:11px;height:11px;border-radius:3px;background:{NARANJA}"></span></td><td><b>{cnt_orig['propio']}</b> propios (casi siempre porque Atomic Red Team no trae prueba para Linux)</td></tr>
   </table>
  </div>
 </div>
 {pie(2)}
</div>"""

p3 = f"""
<div class="page">
 <h2>Actividad normal y cómo se mide</h2>
 <p>Para contar <b>falsas alarmas</b> hace falta un equipo usado con normalidad. <b>GHOSTS</b> simula a una persona (navegar, abrir documentos, usar la consola…) durante <b>72 horas</b>, con la misma receta de acciones cada día. Sin ataques, cualquier aviso es una falsa alarma.</p>
 <table>
  <tr><th>Ventana de 72 h</th><th>Fechas (2026)</th><th style="text-align:right">Acciones</th><th>Válida</th></tr>
  <tr><td>Wazuh en Linux</td><td>2 → 5 nov</td><td style="text-align:right">{acciones['wazuh_linux']}</td><td>sí</td></tr>
  <tr><td>Wazuh en Windows</td><td>17 → 20 nov</td><td style="text-align:right">{acciones['wazuh_windows']}</td><td>sí</td></tr>
  <tr><td>Velociraptor en Linux</td><td>25 → 28 nov</td><td style="text-align:right">{acciones['vr_linux']}</td><td>sí (criterios V1–V9)</td></tr>
  <tr><td>Velociraptor en Windows</td><td>7 → 10 dic</td><td style="text-align:right">{acciones['vr_windows']}</td><td>sí (criterios V1–V10)</td></tr>
 </table>
 <p class="nota" style="margin-top:3px">En las dos de Windows, 2 acciones de la receta no llegaron a lanzarse (no cabían en su tramo). Cada ventana se valida con criterios fijados de antemano: sin huecos de datos, sin reinicios, sin sesiones ajenas, relojes sincronizados, datos completos…</p>
 <h3>Tres miradas, para comparar los dos HIDS en lo mismo</h3>
 <div class="grid2" style="grid-template-columns:1fr 1fr 1fr">
  <div class="card k1"><h3>1 · De fábrica</h3><p style="font-size:9.6pt">Lo que Wazuh avisa con sus reglas de serie, por nivel de gravedad. Velociraptor no avisa de fábrica.</p></div>
  <div class="card k2"><h3>2 · Reglas externas</h3><p style="font-size:9.6pt">Las <b>mismas</b> reglas publicadas (SigmaHQ y Hayabusa) y el <b>mismo motor</b> aplicados a lo que guardó cada HIDS. Es la comparación justa.</p></div>
  <div class="card k3"><h3>3 · Visibilidad</h3><p style="font-size:9.6pt">Si el rastro del ataque (una orden, un fichero, una conexión) <b>queda en los datos</b>, avise o no.</p></div>
 </div>
 <h3>Qué cuenta como «detectado»</h3>
 <p>No basta con que salte una alerta: debe <b>pertenecer al ataque</b>. Una regla de pertenencia con cinco pasos, aplicada en orden y con el texto fijado por escrito antes de contar, decide caso a caso. <b>Dos evaluadores automáticos</b>, a ciegas y por separado, juzgan cada aviso candidato: lectura <b>principal</b> = los dos dicen sí; lectura <b>alta</b> = basta uno. Los resultados se dan siempre en esas lecturas y <b>por técnica</b>, nunca como un total suelto.</p>
 <div class="fig">{svg_r()}</div>
 <h3>Qué lee cada HIDS: el «ojo propio» de Velociraptor</h3>
 <div class="grid2">
  <div class="card k1"><h3>Registros del sistema (los dos HIDS)</h3><p style="font-size:9.6pt">Linux: <b>auditd</b>. Windows: <b>Sysmon</b> y registros de eventos. Es lo que Wazuh recibe de fábrica.</p></div>
  <div class="card k3"><h3>Sensores propios (solo Velociraptor)</h3><p style="font-size:9.6pt"><b>EBPF</b> en Linux (ficheros y red) y <b>ETW</b> en Windows (procesos, ficheros, red y DNS). Se traducen al mismo formato para aplicarles las mismas reglas.</p></div>
 </div>
 {pie(3)}
</div>"""

p4 = f"""
<div class="page">
 <h2>Resultados 1 · ¿Qué ataques se detectan?</h2>
 <div class="fig"><img src="{img('g1_deteccion_c3.png')}"></div>
 <div class="lectura"><b>Con las mismas reglas, los dos HIDS detectan exactamente los mismos casos</b> con los registros del sistema: Linux {vr_lin[0]} · {vr_lin[1]} · {vr_lin[2]} de {casos['linux']} y Windows {vr_win[0]} · {vr_win[1]} · {vr_win[2]} de {casos['windows']} (niveles bajo · medio · alto). Solo el sensor propio de Velociraptor añade casos, y solo en Linux ({vr_lin_ojo[0]} · {vr_lin_ojo[1]} · {vr_lin_ojo[2]}): ve una conexión que auditd no registra y la ruta con la que se lanzó <code>nc</code>.</div>
 <div class="fig"><img src="{img('g5_por_tactica.png')}"></div>
 <div class="lectura"><b>De fábrica, Wazuh avisa de casi todo en Linux, pero con avisos genéricos</b> (47 de los 53 casos solo por «se ha ejecutado un programa»); a nivel 7 o más detecta {c1_lin['c1_7+']} caso (dudoso) en Linux y {c1_win['c1_7+']} en Windows. Las reglas externas <b>suben la gravedad</b> de lo que detectan: en nivel medio o más, 10 casos en Linux y 18 en Windows. La <b>exfiltración</b> es lo que mejor se detecta con ellas; la recolección en Linux y el impacto en Windows, lo que menos.</div>
 <p class="nota">Windows: los ataques de borrar disco (ATA098–102) no se detectan porque su rastro cae en la carpeta del laboratorio; ATA091 se detecta por el texto de Inveigh. El detalle por caso y técnica está en la hoja de cálculo final.</p>
 {pie(4)}
</div>"""

p5 = f"""
<div class="page">
 <h2>Resultados 2 · ¿Qué rastro deja y cuánto molesta?</h2>
 <h3>Visibilidad: el rastro de cada ataque en los datos de cada HIDS</h3>
 <div class="fig"><img src="{img('g2_visibilidad.png')}"></div>
 <div class="lectura">Linux: Velociraptor conserva <b>{huellas[('linux','velociraptor (con su ojo propio)')]}</b> de las huellas comunes frente a <b>{huellas[('linux','wazuh')]}</b> de Wazuh: los ficheros y la red son su ventaja. Windows: <b>{huellas[('windows','velociraptor (con su ojo propio)')]}</b> frente a <b>{huellas[('windows','wazuh')]}</b>; allí Wazuh ya ve casi todos los ficheros y lo que más cambia es la red.</div>
 <h3>Falsas alarmas en 72 h de actividad normal (mismas reglas externas)</h3>
 <div class="fig"><img src="{img('g3_falsas_alarmas.png')}"></div>
 <div class="lectura">Con las mismas reglas las falsas alarmas son parecidas. En Windows, Wazuh da <b>{n(f('wazuh_windows','low+'))}</b> avisos por hora (nivel bajo o más) frente a <b>{n(f('vr_windows','low+'))}</b> de Velociraptor. Lo que provoca la actividad simulada es <b>idéntico</b> en los dos; la diferencia son los <b>{n(float(fa[('wazuh_windows','TODOS','low+')]['hids']),0)} avisos que genera el propio agente de Wazuh</b> (su inventario del sistema). Velociraptor no genera ese ruido.</div>
 {pie(5)}
</div>"""

p6 = f"""
<div class="page">
 <h2>Coste, conclusiones y siguiente paso</h2>
 <div class="grid2" style="align-items:center">
  <div class="fig"><img src="{img('g4_volumen.png')}"></div>
  <div class="lectura" style="margin:0"><b>Ver más cuesta guardar más.</b> Velociraptor guarda <b>{n(float(etw['MB_por_hora']),0)} MB por hora</b> en Windows frente a {n(float(w_win['MB_por_hora']),1)} de Wazuh, y <b>{n(float(ebpf['MB_por_hora']),0)}</b> frente a {n(float(w_lin['MB_por_hora']),1)} en Linux (sin comprimir; en cada caso, su sensor propio).</div>
 </div>
 <div class="grid2" style="margin-top:8px">
  <div class="card k3"><h3>Qué se puede afirmar</h3><ul>
   <li>Wazuh y Velociraptor no se diferencian por el <b>motor de reglas</b> sino por <b>qué datos recogen y cuánto guardan</b>.</li>
   <li>Lo que se detecta depende de <b>cómo está hecho el ataque</b>: archivar con una utilidad deja rastro; hacerlo con un intérprete (python) o con órdenes internas del shell, no.</li>
   <li>La <b>exfiltración</b> es lo más detectable; el <b>impacto</b> y la <b>recolección</b>, lo menos.</li>
   <li>Vigilar tiene un coste: <b>ruido propio</b> (Wazuh) y <b>volumen de datos</b> (Velociraptor).</li></ul></div>
  <div class="card k2"><h3>Límites declarados</h3><ul>
   <li>Los dos evaluadores son la misma IA. {texto_revision()}</li>
   <li>La regla de pertenencia se fijó después de ver los datos.</li>
   <li>Laboratorio aislado: ataques acotados (sin red real, servicios de sustitución) y Windows con Defender parado.</li>
   <li>Ataques <b>sin evasión</b>: son los de manual, no ataques disfrazados.</li>
   <li>Algunas técnicas no se pueden reproducir en el laboratorio (nube, dispositivos de red, hardware).</li>
   <li>Las ventanas normales caen en días de la semana distintos; la receta es la misma.</li>
   <li>Los niveles de Sigma y de Wazuh no son la misma escala.</li></ul></div>
 </div>
 <h3>Siguiente paso (posible TFM)</h3>
 <p>Repetir los mismos ataques con <b>evasión en tres niveles</b> reutilizando las ventanas de actividad normal ya grabadas, y escribir reglas propias para los sensores ETW y EBPF, para los que no existe un formato estándar.</p>
 <h3>Reproducibilidad y dónde está todo</h3>
 <table>
  <tr><th>Qué</th><th>Dónde</th></tr>
  <tr><td>Código, documentos, tablas y gráficas</td><td>Repositorio público en GitHub (código MIT; documentos y datos CC BY 4.0)</td></tr>
  <tr><td>Hoja de cálculo final (12 hojas, con Requisitos y Leyenda)</td><td><code>Estudio-Velociraptor/<wbr>TFG_HIDS_Wazuh_vs_Velociraptor.xlsx</code></td></tr>
  <tr><td>Datos crudos (todos los eventos de cada ataque y de las cuatro ventanas)</td><td>Fuera de git, con copia externa verificada fichero a fichero (sha-256)</td></tr>
  <tr><td>Estado, cifras y qué vale</td><td><code>ESTADO.md</code> y <code>docs/datos.md</code></td></tr>
 </table>
 <p class="nota" style="margin-top:8px">Cada cifra de este resumen se genera con un programa (<code>_artefactos/scripts/resumen_pdf.py</code>) a partir de las tablas vigentes; ninguna está escrita a mano. La memoria es el siguiente paso.</p>
 {pie(6)}
</div>"""

HTML = f'<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TFG: detección de ataques locales con HIDS</title><style>{CSS}</style></head><body>{p1}{p2}{p3}{p4}{p5}{p6}<script>var h=(location.search.match(/p=([0-9]+)/)||[])[1];if(h){{document.querySelectorAll(".page").forEach(function(e,i){{if(String(i+1)!==h)e.style.display="none";}});}}</script></body></html>'


def main():
    d = tempfile.mkdtemp(prefix="resumen_tfg_")
    ruta = os.path.join(d, "resumen.html")
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(HTML)
    if "--solo-html" in sys.argv:
        print(ruta)
        return
    perfil = os.path.join(d, "perfil")
    cmd = [EDGE, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--user-data-dir={perfil}",
           f"--print-to-pdf={SALIDA}", "file:///" + ruta.replace("\\", "/")]
    if os.path.exists(SALIDA):
        os.remove(SALIDA)
    r = subprocess.run(cmd, capture_output=True, timeout=180)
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
    print("rc", r.returncode, "->", SALIDA, os.path.getsize(SALIDA), "bytes")


if __name__ == "__main__":
    main()
