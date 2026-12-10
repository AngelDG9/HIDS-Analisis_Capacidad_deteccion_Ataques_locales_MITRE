#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""graficas_analisis.py - bloque `analisis-final` (A7): graficas para la memoria a partir de las tablas que deja analisis_final.py
y de la visibilidad (nada se copia a mano). Imagenes fijas (PNG, 200 ppp) en --salida (por defecto `_fases/analisis-final/graficas/`).

  g1_deteccion_c3.png      casos detectados con las mismas reglas externas: Wazuh, Velociraptor (registros) y Velociraptor con su
                           ojo propio, por sistema y nivel minimo
  g2_visibilidad.png       % de huellas de los ataques que quedan en los datos de cada HIDS, por tipo de huella y sistema
  g3_falsas_alarmas.png    avisos por hora en las 72 h normales con las reglas externas (por nivel minimo)
  g4_volumen.png           MB por hora que guarda cada HIDS en las 72 h normales
  g5_por_tactica.png       % de casos detectados por tactica (Recoleccion, Exfiltracion, Impacto): Wazuh de fabrica y reglas externas
Paleta: 3 colores de la paleta de referencia de la guia de graficas, validados (daltonismo y vision normal, todos los pares);
como dos de ellos tienen poco contraste con el fondo blanco, cada barra lleva su valor escrito.
Requiere matplotlib. Uso: python graficas_analisis.py [--salida carpeta]
"""
from __future__ import annotations

import argparse
import collections
import csv
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt            # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DATOS = os.path.join(REPO, "_fases", "analisis-final", "datos")
VIS = {"Linux": os.path.join(DATOS, "visibilidad_linux.csv"),
       "Windows": os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "visibilidad_campana.csv")}
FV = {"Linux": ("wazuh", "vr_audit", "vr_ebpf"), "Windows": ("wazuh", "vr_evtx", "vr_etw")}
AZUL, NARANJA, AGUAMARINA = "#257de0", "#f47230", "#00b894"
TEXTO, TEXTO2, REJILLA = "#191919", "#666666", "#e6e6e6"
SERIES = (("Wazuh", AZUL), ("Velociraptor (registros del sistema)", NARANJA), ("Velociraptor + sensores propios", AGUAMARINA))
TIPOS = {"linea_de_comandos": "línea de\nórdenes", "proceso": "proceso", "fichero": "fichero", "red": "red",
         "servicio_o_tarea": "servicio\no tarea", "registro": "registro", "texto_de_guion": "texto del\nguion"}


def leer(p):
    with open(p, encoding="utf-8-sig") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


def estilo():
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": REJILLA, "axes.labelcolor": TEXTO2,
                         "xtick.color": TEXTO2, "ytick.color": TEXTO2, "axes.titlecolor": TEXTO, "axes.titlesize": 10,
                         "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": REJILLA,
                         "grid.linewidth": 0.6, "axes.axisbelow": True, "legend.frameon": False})


def barras(ax, grupos, valores, series, fmt="{:g}", ancho=0.26, maximo=None):
    """Barras agrupadas finas con 2 pt de hueco entre ellas y el valor escrito encima (texto en tinta, no en el color)."""
    n = len(series)
    for i, (nombre, color) in enumerate(series):
        xs = [g + (i - (n - 1) / 2) * ancho for g in range(len(grupos))]
        vs = [valores[i][j] for j in range(len(grupos))]
        bs = ax.bar(xs, [v if isinstance(v, (int, float)) else 0 for v in vs], ancho * 0.9, color=color, label=nombre,
                    edgecolor="white", linewidth=1.0)
        for b, v in zip(bs, vs):
            num = isinstance(v, (int, float))
            ax.annotate(fmt.format(v) if num else str(v), (b.get_x() + b.get_width() / 2, b.get_height()), xytext=(0, 2),
                        textcoords="offset points", ha="center", va="bottom", fontsize=7.5 if num else 7,
                        color=TEXTO if num else TEXTO2, rotation=0 if num else 90)
    ax.set_xticks(range(len(grupos)))
    ax.set_xticklabels(grupos)
    ax.grid(axis="x", visible=False)
    if maximo:
        ax.set_ylim(0, maximo)


def leyenda_arriba(fig, ax, ncol):
    """Leyenda de la figura bajo el titulo, fuera de los ejes (no tapa barras ni valores)."""
    h, l = ax.get_legend_handles_labels()
    fig.legend(h, l, loc="upper left", bbox_to_anchor=(0.01, 0.93), ncol=ncol, fontsize=8, handlelength=1.2)


def g1(maestra, sal):
    fig, axs = plt.subplots(1, 2, figsize=(8.2, 3.7), sharey=True)
    for ax, so, n in zip(axs, ("linux", "windows"), (55, 54)):
        filas = {r["hids"]: r for r in maestra if r["sistema"] == so}
        orden = ("wazuh", "velociraptor (registros del sistema)", "velociraptor (con su ojo propio)")
        vals = [[int(filas[h][c]) for c in ("c3_bajo+", "c3_medio+", "c3_alto+")] for h in orden]
        barras(ax, ["bajo o más", "medio o más", "alto o más"], vals, SERIES, maximo=30)
        ax.set_title("%s (%d casos)" % (so.capitalize(), n), loc="left")
        ax.set_xlabel("nivel mínimo de la regla")
    axs[0].set_ylabel("casos detectados")
    leyenda_arriba(fig, axs[0], 3)
    fig.suptitle("Detección con las mismas reglas externas (SigmaHQ y Hayabusa)", x=0.01, ha="left", fontsize=11, color=TEXTO)
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    fig.savefig(os.path.join(sal, "g1_deteccion_c3.png"), dpi=200)
    plt.close(fig)


def visibilidad_por_tipo(so):
    """{tipo: (vistas wazuh, vistas velociraptor (union), total)} - repeticion 1, huellas de los dos evaluadores."""
    por = collections.defaultdict(dict)
    for r in leer(VIS[so]):
        if r["iter"] == "1":
            por[(r["ata"], r["evaluador"], r["tipo"], r["patron"])][r["fuente"]] = int(r["visto"])
    w, e, o = FV[so]
    out = collections.defaultdict(lambda: [0, 0, 0])
    for (_a, _ev, tipo, _p), d in por.items():
        out[tipo][0] += d.get(w, 0)
        out[tipo][1] += int(bool(d.get(e, 0) or d.get(o, 0)))
        out[tipo][2] += 1
    return out


def sin_fim():
    """{tipo: huellas que ve Wazuh en Windows sin la vigilancia de ficheros añadida sobre la carpeta de ataques}."""
    return {x["tipo"]: int(x["huellas_vistas"]) for x in leer(os.path.join(DATOS, "visibilidad_windows_wazuh_sin_fim.csv"))
            if x["vigilancia_sobre_la_carpeta_de_ataques"] == "sin"}


def g2(sal):
    fig, axs = plt.subplots(1, 2, figsize=(8.6, 4.2), sharey=True)
    for ax, so in zip(axs, ("Linux", "Windows")):
        v = visibilidad_por_tipo(so)
        nota = ""
        if so == "Windows":
            con = round(100.0 * sum(x[0] for x in v.values()) / sum(x[2] for x in v.values()))
            nota = "\n(Wazuh con vigilancia extra: %d %%)" % con
            for t, vistas in sin_fim().items():
                if t in v:
                    v[t][0] = vistas
        tipos = [t for t in ("linea_de_comandos", "texto_de_guion", "proceso", "fichero", "red", "servicio_o_tarea", "registro") if v.get(t, [0, 0, 0])[2] >= (10 if t == "texto_de_guion" else 3)]
        vals = [[round(100.0 * v[t][i] / v[t][2]) for t in tipos] for i in (0, 1)]
        barras(ax, ["%s\n(%d)" % (TIPOS[t], v[t][2]) for t in tipos], vals, (SERIES[0], ("Velociraptor (registros + sensores propios)", AGUAMARINA)),
               fmt="{:g}", ancho=0.36, maximo=112)
        tw = sum(x[0] for x in v.values()), sum(x[1] for x in v.values()), sum(x[2] for x in v.values())
        ax.set_title("%s (%d huellas)\nWazuh %d %% · Velociraptor %d %%%s" % (so, tw[2], round(100.0 * tw[0] / tw[2]), round(100.0 * tw[1] / tw[2]), nota),
                     loc="left")
        ax.tick_params(axis="x", labelsize=7.5)
    axs[0].set_ylabel("% de huellas que quedan en los datos")
    leyenda_arriba(fig, axs[0], 2)
    fig.suptitle("Visibilidad: qué rastro de cada ataque guarda cada HIDS (entre paréntesis, huellas de ese tipo)", x=0.01, ha="left",
                 fontsize=11, color=TEXTO)
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    fig.savefig(os.path.join(sal, "g2_visibilidad.png"), dpi=200)
    plt.close(fig)


def g3(maestra, sal):
    fig, axs = plt.subplots(1, 2, figsize=(8.2, 3.7))
    for ax, (cols, titulo) in zip(axs, ((("c3_alarmas_hora_bajo+",), "nivel bajo o más"), (("c3_alarmas_hora_medio+",), "nivel medio o más"))):
        vals = []
        for h in ("wazuh", "velociraptor (registros del sistema)", "velociraptor (con su ojo propio)"):
            fila = []
            for so in ("linux", "windows"):
                r = [x for x in maestra if x["sistema"] == so and x["hids"] == h][0]
                v = r[cols[0]]
                fila.append(float(v) if v not in ("", "pendiente") else "pendiente")
            vals.append(fila)
        barras(ax, ["Linux", "Windows"], vals, SERIES, fmt="{:.2f}" if "medio" in titulo else "{:.1f}", maximo=None)
        ax.set_title(titulo, loc="left")
        ax.set_ylim(0, max(v for f in vals for v in f if isinstance(v, float)) * 1.22)
    axs[0].set_ylabel("avisos por hora (72 h normales)")
    leyenda_arriba(fig, axs[0], 3)
    fig.suptitle("Falsas alarmas con las reglas externas en 72 h de actividad normal", x=0.01,
                 ha="left", fontsize=10, color=TEXTO)
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    fig.savefig(os.path.join(sal, "g3_falsas_alarmas.png"), dpi=200)
    plt.close(fig)


def g4(sal):
    c = leer(os.path.join(DATOS, "coste.csv"))
    mb = collections.defaultdict(float)
    pend = set()
    for r in c:
        if r["MB_por_hora"]:
            mb[(r["sistema"], r["hids"])] += float(r["MB_por_hora"])
        else:
            pend.add((r["sistema"], r["hids"]))
    fig, ax = plt.subplots(figsize=(5.2, 3.2))
    vals = [[round(mb[(so, "wazuh")], 1) for so in ("linux", "windows")],
            [round(mb[(so, "velociraptor")], 1) if (so, "velociraptor") not in pend else "pendiente" for so in ("linux", "windows")]]
    barras(ax, ["Linux", "Windows"], vals, (SERIES[0], ("Velociraptor (sensores propios)", AGUAMARINA)), ancho=0.34, maximo=115)
    ax.set_ylabel("MB por hora (sin comprimir)")
    ax.legend(loc="upper right", fontsize=8)
    ax.set_title("Volumen que guarda cada HIDS en actividad normal", loc="left")
    fig.tight_layout()
    fig.savefig(os.path.join(sal, "g4_volumen.png"), dpi=200)
    plt.close(fig)


def g5(sal):
    """% de casos detectados por tactica de P1 (las 3 del alcance; los 3 casos con otra tactica principal no salen)."""
    t = leer(os.path.join(DATOS, "por_tactica.csv"))
    tacs = (("Collection", "Recolección"), ("Exfiltration", "Exfiltración"), ("Impact", "Impacto"))
    series = (("Wazuh de fábrica: cualquier aviso", "c1_cualquiera", AZUL), ("Wazuh de fábrica: nivel 7 o más", "c1_7+", NARANJA),
              ("Reglas externas, nivel medio o más (Wazuh = Velociraptor)", "c3_wazuh_medio+", AGUAMARINA))
    fig, axs = plt.subplots(1, 2, figsize=(8.2, 3.8), sharey=True)
    for ax, so in zip(axs, ("linux", "windows")):
        filas = {r["tactica"]: r for r in t if r["sistema"] == so}
        vals = [[round(100.0 * int(filas[k][c]) / int(filas[k]["casos"])) for k, _ in tacs] for _n, c, _col in series]
        barras(ax, ["%s\n(%s casos)" % (n, filas[k]["casos"]) for k, n in tacs], vals, [(n, col) for n, _c, col in series],
               fmt="{:g} %", maximo=112)
        ax.set_title(so.capitalize(), loc="left")
    axs[0].set_ylabel("% de casos detectados")
    leyenda_arriba(fig, axs[0], 1)
    fig.suptitle("Detección por tipo de ataque (según la táctica principal; 3 casos de Credential Access no salen)", x=0.01, ha="left", fontsize=11, color=TEXTO)
    fig.tight_layout(rect=(0, 0, 1, 0.8))
    fig.savefig(os.path.join(sal, "g5_por_tactica.png"), dpi=200)
    plt.close(fig)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--salida", default=os.path.join(REPO, "_fases", "analisis-final", "graficas"))
    a = ap.parse_args(argv)
    os.makedirs(a.salida, exist_ok=True)
    estilo()
    maestra = leer(os.path.join(DATOS, "tabla_maestra.csv"))
    g1(maestra, a.salida)
    g2(a.salida)
    g3(maestra, a.salida)
    g4(a.salida)
    g5(a.salida)
    print("graficas en", a.salida)
    return 0


if __name__ == "__main__":
    sys.exit(main())
