#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""analisis_final.py - bloque `analisis-final`: junta en tablas comparables TODO lo medido, leyendo los ficheros vigentes (no se copia
nada a mano). Escribe en --salida (por defecto `_fases/analisis-final/datos/`):

  tabla_maestra.csv  sistema x HIDS: casos, deteccion de fabrica (C1: solo Wazuh) y con reglas externas (C3) en tres umbrales,
                     visibilidad (huellas vistas de los dos evaluadores) y falsas alarmas por hora (C1 y C3)
  por_tactica.csv    lo mismo por tactica de MITRE (casos detectados y % de huellas vistas)
  por_caso.csv       una fila por caso: tactica, tecnica, C1, C3 de cada fuente y % de huellas vistas por fuente
  coste.csv          (con --coste) volumen que guarda cada HIDS por hora en las 72 h normales
Fuentes: C1 `_fases/repetir-windows/datos/recuento/casos_por_variante.csv` y `Hojas/T3_legitimo*.csv`; C3 `_fases/reglas-externas/datos/`;
visibilidad `_fases/velociraptor-windows/datos/visibilidad_campana.csv` (Windows) y `_fases/analisis-final/datos/visibilidad_linux.csv`.
Uso: python analisis_final.py [--salida carpeta] [--coste]
"""
from __future__ import annotations

import argparse
import collections
import csv
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
R = lambda *p: os.path.join(REPO, *p)                                        # noqa: E731
C1_CASOS = R("_fases", "repetir-windows", "datos", "recuento", "casos_por_variante.csv")
C1_NORMAL = {"linux": R("Hojas", "T3_legitimo.csv"), "windows": R("Hojas", "T3_legitimo_windows.csv")}
C3 = R("_fases", "reglas-externas", "datos")
VIS = {"windows": R("_fases", "velociraptor-windows", "datos", "visibilidad_campana.csv"),
       "linux": R("_fases", "analisis-final", "datos", "visibilidad_linux.csv")}
INDICE = {"linux": R("Hojas", "ATA_index.csv"), "windows": R("Hojas", "ATA_index_windows_b2.csv")}
# fuentes de visibilidad: la de Wazuh y las dos de Velociraptor (registros del sistema / ojo propio)
FV = {"windows": ("wazuh", "vr_evtx", "vr_etw"), "linux": ("wazuh", "vr_audit", "vr_ebpf")}
OJO_PROPIO = {"windows": "velociraptor_etw", "linux": "velociraptor_ebpf"}
UMBRALES = (("low+", "cualquiera", "N0"), ("medium+", "7+", "N7"), ("high+", "10+", "N10"))


def leer(p):
    with open(p, encoding="utf-8-sig") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


def casos(pl):
    # la subtecnica la fija la ficha de cada ataque (el indice dejo 5 casos de Linux con la tecnica madre)
    from inventario_ataques import tecnica_de_la_ficha
    return {r["ata_id"]: (r["tactica"], tecnica_de_la_ficha(pl, r["ata_id"], r["tecnica"])) for r in leer(INDICE[pl])}


def c1_detectados(pl):
    out = collections.defaultdict(set)
    for r in leer(C1_CASOS):
        if r["plataforma"] == pl and r["variante"] == "principal" and r["ventana"] == "canonica":
            for _u, nombre, col in UMBRALES:
                if int(r[col]) > 0:
                    out[nombre].add(r["ata_id"])
    return out


def c1_falsas(pl):
    out = {}
    for r in leer(C1_NORMAL[pl]):
        if r["seccion"] == "agregado" and r["config"] == "C1" and r["umbral"] in ("0", "7", "10"):
            out[{"0": "cualquiera", "7": "7+", "10": "10+"}[r["umbral"]]] = round(int(r["#Alertas"]) / float(r["duracion_h"]), 2)
    return out


def c3_detectados():
    out = collections.defaultdict(set)              # (pl, fuente, umbral) -> casos (principal, conjunto TODOS)
    for r in leer(os.path.join(C3, "deteccion_c3.csv")):
        if r["conjunto"] == "TODOS":
            out[(r["plataforma"], r["hids"], r["umbral"])] = set(r["casos"].split())
    return out


def c3_falsas():
    out = {}
    for r in leer(os.path.join(C3, "falsas_alarmas_c3.csv")):
        if r["conjunto"] == "TODOS":
            out[(r["fuente"], r["umbral"])] = float(r["avisos_por_hora"])
    return out


def visibilidad(pl):
    """{(ata, fuente): (vistas, total)} repeticion 1, dos evaluadores juntos; y 'velociraptor' = union de sus dos fuentes."""
    if not os.path.isfile(VIS[pl]):
        return {}
    por = collections.defaultdict(dict)
    for r in leer(VIS[pl]):
        if r["iter"] != "1":
            continue
        por[(r["ata"], r["evaluador"], r["tipo"], r["patron"])][r["fuente"]] = int(r["visto"])
    out = collections.defaultdict(lambda: [0, 0])
    w, e, o = FV[pl]
    for (ata, *_), d in por.items():
        for f, v in ((w, d.get(w, 0)), (e, d.get(e, 0)), (o, d.get(o, 0)), ("velociraptor", int(bool(d.get(e, 0) or d.get(o, 0))))):
            out[(ata, f)][0] += v
            out[(ata, f)][1] += 1
    return out


# A6 coste: lo que cada HIDS guarda en el servidor durante las 72 h normales (dias completos de la ventana, sin comprimir).
# Rutas del crudo (fuera del repositorio, ver docs/datos.md). Velociraptor Windows: se anade al terminar su ventana.
CRUDO_COSTE = (
    ("linux", "wazuh", "archives del equipo vigilado",
     [r"D:\TFG-VMs\legitimo-2026-11-02\denominador\ossec-archive-0%d.json.gz" % d for d in (2, 3, 4)]),
    ("windows", "wazuh", "archives del equipo vigilado",
     [r"D:\TFG-VMs\legitimo-windows-2026-11-17\crudo\archives\ossec-archive-%d.json.gz" % d for d in (17, 18, 19)]),
    ("linux", "velociraptor", "sensor EBPF (monitoring)",
     [r"D:\TFG-VMs\legitimo-vr-2026-11-25\crudo_servidor\monitoring\Linux.Events.EBPF\2026-11-%d.json" % d for d in (25, 26, 27)]),
    ("linux", "velociraptor", "estadisticas del cliente (monitoring)",
     [r"D:\TFG-VMs\legitimo-vr-2026-11-25\crudo_servidor\monitoring\Generic.Client.Stats\2026-11-%d.json" % d for d in (25, 26, 27)]),
)


def crudo_vr_windows(crudo_vr, t0):
    """Velociraptor Windows: el ETW (monitoring, dias completos de la ventana) y los .evtx subidos al cierre (solo las 72 h no se
    pueden separar del .evtx: se cuenta el fichero entero y se declara)."""
    import datetime as dt
    d0 = dt.datetime.strptime(t0, "%Y-%m-%d")
    dias = [(d0 + dt.timedelta(days=i)).strftime("%Y-%m-%d") for i in range(3)]
    mon = os.path.join(crudo_vr, "datastore_cliente", "monitoring")
    out = [("windows", "velociraptor", "sensores ETW (monitoring)",
            [os.path.join(mon, s, d + ".json") for s in ("Windows.ETW.KernelProcess", "Windows.ETW.KernelFile",
                                                        "Windows.ETW.KernelNetwork", "Windows.ETW.DNS") for d in dias])]
    return out


def coste(salida, crudo_vr="", t0=""):
    import gzip
    filas = []
    extra = crudo_vr_windows(crudo_vr, t0) if crudo_vr else []
    for so, hids, que, ficheros in CRUDO_COSTE + tuple(extra):
        b = n = 0
        faltan = [f for f in ficheros if not os.path.isfile(f)]
        if faltan:
            filas.append([so, hids, que, len(ficheros), "falta: " + ";".join(faltan), "", "", "", ""])
            continue
        # en los archives de Wazuh se cuenta SOLO lo del equipo vigilado (agente 001 Linux, 002 Windows): el manager anota
        # tambien sus propios registros (agente 000), que no son datos del equipo
        marca = (b'"agent":{"id":"00%d"' % (1 if so == "linux" else 2)) if hids == "wazuh" else None
        for f in ficheros:
            with (gzip.open(f, "rb") if f.endswith(".gz") else open(f, "rb")) as fh:
                if marca:
                    for linea in fh:
                        if marca in linea:
                            b += len(linea)
                            n += 1
                else:
                    for blk in iter(lambda: fh.read(1 << 22), b""):
                        b += len(blk)
                        n += blk.count(b"\n")
        horas = 72.0 if "ETW" in que else 24.0 * len(ficheros)        # el ETW son 4 sensores x 3 dias
        filas.append([so, hids, que, len(ficheros), b, n, round(b / horas / 1e6, 2), round(n / horas, 1), horas])
    if not extra:
        filas.append(["windows", "velociraptor", "ETW + .evtx", "", "pendiente (ventana 7-10 dic)", "", "", "", ""])
    with open(os.path.join(salida, "coste.csv"), "w", encoding="utf-8", newline="") as fh:
        wr = csv.writer(fh, lineterminator="\n")
        wr.writerow(["sistema", "hids", "que", "dias", "bytes_sin_comprimir", "eventos", "MB_por_hora", "eventos_por_hora", "horas"])
        wr.writerows(filas)
    for f in filas:
        print(f)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--salida", default=R("_fases", "analisis-final", "datos"))
    ap.add_argument("--coste", action="store_true", help="A6: mide el volumen del crudo de las 72 h (lento: lee unos 10 GB)")
    ap.add_argument("--vr-windows-crudo", default="", help="con --coste: carpeta crudo_vr de la ventana de Velociraptor Windows")
    ap.add_argument("--t0", default="", help="con --vr-windows-crudo: primer dia de la ventana (AAAA-MM-DD)")
    a = ap.parse_args(argv)
    os.makedirs(a.salida, exist_ok=True)
    if a.coste:
        coste(a.salida, a.vr_windows_crudo, a.t0)
        return 0
    c3 = c3_detectados()
    c3f = c3_falsas()
    maestra, tactica, caso = [], [], []
    for pl in ("linux", "windows"):
        cs = casos(pl)
        c1 = c1_detectados(pl)
        c1f = c1_falsas(pl)
        vis = visibilidad(pl)
        w, e, o = FV[pl]
        tot_vis = {f: [sum(vis[(x, f)][0] for x in cs), sum(vis[(x, f)][1] for x in cs)] for f in (w, e, o, "velociraptor")}
        # las falsas alarmas del ojo propio (ETW/EBPF) en lo normal se calculan aparte (fuente vr_<so>_ojo)
        normal = {"wazuh": "wazuh_%s" % pl, "velociraptor": "vr_%s" % pl, OJO_PROPIO[pl]: "vr_%s_ojo" % pl}
        for hids, fuente_c3, fvis in (("wazuh", "wazuh", w), ("velociraptor (registros del sistema)", "velociraptor", e),
                                      ("velociraptor (con su ojo propio)", OJO_PROPIO[pl], "velociraptor")):
            fila = [pl, hids, len(cs)]
            fila += [len(c1[n]) if hids == "wazuh" else "" for _u, n, _c in UMBRALES]
            fila += [len(c3[(pl, fuente_c3, u)]) for u, _n, _c in UMBRALES]
            fila += ["%d/%d" % tuple(tot_vis[fvis])]
            fila += [c1f.get(n, "") if hids == "wazuh" else "" for _u, n, _c in UMBRALES]
            fs = normal.get(fuente_c3)
            fila += [c3f.get((fs, u), "pendiente" if (fs, "low+") not in c3f else 0.0) for u, _n, _c in UMBRALES]
            maestra.append(fila)
        tacs = sorted({t for t, _ in cs.values()})
        for tac in tacs:
            xs = [x for x, (t, _) in cs.items() if t == tac]
            fila = [pl, tac, len(xs), len([x for x in xs if x in c1["cualquiera"]]), len([x for x in xs if x in c1["7+"]])]
            for f in ("wazuh", "velociraptor", OJO_PROPIO[pl]):
                fila += [len([x for x in xs if x in c3[(pl, f, "low+")]]), len([x for x in xs if x in c3[(pl, f, "medium+")]])]
            for f in (w, "velociraptor"):
                v = [sum(vis[(x, f)][0] for x in xs), sum(vis[(x, f)][1] for x in xs)]
                fila.append(round(100.0 * v[0] / v[1], 1) if v[1] else "")
            tactica.append(fila)
        for x in sorted(cs):
            t, tec = cs[x]
            fila = [pl, x, t, tec] + [int(x in c1[n]) for _u, n, _c in UMBRALES]
            for f in ("wazuh", "velociraptor", OJO_PROPIO[pl]):
                fila += [int(x in c3[(pl, f, u)]) for u, _n, _c in UMBRALES]
            for f in (w, e, o, "velociraptor"):
                v = vis.get((x, f), [0, 0])
                fila.append(round(100.0 * v[0] / v[1], 1) if v[1] else "")
            caso.append(fila)
    with open(os.path.join(a.salida, "tabla_maestra.csv"), "w", encoding="utf-8", newline="") as fh:
        wr = csv.writer(fh, lineterminator="\n")
        wr.writerow(["sistema", "hids", "casos", "c1_cualquiera", "c1_7+", "c1_10+", "c3_bajo+", "c3_medio+", "c3_alto+",
                     "huellas_vistas", "c1_alarmas_hora_cualquiera", "c1_alarmas_hora_7+", "c1_alarmas_hora_10+",
                     "c3_alarmas_hora_bajo+", "c3_alarmas_hora_medio+", "c3_alarmas_hora_alto+"])
        wr.writerows(maestra)
    with open(os.path.join(a.salida, "por_tactica.csv"), "w", encoding="utf-8", newline="") as fh:
        wr = csv.writer(fh, lineterminator="\n")
        wr.writerow(["sistema", "tactica", "casos", "c1_cualquiera", "c1_7+", "c3_wazuh_bajo+", "c3_wazuh_medio+", "c3_vr_bajo+",
                     "c3_vr_medio+", "c3_vr_ojo_propio_bajo+", "c3_vr_ojo_propio_medio+", "huellas_pct_wazuh", "huellas_pct_velociraptor"])
        wr.writerows(tactica)
    with open(os.path.join(a.salida, "por_caso.csv"), "w", encoding="utf-8", newline="") as fh:
        wr = csv.writer(fh, lineterminator="\n")
        wr.writerow(["sistema", "ata", "tactica", "tecnica", "c1_cualquiera", "c1_7+", "c1_10+",
                     "c3_wazuh_bajo+", "c3_wazuh_medio+", "c3_wazuh_alto+", "c3_vr_bajo+", "c3_vr_medio+", "c3_vr_alto+",
                     "c3_vr_ojo_bajo+", "c3_vr_ojo_medio+", "c3_vr_ojo_alto+",
                     "huellas_pct_wazuh", "huellas_pct_vr_registros", "huellas_pct_vr_ojo_propio", "huellas_pct_velociraptor"])
        wr.writerows(caso)
    for f in maestra:
        print(f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
