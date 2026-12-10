#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tablas_profesor.py - Tablas 1 a 5 con la forma de la plantilla del profesor (bloque `tablas-profesor`).

Todas las herramientas LADO A LADO, una hoja por nivel de gravedad, T2 por tecnica, formulas vivas en T3/T4.
Wazuh: se usan las tablas vigentes (T2-T5 v4). Reglas externas: avisos guardados por el bloque `reglas-externas`
(D:\\TFG-VMs\\c3). Formulas y poda: las de la metrica congelada (metrica_hids.py, tabla5_pruning.py).
El programa SE PARA si no reproduce las cifras ya validadas.

Salidas: Estudio-Comparativo/*.xlsx y _fases/tablas-profesor/datos/*.csv
Uso (raiz del repo): python _artefactos/scripts/tablas_profesor.py      (necesita openpyxl, pyyaml; tarda unos minutos)
"""
import collections
import csv
import json
import os
import re
import sys

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter as L

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import c3_legitimo as C3L          # noqa: E402
import c3_linux as CLX             # noqa: E402
import c3_windows as CW            # noqa: E402
import metrica_hids as M           # noqa: E402
import tabla5_pruning as T5P       # noqa: E402
from exportar_hoja_final import llano          # noqa: E402
from preparar_envio import con_windows         # noqa: E402

REPO = os.path.dirname(os.path.dirname(AQUI))
HOJAS = os.path.join(REPO, "Hojas")
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
AF = os.path.join(REPO, "_fases", "analisis-final", "datos")
C3 = r"D:\TFG-VMs\c3"
SALIDA = os.path.join(REPO, "Estudio-Comparativo")
DATOS = os.path.join(REPO, "_fases", "tablas-profesor", "datos")

SISTEMAS = ("linux", "windows")
NOMBRE_SO = {"linux": "Linux", "windows": "Windows"}
HERRAMIENTAS = (
    ("wz_c0", "Wazuh C0 (reglas base)"),
    ("wz_c1", "Wazuh C1 (de fábrica)"),
    ("wz_ext", "Wazuh + reglas externas"),
    ("vr_ext", "Velociraptor + reglas externas"),
    ("vr_sen", "Velociraptor + externas + sensores propios"),
)
WAZUH = {"wz_c0": "C0", "wz_c1": "C1"}
# (nivel de Wazuh, nombre del nivel externo, nivel numerico externo)
NIVELES = ((0, "bajo", 3), (3, "bajo", 3), (7, "medio", 7), (10, "alto", 10), (12, "crítico", 12))
FUENTE_ATAQUE = {"linux": {"wz_ext": "wazuh", "vr_ext": "velociraptor", "vr_sen": "velociraptor_ebpf"},
                 "windows": {"wz_ext": "wazuh", "vr_ext": "velociraptor", "vr_sen": "velociraptor_etw"}}
FUENTE_NORMAL = {"linux": {"wz_ext": "wazuh_linux", "vr_ext": "vr_linux", "vr_sen": "vr_linux_ojo"},
                 "windows": {"wz_ext": "wazuh_windows", "vr_ext": "vr_windows", "vr_sen": "vr_windows_ojo"}}
VENTANA = dict(C3L.VENTANAS, vr_windows=("2026-12-07T00:00:00Z", "2026-12-10T00:00:00Z"),
               vr_windows_ojo=("2026-12-07T00:00:00Z", "2026-12-10T00:00:00Z"))
PARCIALES = {"ATA063": "parcial", "ATA091": "parcial", "ATA106": "parcial", "ATA087": "parcial en Velociraptor"}


def leer(ruta):
    with open(ruta, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))


def exigir(cond, texto):
    if not cond:
        raise SystemExit("NO CUADRA: " + texto)


# ====================================================================== datos
CORPUS = {r["tecnica_id"]: r for r in leer(os.path.join(HOJAS, "corpus_host.csv"))}
INV_W = CW.anadir_origen(CW.inventario())
_, INV_L = CLX.reglas_linux()


def inventario(so):
    return INV_W if so == "windows" else INV_L


def regla_norm(so, rid):
    r = inventario(so).get(rid)
    return (r.get("origen") or rid) if r else rid


def nombre_regla(so, herr, rid):
    """Wazuh: su numero de regla. Reglas externas: su titulo (el identificador es un codigo ilegible)."""
    if herr in WAZUH:
        return str(rid)
    if so not in TITULOS:
        TITULOS[so] = {}
        for r in inventario(so).values():
            TITULOS[so].setdefault(r.get("origen") or r["id"], r.get("titulo") or r["id"])
    return TITULOS[so].get(rid, str(rid))


TITULOS = {}


def casos_de(so):
    """Los casos de un sistema, con lo que dice T2 y su ficha."""
    t2 = leer(os.path.join(HOJAS, "T2_ataques_v4.csv" if so == "linux" else "T2_ataques_windows_v4.csv"))
    casos = collections.OrderedDict()
    for r in t2:
        casos.setdefault(r["ata_id"], r)
    origen = {r["ata"]: r for r in leer(os.path.join(AF, "origen_ataques.csv"))}
    for ata, r in casos.items():
        o = origen[ata]
        sub = o["tecnica"]
        r["_sub"], r["_tec"] = sub, sub.split(".")[0]
        r["_tactica"], r["_origen"], r["_ficha"] = o["tactica"], o["origen"], o["ficha"]
        titulo = ""
        readme = os.path.join(REPO, o["ficha"], "README.md")
        if os.path.isfile(readme):
            with open(readme, encoding="utf-8-sig", errors="replace") as f:
                for l in f:
                    if l.startswith("# "):
                        titulo = re.sub(r"^#\s*ATA\d+\s*[·\-—]\s*", "", l).strip().replace("`", "").replace("**", "")
                        break
        titulo = re.sub(r"\s*\([^()]*victima[^()]*\)", "", titulo)
        titulo = re.sub(r",?\s*control ART", "", titulo).replace("()", "").strip()
        r["_titulo"] = titulo
    return casos, t2


def datos_wazuh(so, casos, t2):
    """{(herramienta, nivel): {"casos": {ata: (alertas, correl, set reglas)}, "legit": {...}}}"""
    t3 = leer(os.path.join(HOJAS, "T3_legitimo.csv" if so == "linux" else "T3_legitimo_windows.csv"))
    auditado = os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", so + "_v4", "Auditado")
    filas_aud = {}
    for ata, r in casos.items():
        filas_aud[ata] = leer(os.path.join(auditado, "%s_%s-Audited.csv" % (ata, r["ventana_canonica"])))
    out = {}
    for herr, cfg in WAZUH.items():
        for nivel, _, _ in NIVELES:
            por_caso = {}
            for r in t2:
                if r["config"] != cfg or int(r["umbral"]) != nivel:
                    continue
                ata = r["ata_id"]
                reglas = {x["rule_id"] for x in filas_aud[ata] if x["categoria"] == M.CATEGORIA_DETECCION
                          and x["rs_origen"] in M.CONFIGS[cfg] and float(x["rule_level"] or -1) >= nivel}
                exigir(len(reglas) == int(r["#rule.id_distintos"]), "reglas por caso %s %s %s %d" % (so, ata, cfg, nivel))
                por_caso[ata] = (int(r["#Alertas"]), int(r["#Alertas_correlacionadas"]), reglas)
            exigir(len(por_caso) == len(casos), "faltan casos en T2 %s %s %d" % (so, cfg, nivel))
            agg = [r for r in t3 if r["seccion"] == "agregado" and r["config"] == cfg and int(r["umbral"]) == nivel]
            det = [r for r in t3 if r["seccion"] == "detalle_ruleid" and r["config"] == cfg and int(r["umbral"]) == nivel]
            exigir(len(agg) == 1, "T3 sin agregado %s %s %d" % (so, cfg, nivel))
            a = agg[0]
            legit = {
                "M": int(a["#Unidades"]), "fp": int(a["#Unidades_FP"]), "alertas": int(a["#Alertas"]),
                "correl": int(a["#Alertas_correlacionadas"]), "n_reglas": int(a["#rule.id_distintos"]),
                "por_regla": {r["rule.id"]: int(r["#alertas_legitimas"]) for r in det},
                "unidades_regla": {r["rule.id"]: int(r["#unidades_con_la_regla"]) for r in det},
                "correl_regla": {r["rule.id"]: int(r["#alertas_correlacionadas"]) for r in det},
            }
            out[(herr, nivel)] = {"casos": por_caso, "legit": legit}
    return out


def avisos_normales(so, fuente):
    """Avisos de las 72 h con los MISMOS filtros que c3_legitimo.f_resumen: [(regla, evento, nivel)]."""
    t0, t1 = (C3L.ep(x) for x in VENTANA[fuente])
    inv = inventario(so)
    vistos, doble, out = set(), collections.defaultdict(list), []
    with open(os.path.join(C3, "legitimo", "avisos_%s.jsonl" % fuente), encoding="utf-8") as fh:
        for l in fh:
            a = json.loads(l)
            ir = inv.get(a["regla_id"])
            if not ir or (so == "windows" and ir["conjunto"] not in CW.CONJUNTOS):
                continue
            nv = C3L.NIVEL.get(a.get("nivel") or ir["nivel"], 0)
            if nv == 0:
                continue
            ta = a["System"]["TimeCreated"]["SystemTime"] if so == "windows" else float(a.get("_t") or 0)
            if not (t0 <= ta < t1):
                continue
            k = (a["regla_id"], a.get("_ref"), a.get("_categoria", ""))
            if k in vistos:
                continue
            vistos.add(k)
            if fuente.endswith("_ojo") and so == "linux" and a.get("_categoria") == "process_creation":
                previas = doble[(a["regla_id"], a.get("_pid"))]
                if any(abs(ta - x) < 2 for x in previas):
                    continue
                previas.append(ta)
            out.append((ir.get("origen") or a["regla_id"], a.get("_ref"), nv))
    return out


def eventos_evaluados(so, fuente):
    """Unidad legitima de las reglas externas: eventos distintos que las reglas pudieron leer en la ventana."""
    t0, t1 = (C3L.ep(x) for x in VENTANA[fuente])
    refs = set()
    with open(os.path.join(C3, "legitimo", "eventos_%s.jsonl" % fuente), encoding="utf-8") as fh:
        for l in fh:
            e = json.loads(l)
            t = e["System"]["TimeCreated"]["SystemTime"] if so == "windows" else float(e.get("_t") or 0)
            if t0 <= t < t1:
                refs.add(e.get("_ref"))
    return len(refs)


def datos_externas(so, casos):
    contados = [r for r in leer(os.path.join(C3, so, "avisos_contados.csv"))
                if r["variante"] == "principal" and r["tag"].split("_", 1)[1] == "iter1"]
    fa = {(r["fuente"], r["umbral"]): int(r["avisos"]) for r in leer(os.path.join(RE, "falsas_alarmas_c3.csv")) if r["conjunto"] == "TODOS"}
    det = {(r["plataforma"], r["hids"], r["umbral"]): int(r["casos_principal"])
           for r in leer(os.path.join(RE, "deteccion_c3.csv")) if r["conjunto"] == "TODOS"}
    umbral_txt = {3: "low+", 7: "medium+", 10: "high+"}
    out = {}
    for herr, fuente in FUENTE_ATAQUE[so].items():
        normal = FUENTE_NORMAL[so][herr]
        avisos = avisos_normales(so, normal)
        m = eventos_evaluados(so, normal)
        print("  %s %s: eventos evaluados %d, avisos en 72 h %d" % (so, herr, m, len(avisos)), flush=True)
        for nivel, _, ext in NIVELES:
            por_caso = {}
            for ata in casos:
                mios = [r for r in contados if r["fuente"] == fuente and r["tag"].split("_")[0] == ata and int(r["nivel"]) >= ext]
                reglas = {regla_norm(so, r["rule_id"]) for r in mios}
                por_caso[ata] = (len(mios), len(reglas), reglas)
            leg = [(r, u) for r, u, nv in avisos if nv >= ext]
            unidades = collections.defaultdict(set)
            for r, u in leg:
                unidades[r].add(u)
            legit = {
                "M": m, "fp": len({u for _, u in leg}), "alertas": len(leg), "correl": len(leg),
                "n_reglas": len(unidades), "por_regla": dict(collections.Counter(r for r, _ in leg)),
                "unidades_regla": dict(unidades), "correl_regla": {r: len(s) for r, s in unidades.items()},
            }
            if ext in umbral_txt:
                tp = sum(1 for v in por_caso.values() if v[2])
                exigir(tp == det[(so, fuente, umbral_txt[ext])], "casos externas %s %s %s: %d" % (so, herr, umbral_txt[ext], tp))
                exigir(len(leg) == fa.get((normal, umbral_txt[ext]), 0),
                       "falsas alarmas externas %s %s %s: %d frente a %d" % (so, herr, umbral_txt[ext], len(leg), fa.get((normal, umbral_txt[ext]), 0)))
            out[(herr, nivel)] = {"casos": por_caso, "legit": legit}
    return out


# ====================================================================== poda (T5)
def poda(d):
    """Las seis variantes de la metrica congelada sobre unos datos {casos, legit}."""
    casos, leg = d["casos"], d["legit"]
    por_caso = {a: v[2] for a, v in casos.items()}
    n = len(por_caso)
    ataque = set().union(*por_caso.values()) if por_caso else set()
    legitimo = set(leg["por_regla"])
    activos = ataque | legitimo

    def metricas(act):
        tp = sum(1 for s in por_caso.values() if s & act)
        a_tp = sum(len(s & act) for s in por_caso.values())
        vals = [leg["unidades_regla"][r] for r in act if r in leg["unidades_regla"]]
        if vals and isinstance(vals[0], set):
            fp = len(set().union(*vals))        # varias reglas pueden marcar el mismo evento
        else:
            fp = sum(vals)                      # Wazuh: un evento, una alerta
        a_fp = sum(leg["por_regla"].get(r, 0) for r in act)
        tpr = M.tpr(tp, n)
        return {"casos_tp": tp, "alertas_tp": a_tp, "a_fp": a_fp, "gm": M.gm(tpr, M.tnr(M.fpr(fp, leg["M"]))),
                "usab": M.usabilidad(a_fp, a_tp) if a_tp else None}

    variantes = {
        "No Pruning": M.reglas_pruning_no_pruning(activos),
        "Pruning 500": M.reglas_pruning_n(activos, leg["correl_regla"], 500),
        "Pruning 1000": M.reglas_pruning_n(activos, leg["correl_regla"], 1000),
        "Conservative": M.reglas_pruning_conservative(activos, legitimo, ataque),
        "Generalized Conservative": M.reglas_pruning_generalized(activos, legitimo),
    }
    variantes["Aggressive (G-Mean)"] = T5P._aggressive(variantes["Conservative"], sorted(legitimo & ataque), leg["por_regla"], metricas)[0]
    res = {}
    for nombre in M.PRUNING_VARIANTES:
        act = variantes[nombre]
        m = metricas(act)
        m["quitadas"] = sorted(activos - act, key=T5P._sort_rid)
        m["pct"] = m["casos_tp"] / n if n else 0
        res[nombre] = m
    return res


def comprobar_wazuh(so, datos):
    """Mis cifras de Wazuh deben ser las de T4 y T5 v4."""
    suf = "" if so == "linux" else "_windows"
    t4 = {r["metrica"]: r for r in leer(os.path.join(HOJAS, "T4_rendimiento%s_v4.csv" % suf))}
    t5 = {(r["variante"], r["config"], int(r["umbral"])): r for r in leer(os.path.join(HOJAS, "T5_pruning%s_v4.csv" % suf))}
    for herr, cfg in WAZUH.items():
        for nivel, _, _ in NIVELES:
            d = datos[(herr, nivel)]
            col = "wazuh_%s_N%d" % (cfg, nivel)
            tp = sum(1 for v in d["casos"].values() if v[2])
            a_tp = sum(v[0] for v in d["casos"].values())
            for metrica, valor in (("#Casos_TP", tp), ("#Alertas_TP", a_tp), ("#Unidades_FP", d["legit"]["fp"]),
                                   ("#Alertas_FP", d["legit"]["alertas"]), ("#Unidades_legitimas (M)", d["legit"]["M"])):
                exigir(int(float(t4[metrica][col])) == valor, "%s %s %s: %s frente a %s" % (so, col, metrica, valor, t4[metrica][col]))
            for var, m in poda(d).items():
                ref = t5[(var, cfg, nivel)]
                exigir(len(m["quitadas"]) == int(ref["#reglas_quitadas"]), "poda %s %s %s: reglas quitadas" % (so, col, var))
                exigir(int(ref["#Alertas_TP"]) == m["alertas_tp"] and int(ref["#Alertas_FP"]) == m["a_fp"], "poda %s %s %s: alertas" % (so, col, var))
                exigir(abs(float(ref["%Deteccion_casos"]) - 100 * m["pct"]) < 0.006, "poda %s %s %s: deteccion" % (so, col, var))
                if m["gm"] is not None and ref["GM"]:
                    exigir(abs(float(ref["GM"]) - m["gm"]) < 2e-6, "poda %s %s %s: GM" % (so, col, var))


# ====================================================================== estilo
CAB = PatternFill("solid", fgColor="12294A")
SUB = PatternFill("solid", fgColor="DDE7F3")
TOT = PatternFill("solid", fgColor="FFF2CC")
BLANCO = Font(bold=True, color="FFFFFF")
NEGRITA = Font(bold=True)
FINO = Side(style="thin", color="B7C3D6")
BORDE = Border(left=FINO, right=FINO, top=FINO, bottom=FINO)
CENTRO = Alignment(horizontal="center", vertical="center", wrap_text=True)


def cabecera(s, fila, col, texto, ancho=1, relleno=CAB, fuente=BLANCO):
    c = s.cell(fila, col, texto)
    if ancho > 1:
        s.merge_cells(start_row=fila, start_column=col, end_row=fila, end_column=col + ancho - 1)
    for k in range(col, col + ancho):
        x = s.cell(fila, k)
        x.fill, x.font, x.alignment, x.border = relleno, fuente, CENTRO, BORDE
    return c


def anchos(s, lista):
    for i, a in enumerate(lista, 1):
        s.column_dimensions[L(i)].width = a


def celda(s, f, c, v, fmt=None, negrita=False, relleno=None):
    x = s.cell(f, c, v)
    x.border = BORDE
    if fmt:
        x.number_format = fmt
    if negrita:
        x.font = NEGRITA
    if relleno:
        x.fill = relleno
    return x


def tabla_simple(s, filas, anchos_max=60):
    for i, fila in enumerate(filas, 1):
        for j, v in enumerate(fila, 1):
            x = celda(s, i, j, v)
            if i == 1:
                x.fill, x.font, x.alignment = CAB, BLANCO, CENTRO
    s.freeze_panes = "A2"
    for j in range(1, len(filas[0]) + 1):
        ancho = max(len(str(f[j - 1])) if j - 1 < len(f) and f[j - 1] is not None else 0 for f in filas[:200])
        s.column_dimensions[L(j)].width = max(9, min(anchos_max, ancho + 2))


def nombre_hoja(tipo, i):
    w, texto, _ = NIVELES[i]
    return "%s W>=%d, Ext>=%s" % (tipo, w, texto)


def titulo_herr(herr, nombre, i):
    w, texto, _ = NIVELES[i]
    return "%s [%s]" % (nombre, ("nivel >= %d" % w) if herr in WAZUH else ("regla >= %s" % texto))


# ====================================================================== hojas
def hoja_t3(wb, datos):
    s = wb.create_sheet("Tabla 3 (Legítimo)")
    filas = ("#Unidades legítimas (eventos)", "#Alertas", "#Alertas correlacionadas", "#rule.id distintos",
             "#Unidades_FP", "#Unidades_TN", "%Unidades_FP", "%Unidades_TN", "Falsas alarmas por hora (72 h)")
    pos = {}
    f = 1
    for i in range(len(NIVELES)):
        cabecera(s, f, 1, "Nivel: W>=%d, Ext>=%s" % NIVELES[i][:2], relleno=SUB, fuente=NEGRITA)
        for c, (h, nombre) in enumerate(HERRAMIENTAS, 2):
            cabecera(s, f, c, titulo_herr(h, nombre, i))
        for k, t in enumerate(filas, 1):
            celda(s, f + k, 1, t, negrita=True)
        for c, (h, _) in enumerate(HERRAMIENTAS, 2):
            g = datos[(h, NIVELES[i][0])]["legit"]
            col = L(c)
            celda(s, f + 1, c, g["M"], "#,##0")
            celda(s, f + 2, c, g["alertas"], "#,##0")
            celda(s, f + 3, c, g["correl"], "#,##0")
            celda(s, f + 4, c, g["n_reglas"])
            celda(s, f + 5, c, g["fp"], "#,##0")
            celda(s, f + 6, c, "=%s%d-%s%d" % (col, f + 1, col, f + 5), "#,##0")
            celda(s, f + 7, c, "=%s%d/%s%d" % (col, f + 5, col, f + 1), "0.0000%")
            celda(s, f + 8, c, "=1-%s%d" % (col, f + 7), "0.0000%")
            celda(s, f + 9, c, "=%s%d/72" % (col, f + 2), "0.00")
            pos[(h, i)] = {"M": "%s%d" % (col, f + 1), "alertas": "%s%d" % (col, f + 2), "correl": "%s%d" % (col, f + 3),
                           "fp": "%s%d" % (col, f + 5), "tn": "%s%d" % (col, f + 6)}
        f += len(filas) + 2
    celda(s, f, 1, "La unidad legítima es el evento PROPIO de cada herramienta (Wazuh C0/C1: evento decodificado; reglas externas: evento que las "
                   "reglas pueden leer). Los porcentajes no se comparan en crudo entre herramientas: para eso, las falsas alarmas por hora.")
    s.cell(f, 1).border = Border()
    anchos(s, [34] + [30] * len(HERRAMIENTAS))
    s.freeze_panes = "B2"
    return pos


def hoja_t2(wb, i, casos, datos):
    s = wb.create_sheet(nombre_hoja("T2 (At)", i))
    nivel = NIVELES[i][0]
    tecnicas = collections.OrderedDict()
    for ata, r in sorted(casos.items(), key=lambda x: (x[1]["_tec"], x[0])):
        tecnicas.setdefault(r["_tec"], []).append(ata)
    fijas = ("Nº", "Technique", "Description", "#Casos")
    sub = ("#Alerts", "#Correlated Alerts", "#rule.id", "#Casos detectados", "%Detection_casos")
    for c, t in enumerate(fijas, 1):
        cabecera(s, 1, c, t)
        s.merge_cells(start_row=1, start_column=c, end_row=2, end_column=c)
    for k, (h, nombre) in enumerate(HERRAMIENTAS):
        c0 = 5 + 5 * k
        cabecera(s, 1, c0, titulo_herr(h, nombre, i), ancho=5)
        for j, t in enumerate(sub):
            cabecera(s, 2, c0 + j, t, relleno=SUB, fuente=NEGRITA)
    ini = 3
    for n, (tec, atas) in enumerate(tecnicas.items(), 1):
        f = ini + n - 1
        celda(s, f, 1, n)
        celda(s, f, 2, tec)
        celda(s, f, 3, CORPUS.get(tec, {}).get("nombre", ""))
        celda(s, f, 4, len(atas))
        for k, (h, _) in enumerate(HERRAMIENTAS):
            c0 = 5 + 5 * k
            por = datos[(h, nivel)]["casos"]
            celda(s, f, c0, sum(por[a][0] for a in atas), "#,##0")
            celda(s, f, c0 + 1, sum(por[a][1] for a in atas), "#,##0")
            celda(s, f, c0 + 2, len(set().union(*(por[a][2] for a in atas))))
            celda(s, f, c0 + 3, sum(1 for a in atas if por[a][2]))
            celda(s, f, c0 + 4, "=%s%d/$D%d" % (L(c0 + 3), f, f), "0.00%")
    fin = ini + len(tecnicas) - 1
    t = fin + 1
    celda(s, t, 1, "TOTAL", negrita=True, relleno=TOT)
    celda(s, t, 2, "%d técnicas" % len(tecnicas), negrita=True, relleno=TOT)
    celda(s, t, 3, "", relleno=TOT)
    celda(s, t, 4, "=SUM(D%d:D%d)" % (ini, fin), negrita=True, relleno=TOT)
    pos = {"casos": "D%d" % t}
    for k, (h, _) in enumerate(HERRAMIENTAS):
        c0 = 5 + 5 * k
        for j in (0, 1, 3):
            celda(s, t, c0 + j, "=SUM(%s%d:%s%d)" % (L(c0 + j), ini, L(c0 + j), fin), "#,##0", True, TOT)
        celda(s, t, c0 + 2, len(set().union(*(v[2] for v in datos[(h, nivel)]["casos"].values()))), negrita=True, relleno=TOT)
        celda(s, t, c0 + 4, "=%s%d/$D%d" % (L(c0 + 3), t, t), "0.00%", True, TOT)
        pos[h] = {"alertas": "%s%d" % (L(c0), t), "correl": "%s%d" % (L(c0 + 1), t), "tp": "%s%d" % (L(c0 + 3), t)}
    anchos(s, [8, 12, 46, 8] + [13] * 25)
    s.freeze_panes = "E3"
    return pos


def hoja_t4(wb, i, pos2, pos3):
    s = wb.create_sheet(nombre_hoja("T4 (Rend)", i))
    t2, t3 = "'%s'" % nombre_hoja("T2 (At)", i), "'Tabla 3 (Legítimo)'"
    filas = ("#Casos (#Attack flows)", "#Unidades legítimas (#Clear flows)", "#Total", "#Casos TP (#pcaps TP)", "#Casos FN (#pcaps FN)",
             "#Alerts TP", "#Correlated Alerts TP", "#Unidades FP (#Flows FP)", "#Unidades TN (#Flows TN)", "#Alerts FP",
             "#Correlated Alerts FP", "TPR (Recall)", "FPR", "GM", "Operational Usability", "Operational Usability (correlated alerts)",
             "TNR", "Precision", "F1-Score", "Falsas alarmas por hora (72 h)")
    cabecera(s, 1, 1, "Nivel: W>=%d, Ext>=%s" % NIVELES[i][:2], relleno=SUB, fuente=NEGRITA)
    cabecera(s, 2, 1, "Metric")
    for k, t in enumerate(filas):
        celda(s, 3 + k, 1, t, negrita=True)
    for c, (h, nombre) in enumerate(HERRAMIENTAS, 2):
        cabecera(s, 1, c, titulo_herr(h, nombre, i))
        cabecera(s, 2, c, "Valor")
        x = L(c)
        p2, p3 = pos2[h], pos3[(h, i)]
        formulas = (
            ("=%s!%s" % (t2, pos2["casos"]), "#,##0"), ("=%s!%s" % (t3, p3["M"]), "#,##0"), ("=%s3+%s4" % (x, x), "#,##0"),
            ("=%s!%s" % (t2, p2["tp"]), "#,##0"), ("=%s3-%s6" % (x, x), "#,##0"), ("=%s!%s" % (t2, p2["alertas"]), "#,##0"),
            ("=%s!%s" % (t2, p2["correl"]), "#,##0"), ("=%s!%s" % (t3, p3["fp"]), "#,##0"), ("=%s!%s" % (t3, p3["tn"]), "#,##0"),
            ("=%s!%s" % (t3, p3["alertas"]), "#,##0"), ("=%s!%s" % (t3, p3["correl"]), "#,##0"),
            ("=%s6/%s3" % (x, x), "0.000000"), ("=%s10/%s4" % (x, x), "0.000000"), ("=SQRT(%s14*(1-%s15))" % (x, x), "0.000000"),
            ('=IF(%s8=0,"N/A",%s12/%s8)' % (x, x, x), "0.0000"), ('=IF(%s9=0,"N/A",%s13/%s9)' % (x, x, x), "0.0000"),
            ("=1-%s15" % x, "0.000000"), ("=IF(%s8+%s12=0,0,%s8/(%s8+%s12))" % (x, x, x, x, x), "0.000000"),
            ("=IF(%s20+%s14=0,0,2*%s20*%s14/(%s20+%s14))" % (x, x, x, x, x, x), "0.000000"), ("=%s12/72" % x, "0.00"))
        for k, (f, fmt) in enumerate(formulas):
            celda(s, 3 + k, c, f, fmt)
    notas = ("Fórmulas (las de la plantilla):", "TPR = casos detectados / casos        FPR = unidades legítimas con alerta / unidades legítimas",
             "GM = raíz(TPR × (1 − FPR))        Precision = alertas TP / (alertas TP + alertas FP)        F1 = 2·P·R / (P + R)",
             "Operational Usability = alertas FP / alertas TP (N/A si no hay ninguna detección)",
             "Velociraptor no genera alertas propias: solo aparece con reglas externas. La FPR no se compara en crudo entre herramientas.")
    for k, t in enumerate(notas):
        s.cell(25 + k, 1, t).font = NEGRITA if k == 0 else Font()
    anchos(s, [40] + [30] * len(HERRAMIENTAS))
    s.freeze_panes = "B3"


def hoja_t5(wb, so, i, podas):
    s = wb.create_sheet(nombre_hoja("T5 (Pru)", i))
    titulos = {"No Pruning": "No Pruning", "Pruning 500": "Pruning 500 (sin reglas con más de 500 alertas FP)",
               "Pruning 1000": "Pruning 1000 (sin reglas con más de 1000 alertas FP)",
               "Conservative": "Conservative (sin reglas FP que nunca son TP)",
               "Generalized Conservative": "Generalized Conservative (sin ninguna regla FP)",
               "Aggressive (G-Mean)": "Aggressive (además, quita reglas mixtas si el GM mejora)"}
    s.cell(1, 1, "Mejora del Rendimiento (Pruning)").font = Font(bold=True, size=13)
    cabecera(s, 2, 1, "Metric")
    for c, (h, nombre) in enumerate(HERRAMIENTAS, 2):
        cabecera(s, 2, c, titulo_herr(h, nombre, i))
    filas = (("GM", "gm", "0.000000"), ("Reglas quitadas", "lista", None), ("#Reglas quitadas", "n", None),
             ("%Detection/caso", "pct", "0.00%"), ("#Correlated Alerts", "total", "#,##0"), ("#Correlated Alerts TP", "alertas_tp", "#,##0"),
             ("#Correlated Alerts FP", "a_fp", "#,##0"), ("Operational Usability (correlated alerts)", "usab", "0.0000"))
    f = 3
    for var in M.PRUNING_VARIANTES:
        cabecera(s, f, 1, titulos[var], ancho=1 + len(HERRAMIENTAS), relleno=SUB, fuente=NEGRITA)
        f += 1
        for texto, clave, fmt in filas:
            if var == "No Pruning" and clave in ("lista", "n"):
                continue
            celda(s, f, 1, texto, negrita=True)
            for c, (h, _) in enumerate(HERRAMIENTAS, 2):
                m = podas[(h, NIVELES[i][0])][var]
                if clave == "lista":
                    v = "; ".join(nombre_regla(so, h, x) for x in m["quitadas"]) or "—"
                    v = v if len(v) < 400 else v[:397] + "…"
                elif clave == "n":
                    v = len(m["quitadas"])
                elif clave == "total":
                    v = m["alertas_tp"] + m["a_fp"]
                else:
                    v = m[clave]
                    v = "N/A" if v is None else v
                x = celda(s, f, c, v, fmt)
                if clave == "lista":
                    x.alignment = Alignment(wrap_text=True, vertical="top")
            f += 1
    anchos(s, [44] + [30] * len(HERRAMIENTAS))
    s.freeze_panes = "B3"


def hoja_imple(wb, casos, datos):
    s = wb.create_sheet("Tabla 2 - Ataques detec (Imple)")
    fijas = ("Nº", "Technique", "Caso (equivale al pcap)", "Ataque")
    for c, t in enumerate(fijas, 1):
        cabecera(s, 1, c, t)
        s.merge_cells(start_row=1, start_column=c, end_row=2, end_column=c)
    sub = ("#Alerts", "#Correlated Alerts", "#rule.id", "Detection")
    for k, (h, nombre) in enumerate(HERRAMIENTAS):
        c0 = 5 + 4 * k
        cabecera(s, 1, c0, titulo_herr(h, nombre, 0), ancho=4)
        for j, t in enumerate(sub):
            cabecera(s, 2, c0 + j, t, relleno=SUB, fuente=NEGRITA)
    f = 3
    for ata, r in sorted(casos.items()):
        for c, v in enumerate((f - 2, r["_sub"], ata, r["_titulo"]), 1):
            celda(s, f, c, v)
        for k, (h, _) in enumerate(HERRAMIENTAS):
            a, corr, reglas = datos[(h, 0)]["casos"][ata]
            for j, v in enumerate((a, corr, len(reglas), 1 if reglas else 0)):
                celda(s, f, 5 + 4 * k + j, v)
        f += 1
    celda(s, f, 1, "TOTAL", negrita=True, relleno=TOT)
    for c in (2, 3, 4):
        celda(s, f, c, "", relleno=TOT)
    for k in range(len(HERRAMIENTAS)):
        for j in (0, 1, 3):
            c = 5 + 4 * k + j
            celda(s, f, c, "=SUM(%s3:%s%d)" % (L(c), L(c), f - 1), "#,##0", True, TOT)
        celda(s, f, 7 + 4 * k, "", relleno=TOT)
    anchos(s, [5, 12, 12, 60] + [12] * 20)
    s.freeze_panes = "E3"


def hoja_ataques(wb, so, casos, datos, t1):
    s = wb.create_sheet("(A) Ataques")
    bloques = (("Técnica MITRE", 7), ("Características del ataque", 6), ("Documentación y validez", 3))
    c = 1
    for texto, n in bloques:
        cabecera(s, 1, c, texto, ancho=n)
        c += n
    for h, nombre in HERRAMIENTAS:
        cabecera(s, 1, c, titulo_herr(h, nombre, 0), ancho=2)
        c += 2
    sub = ["TÁCTICA", "OTRAS TÁCTICAS", "ID TÁCTICA", "TÉCNICA", "ID TÉCNICA", "SUBTÉCNICA", "ID SUBTÉCNICA", "ID CASO", "ATAQUE",
           "SISTEMA", "HERRAMIENTA", "ORIGEN", "DURACIÓN (s)", "FICHA (documentación)", "EJECUTADO Y COMPROBADO", "ANÁLISIS MANUAL (cómo se verificó)"]
    sub += ["Reglas que avisaron (nº de alertas)", "Detection"] * len(HERRAMIENTAS)
    for c, t in enumerate(sub, 1):
        cabecera(s, 2, c, t, relleno=SUB, fuente=NEGRITA)
    ids_tac = {"Collection": "TA0009", "Exfiltration": "TA0010", "Impact": "TA0040", "Credential Access": "TA0006"}
    otras = {}
    for r in t1:
        otras[r.get("id_subtecnica") or r["id_tecnica"]] = r.get("otras_tacticas", "")
    origen = {"propio": "Propio", "ART_adaptado": "Atomic Red Team adaptado", "ART_tal_cual": "Atomic Red Team tal cual"}
    f = 3
    for ata, r in sorted(casos.items()):
        sub_id, tec = r["_sub"], r["_tec"]
        es_sub = "." in sub_id
        fila = [r["_tactica"], otras.get(sub_id, "") or "—", ids_tac.get(r["_tactica"], ""), CORPUS.get(tec, {}).get("nombre", ""), tec,
                CORPUS.get(sub_id, {}).get("nombre", "") if es_sub else "—", sub_id if es_sub else "—", ata, r["_titulo"], NOMBRE_SO[so],
                r["herramienta"], origen.get(r["_origen"], r["_origen"]), int(float(r["duracion_s"])), r["_ficha"], "Sí (%s)" % PARCIALES[ata] if ata in PARCIALES else "Sí",
                r["analisis_manual"]]
        for h, _ in HERRAMIENTAS:
            a, _corr, reglas = datos[(h, 0)]["casos"][ata]
            txt = "; ".join(nombre_regla(so, h, x) for x in sorted(reglas, key=T5P._sort_rid)) if reglas else "—"
            fila += [("%s (%d alertas)" % (txt, a)) if reglas else "—", 1 if reglas else 0]
        for c, v in enumerate(fila, 1):
            celda(s, f, c, v)
        f += 1
    anchos(s, [14, 14, 10, 30, 10, 28, 12, 9, 55, 9, 30, 22, 14, 45, 18, 45] + [34, 10] * len(HERRAMIENTAS))
    s.freeze_panes = "J3"


def hoja_legitimo(wb, so, datos):
    s = wb.create_sheet("(B) Legitimo")
    fijas = ("Dataset", "Tipo de actividad", "Fechas (2026)", "Duración (h)", "#Acciones GHOSTS", "Tamaño guardado (MB/h)", "#Unidades legítimas")
    for c, t in enumerate(fijas, 1):
        cabecera(s, 1, c, t)
        s.merge_cells(start_row=1, start_column=c, end_row=2, end_column=c)
    sub = ("#Alertas", "#Alertas / rule.id (las 10 mayores)", "#rule.id", "#Unidades con alerta")
    for k, (h, nombre) in enumerate(HERRAMIENTAS):
        c0 = 8 + 4 * k
        cabecera(s, 1, c0, titulo_herr(h, nombre, 0), ancho=4)
        for j, t in enumerate(sub):
            cabecera(s, 2, c0 + j, t, relleno=SUB, fuente=NEGRITA)
    fechas = {("linux", "w"): ("2 al 5 de noviembre", 504), ("windows", "w"): ("17 al 20 de noviembre", 502),
              ("linux", "v"): ("25 al 28 de noviembre", 504), ("windows", "v"): ("7 al 10 de diciembre", 502)}
    coste = {(r["sistema"], r["hids"], r["que"]): float(r["MB_por_hora"]) for r in leer(os.path.join(AF, "coste.csv"))}
    mb = {"w": [v for (a, b, q), v in coste.items() if a == so and b == "wazuh"][0],
          "v": [v for (a, b, q), v in coste.items() if a == so and b == "velociraptor" and "sensor" in q][0]}
    for f, (letra, hids, herrs) in enumerate((("w", "Wazuh", ("wz_c0", "wz_c1", "wz_ext")), ("v", "Velociraptor", ("vr_ext", "vr_sen"))), 3):
        fecha, acciones = fechas[(so, letra)]
        propia = datos[(herrs[0], 0)]["legit"]["M"] if letra == "v" else datos[("wz_c1", 0)]["legit"]["M"]
        for c, v in enumerate(("Ventana de %s en %s" % (hids, NOMBRE_SO[so]), "Legítima: usuario simulado con GHOSTS", fecha, 72, acciones,
                               mb[letra], propia), 1):
            celda(s, f, c, v)
        for k, (h, _) in enumerate(HERRAMIENTAS):
            c0 = 8 + 4 * k
            if h not in herrs:
                for j in range(4):
                    celda(s, f, c0 + j, "—")
                continue
            g = datos[(h, 0)]["legit"]
            mayores = sorted(g["por_regla"].items(), key=lambda x: (-x[1], str(x[0])))[:10]
            for j, v in enumerate((g["alertas"], "; ".join("%s (%d)" % (nombre_regla(so, h, r), n) for r, n in mayores), g["n_reglas"], g["fp"])):
                celda(s, f, c0 + j, v)
    anchos(s, [34, 38, 24, 12, 16, 16, 18] + [12, 60, 10, 16] * len(HERRAMIENTAS))
    s.freeze_panes = "B3"


def hoja_reglas(wb, so):
    s = wb.create_sheet("RuleSets")
    cab = ["Paquete de reglas", "Descripción", "Nº de reglas", "Versión", "Fecha"] + [n for _, n in HERRAMIENTAS]
    inv = inventario(so)
    n = collections.Counter(r["conjunto"] for r in inv.values())
    si, no = "✔", "—"
    filas = [cab,
             ["RS1 · reglas base de Wazuh", "Reglas que trae Wazuh (todo menos auditd)", 4471, "Wazuh 4.14.7", "2026-09", si, si, no, no, no],
             ["RS2 · reglas de auditd de Wazuh", "Reglas que trae Wazuh para la auditoría de Linux" + ("" if so == "linux" else " (no actúan en Windows: C1 = C0)"),
              44, "Wazuh 4.14.7", "2026-09", no, si, no, no, no],
             ["RS3 · reglas propias", "No se escribieron reglas propias (decisión del autor)", 0, "—", "—", no, no, no, no, no],
             ["SigmaHQ core", "Reglas públicas principales de Sigma" + (" (5 de ellas, de conexiones de red, solo con los sensores propios)" if so == "linux" else ""), n["S1_sigma_core"], "commit ddf1d4f", "2026-11-28", no, no, si, si, si],
             ["SigmaHQ threat hunting", "Reglas públicas de búsqueda de sospechas", n["S2_sigma_threat_hunting"], "commit ddf1d4f", "2026-11-28",
              no, no, si, si, si]]
    if so == "windows":
        filas.append(["Hayabusa", "Reglas propias del proyecto Hayabusa", n["S3_hayabusa"], "commit c12b721", "2026-12-02", no, no, si, si, si])
    filas += [["Telemetría (no son reglas de aviso)", "Linux: 5 reglas de recogida de auditd" if so == "linux" else
               "Sysmon con la configuración de SwiftOnSecurity", "—", "—", "—", "con RS2" if so == "linux" else si, si, si, si, si],
              ["Sensores propios de Velociraptor", "EBPF" if so == "linux" else "ETW (ficheros, red y DNS)", "—", "Velociraptor 0.77.3", "—",
               no, no, no, no, si]]
    tabla_simple(s, filas)


def leeme(wb, so):
    s = wb.create_sheet("Leeme", 0)
    lineas = [
        "Tablas 2, 3, 4 y 5 · %s" % NOMBRE_SO[so],
        "Misma estructura que la plantilla de los trabajos de red, adaptada a HIDS: pcap = caso de ataque; flujo = evento; SID = rule.id.",
        "",
        "RuleSets: qué reglas usa cada columna.",
        "Tabla 3 (Legítimo): falsas alarmas en 72 h de actividad normal.",
        "T2 (At): detección por técnica.   T4 (Rend): métricas.   T5 (Pru): poda.   Una de cada una por nivel de gravedad.",
        "Tabla 2 - Ataques detec (Imple): detección caso a caso.",
        "(A) Ataques y (B) Legitimo: descripción de los datos.   Techniques, Requisitos y Leyenda.",
        "",
        "Niveles emparejados: Wazuh puntúa con números y las reglas externas con palabras (no son equivalentes).",
        "Columnas de reglas externas: reglas SigmaHQ%s aplicadas después, con un mismo programa, a lo que guardó cada herramienta." % (
            " y Hayabusa" if so == "windows" else ""),
        "En las reglas externas cuenta la primera ejecución de cada ataque.",
    ]
    for i, t in enumerate(lineas, 1):
        s.cell(i, 1, t).font = Font(bold=True, size=14) if i == 1 else Font()
    s.column_dimensions["A"].width = 120


def anexos(wb, casos):
    s = wb.create_sheet("Techniques")
    filas = [["Technique", "Name", "Tactic", "#Casos", "Casos"]]
    tec = collections.OrderedDict()
    for ata, r in sorted(casos.items(), key=lambda x: (x[1]["_sub"], x[0])):
        tec.setdefault(r["_sub"], []).append(ata)
    for t, atas in tec.items():
        filas.append([t, CORPUS.get(t, {}).get("nombre", ""), casos[atas[0]]["_tactica"], len(atas), " ".join(atas)])
    tabla_simple(s, filas)
    for nombre, ruta in (("Requisitos", os.path.join(AF, "requisitos_estudio_v2.csv")), ("Leyenda", os.path.join(HOJAS, "leyenda.csv"))):
        with open(ruta, encoding="utf-8-sig", newline="") as f:
            filas = list(csv.reader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))
        if nombre == "Leyenda":
            filas = [[re.sub(r"^R\d §[\d.]+$", "—", c) for c in f] for f in filas]
        tabla_simple(wb.create_sheet(nombre), [[llano(c) for c in f] for f in filas])


# ====================================================================== Tabla 1
def tabla1(destino):
    t1 = leer(os.path.join(HOJAS, "T1_clasificacion.csv"))
    with open(os.path.join(HOJAS, "T1_clasificacion.csv"), encoding="utf-8-sig", newline="") as f:
        crudo = list(csv.reader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))
    detalle = con_windows(crudo)
    cab = detalle[0]
    i_est_l, i_est_w = cab.index("estado_Linux"), cab.index("estado_Windows")
    i_tec, i_sub, i_tac = cab.index("id_tecnica"), cab.index("id_subtecnica"), cab.index("tactica")
    clave = lambda f: (f[i_sub] if f[i_sub] not in ("", "—") else f[i_tec])
    tacticas = []
    for r in CORPUS.values():
        for t in r["tacticas"].split(";"):
            if t and t not in tacticas:
                tacticas.append(t)
    orden = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth",
             "Defense Impairment", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection",
             "Command and Control", "Exfiltration", "Impact"]
    tacticas.sort(key=lambda t: orden.index(t) if t in orden else 99)
    wb = Workbook()
    s = wb.active
    s.title = "Tabla 1"
    columnas = ["No.", "Tactic", "#Techniques", "#Host Techniques", "#No detectables desde el equipo", "#Subtechniques", "#Host Subtechniques",
                "#No detectables desde el equipo (sub)", "#P1 del estudio", "#P1 con ataque en Linux", "#P1 con ataque en Windows"]
    for c, t in enumerate(columnas, 1):
        cabecera(s, 1, c, t)
    usadas = {so: {r["tecnica"] for r in leer(os.path.join(AF, "origen_ataques.csv")) if r["sistema"] == so} for so in SISTEMAS}
    i_plat = cab.index("plataformas")
    for f in detalle[1:]:
        if "Linux" not in f[i_plat] and clave(f) not in usadas["linux"]:
            f[i_est_l] = "no aplica (técnica sin Linux)"
    for n, tac in enumerate(tacticas, 1):
        mias = [r for r in CORPUS.values() if tac in r["tacticas"].split(";")]
        tec = [r for r in mias if r["es_subtecnica"] == "no"]
        sub = [r for r in mias if r["es_subtecnica"] != "no"]
        host = lambda rs: sum(1 for r in rs if r["host_eligible"] == "YES")
        red = lambda rs: sum(1 for r in rs if r["host_eligible"] != "YES")
        p1 = [f for f in detalle[1:] if f[i_tac] == tac]
        fila = [n, tac, len(tec), host(tec), red(tec), len(sub), host(sub), red(sub), len(p1) or "—",
                sum(1 for f in p1 if clave(f) in usadas["linux"]) if p1 else "—",
                sum(1 for f in p1 if clave(f) in usadas["windows"]) if p1 else "—"]
        for c, v in enumerate(fila, 1):
            celda(s, n + 1, c, v)
    fin = len(tacticas) + 1
    celda(s, fin + 1, 2, "TOTAL (con repetición entre tácticas)", negrita=True, relleno=TOT)
    for c in range(3, 12):
        celda(s, fin + 1, c, "=SUM(%s2:%s%d)" % (L(c), L(c), fin), negrita=True, relleno=TOT)
    unicos = list(CORPUS.values())
    celda(s, fin + 2, 2, "TOTAL sin repetición", negrita=True, relleno=TOT)
    t_u = [r for r in unicos if r["es_subtecnica"] == "no"]
    s_u = [r for r in unicos if r["es_subtecnica"] != "no"]
    for c, v in enumerate((len(t_u), sum(r["host_eligible"] == "YES" for r in t_u), sum(r["host_eligible"] != "YES" for r in t_u),
                           len(s_u), sum(r["host_eligible"] == "YES" for r in s_u), sum(r["host_eligible"] != "YES" for r in s_u),
                           len(detalle) - 1, sum(1 for f in detalle[1:] if clave(f) in usadas["linux"]),
                           sum(1 for f in detalle[1:] if clave(f) in usadas["windows"])), 3):
        celda(s, fin + 2, c, v, negrita=True, relleno=TOT)
    s.cell(fin + 4, 1, "MITRE ATT&CK Enterprise v19.1. «Host» = detectable desde el propio equipo. P1 = Collection, Exfiltration e Impact "
                       "(alcance del trabajo); «con ataque» = ejecutada y medida en ese sistema.")
    anchos(s, [5, 36, 13, 16, 22, 15, 20, 24, 16, 22, 24])
    s.freeze_panes = "C2"
    tabla_simple(wb.create_sheet("P1 (detalle)"), [[llano(c) for c in f] for f in detalle], 45)
    cols = ["tecnica_id", "nombre", "es_subtecnica", "tacticas", "plataformas", "data_components", "dc_host", "dc_red", "host_eligible", "priority"]
    tabla_simple(wb.create_sheet("Techniques"), [cols] + [[r.get(c, "") for c in cols] for r in CORPUS.values()], 50)
    apaisado(wb)
    wb.save(destino)
    for so in SISTEMAS:
        print("  P1 con ataque en %s: %d" % (so, sum(1 for f in detalle[1:] if clave(f) in usadas[so])))
    return len(t_u) + len(s_u), sum(r["host_eligible"] == "YES" for r in unicos), len(detalle) - 1


def apaisado(wb):
    """Cada hoja se imprime apaisada y ajustada al ancho de la pagina."""
    for s in wb.worksheets:
        s.page_setup.orientation = "landscape"
        s.page_setup.paperSize = s.PAPERSIZE_A4
        s.sheet_properties.pageSetUpPr.fitToPage = True
        s.page_setup.fitToWidth, s.page_setup.fitToHeight = 1, 0
        s.print_options.horizontalCentered = True
        s.page_margins.left = s.page_margins.right = 0.3


# ====================================================================== principal
def main():
    os.makedirs(SALIDA, exist_ok=True)
    os.makedirs(DATOS, exist_ok=True)
    resumen = [["sistema", "herramienta", "nivel_wazuh", "nivel_externas", "casos", "casos_TP", "alertas_TP", "unidades_M", "unidades_FP",
                "alertas_FP", "TPR", "FPR", "GM", "Precision", "F1", "Usabilidad", "FP_por_hora"]]
    podas_csv = [["sistema", "herramienta", "nivel_wazuh", "variante", "GM", "pct_deteccion", "reglas_quitadas", "alertas_TP", "alertas_FP",
                  "Usabilidad"]]
    t1_filas = leer(os.path.join(HOJAS, "T1_clasificacion.csv"))
    for so in SISTEMAS:
        casos, t2 = casos_de(so)
        print(so, "casos:", len(casos), flush=True)
        datos = datos_wazuh(so, casos, t2)
        comprobar_wazuh(so, datos)
        print("  Wazuh: igual que T4 y T5 v4", flush=True)
        datos.update(datos_externas(so, casos))
        print("  reglas externas: casos y falsas alarmas iguales que el bloque reglas-externas", flush=True)
        podas = {k: poda(d) for k, d in datos.items()}

        wb = Workbook()
        wb.remove(wb.active)
        hoja_reglas(wb, so)
        pos3 = hoja_t3(wb, datos)
        for i in range(len(NIVELES)):
            pos2 = hoja_t2(wb, i, casos, datos)
            hoja_t4(wb, i, pos2, pos3)
            hoja_t5(wb, so, i, podas)
        hoja_imple(wb, casos, datos)
        hoja_ataques(wb, so, casos, datos, t1_filas)
        hoja_legitimo(wb, so, datos)
        anexos(wb, casos)
        leeme(wb, so)
        apaisado(wb)
        wb.save(os.path.join(SALIDA, "Tablas 2, 3, 4, 5 - %s.xlsx" % NOMBRE_SO[so]))

        for h, nombre in HERRAMIENTAS:
            for i, (w, texto, _) in enumerate(NIVELES):
                d = datos[(h, w)]
                n = len(d["casos"])
                tp = sum(1 for v in d["casos"].values() if v[2])
                a_tp = sum(v[0] for v in d["casos"].values())
                g = d["legit"]
                tpr, fpr = M.tpr(tp, n), M.fpr(g["fp"], g["M"])
                p = M.precision(a_tp, g["alertas"])
                resumen.append([so, nombre, w, texto, n, tp, a_tp, g["M"], g["fp"], g["alertas"], round(tpr, 6), round(fpr, 6),
                                round(M.gm(tpr, M.tnr(fpr)), 6), round(p, 6), round(M.f1(p, tpr), 6),
                                round(M.usabilidad(g["alertas"], a_tp), 4) if a_tp else "N/A", round(g["alertas"] / 72, 3)])
                for var, m in podas[(h, w)].items():
                    podas_csv.append([so, nombre, w, var, "" if m["gm"] is None else round(m["gm"], 6), round(m["pct"], 6), len(m["quitadas"]),
                                      m["alertas_tp"], m["a_fp"], "N/A" if m["usab"] is None else round(m["usab"], 4)])
    for nombre, filas in (("t4_todas_las_herramientas.csv", resumen), ("t5_todas_las_herramientas.csv", podas_csv)):
        with open(os.path.join(DATOS, nombre), "w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows(filas)
    total, host, p1 = tabla1(os.path.join(SALIDA, "Tabla 1 - Matriz MITRE Enterprise v19 (HIDS).xlsx"))
    print("Tabla 1: %d tecnicas y subtecnicas, %d detectables desde el equipo, %d de P1" % (total, host, p1))
    print("hecho ->", SALIDA)


if __name__ == "__main__":
    main()
