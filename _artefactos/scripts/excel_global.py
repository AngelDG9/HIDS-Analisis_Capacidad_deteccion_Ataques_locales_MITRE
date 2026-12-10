#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""excel_global.py - UN Excel con la forma de la plantilla del profesor (RuleSets, T3, T2/T4/T5 por nivel, (A), (B)).

Linux y Windows dentro de cada hoja; doce conjuntos de reglas (RS1-RS12) lado a lado, como su Snort/FG/PA.
Wazuh: tablas vigentes T2-T5 v4 y los registros de las 72 h. Reglas externas: avisos guardados por el bloque
`reglas-externas` (en Linux, los de c3_sin_dobles.py). Formulas y poda: la metrica congelada.
SE PARA si no reproduce las cifras ya validadas.

Salidas: Estudio-Comparativo/Resultados_TFG_HIDS.xlsx (y la Tabla 1) y _fases/tablas-profesor/datos/*.csv
Uso (raiz del repo): python _artefactos/scripts/c3_sin_dobles.py ; python _artefactos/scripts/excel_global.py
Necesita openpyxl y pyyaml. Tarda unos minutos.
"""
import collections
import csv
import glob
import gzip
import json
import os
import re
import subprocess
import sys

from openpyxl import Workbook, load_workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter as L

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
import c3_legitimo as C3L          # noqa: E402
import c3_linux as CLX             # noqa: E402
import c3_windows as CW            # noqa: E402
import metrica_hids as M           # noqa: E402
import tabla5_pruning as T5P       # noqa: E402


# nombres internos -> nombres que se entienden, solo en lo que se presenta (los datos de origen no cambian)
LLANO = (("con su ojo propio", "con sus sensores propios"), ("con el ojo propio de Velociraptor", "con los sensores propios de Velociraptor"),
         ("c3_vr_ojo_propio_", "c3_vr_sensor_propio_"), ("c3_vr_ojo_", "c3_vr_sensor_propio_"), ("vr_ojo_propio", "vr_sensor_propio"),
         ("vr_windows_ojo", "vr_windows_con_sensor_propio"), ("vr_linux_ojo", "vr_linux_con_sensor_propio"), ("ojo propio", "sensor propio"),
         ("en virgen", "de fábrica"), ("VIRGEN", "DE FÁBRICA"), ("Virgen", "De fábrica"), ("virgen", "de fábrica"))


def llano(texto):
    for a, b in LLANO:
        texto = texto.replace(a, b)
    return texto


def con_windows(filas):
    """T1 solo marca la cobertura de Linux: se le añaden dos columnas con la de Windows (no se toca el original)."""
    with open(os.path.join(AF, "cobertura_p1_windows.csv"), encoding="utf-8-sig", newline="") as f:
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

REPO = os.path.dirname(os.path.dirname(AQUI))
HOJAS = os.path.join(REPO, "Hojas")
RE = os.path.join(REPO, "_fases", "reglas-externas", "datos")
AF = os.path.join(REPO, "_fases", "analisis-final", "datos")
C3 = r"D:\TFG-VMs\c3"
C3_CONTADOS = {so: r"D:\TFG-VMs\c3_sin_dobles\%s\avisos_contados.csv" % so for so in ("linux", "windows")}
REGLAS_COPIADAS = r"D:\TFG-VMs\TFG_HIDS_Angel_Donet_Granado\3_Configuracion\Wazuh\servidor\ruleset\rules"
SALIDA = os.path.join(REPO, "Estudio-Comparativo")
DATOS = os.path.join(REPO, "_fases", "tablas-profesor", "datos")
LIBRO = "Resultados_TFG_HIDS.xlsx"
TABLA1 = "Tabla 1 - Matriz MITRE Enterprise v19 (HIDS).xlsx"
SOFFICE = r"C:\Program Files\LibreOffice\program\soffice.exe"

SISTEMAS = ("linux", "windows")
NOMBRE_SO = {"linux": "Linux", "windows": "Windows"}
S1, S2, S3 = "S1_sigma_core", "S2_sigma_threat_hunting", "S3_hayabusa"
TODOS = (S1, S2, S3)
# clave: (nombre corto, familia, conjuntos externos, fuente de los ataques, fuente de las 72 h)
RS = collections.OrderedDict([
    ("wz_c0", ("Wazuh C0 · sin las reglas de auditoría", "w", None, None, None)),
    ("wz_c1", ("Wazuh C1 · de fábrica", "w", None, None, None)),
    ("wz_core", ("SigmaHQ core", "xw", (S1,), "wazuh", "wazuh")),
    ("wz_th", ("SigmaHQ threat hunting", "xw", (S2,), "wazuh", "wazuh")),
    ("wz_hay", ("Hayabusa", "xw", (S3,), "wazuh", "wazuh")),
    ("wz_ext", ("Externas juntas", "xw", TODOS, "wazuh", "wazuh")),
    ("wz_union", ("Wazuh C1 + externas juntas", "u", TODOS, "wazuh", "wazuh")),
    ("vr_core", ("SigmaHQ core", "xv", (S1,), "velociraptor", "vr")),
    ("vr_th", ("SigmaHQ threat hunting", "xv", (S2,), "velociraptor", "vr")),
    ("vr_hay", ("Hayabusa", "xv", (S3,), "velociraptor", "vr")),
    ("vr_ext", ("Externas juntas", "xv", TODOS, "velociraptor", "vr")),
    ("vr_sen", ("Externas juntas + sensores propios", "xv", TODOS, "sensores", "vr_ojo")),
])
FAMILIAS = {"w": "WAZUH (sus reglas)", "xw": "REGLAS EXTERNAS sobre datos de WAZUH (solo las externas)",
            "u": "WAZUH + EXTERNAS (suma)", "xv": "REGLAS EXTERNAS sobre datos de VELOCIRAPTOR"}
NUM = {k: i for i, k in enumerate(RS, 1)}
CFG = {"wz_c0": "C0", "wz_c1": "C1"}
# (nivel de Wazuh, nombre del nivel externo, nivel numerico externo)
NIVELES = ((0, "bajo", 3), (3, "bajo", 3), (7, "medio", 7), (10, "alto", 10), (12, "crítico", 12))
VENTANA = dict(C3L.VENTANAS, vr_windows=("2026-12-07T00:00:00Z", "2026-12-10T00:00:00Z"),
               vr_windows_ojo=("2026-12-07T00:00:00Z", "2026-12-10T00:00:00Z"))
PARCIALES = {"ATA063": "parcial", "ATA091": "parcial", "ATA106": "parcial", "ATA087": "parcial en Velociraptor"}
UMBRAL_TXT = {3: "low+", 7: "medium+", 10: "high+"}


def na(so, k):
    """Hayabusa solo existe para Windows."""
    return so == "linux" and k in ("wz_hay", "vr_hay")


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
TITULOS = {}
REFS = collections.defaultdict(dict)          # (sistema, familia de eventos) -> {referencia: numero}


def inventario(so):
    return INV_W if so == "windows" else INV_L


def regla_norm(so, rid):
    r = inventario(so).get(rid)
    return (r.get("origen") or rid) if r else rid


def nombre_regla(so, rid):
    """Wazuh: su numero. Reglas externas: su titulo (el identificador es un codigo largo)."""
    if str(rid).isdigit():
        return str(rid)
    if so not in TITULOS:
        TITULOS[so] = {}
        for r in inventario(so).values():
            TITULOS[so].setdefault(r.get("origen") or r["id"], r.get("titulo") or r["id"])
        veces = collections.Counter(TITULOS[so].values())
        for rid_, t in TITULOS[so].items():
            if veces[t] > 1:
                TITULOS[so][rid_] = "%s [%s]" % (t, str(rid_)[:8])
    return TITULOS[so].get(rid, str(rid))


def orden_regla(rid):
    return (0, int(rid), "") if str(rid).isdigit() else (1, 0, str(rid))


def ref(so, familia, texto):
    d = REFS[(so, familia)]
    return d.setdefault(texto, len(d))


def ficha_meta(so, ata):
    with open(os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", so, ata + "_meta.md"), encoding="utf-8-sig", errors="replace") as f:
        return f.read()


def fila_ficha(texto, *nombres):
    for n in nombres:
        m = re.search(r"^\|\s*%s\s*\|(.+?)\|\s*$" % re.escape(n), texto, re.M)
        if m:
            return re.sub(r"[*`]", "", m.group(1)).strip()
    return ""


def casos_de(so):
    t2 = leer(os.path.join(HOJAS, "T2_ataques_v4.csv" if so == "linux" else "T2_ataques_windows_v4.csv"))
    casos = collections.OrderedDict()
    for r in t2:
        casos.setdefault(r["ata_id"], dict(r))
    origen = {r["ata"]: r for r in leer(os.path.join(AF, "origen_ataques.csv"))}
    for ata, r in casos.items():
        o = origen[ata]
        meta = ficha_meta(so, ata)
        m = re.search(r'^tecnica:\s*"?(T\d{4}(?:\.\d{3})?)', meta, re.M)       # la ficha del ataque manda sobre el indice
        r["_sub"] = m.group(1) if m else o["tecnica"]
        r["_tec"] = r["_sub"].split(".")[0]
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
        titulo = re.sub(r"^T\d{4}(\.\d{3})?\s*[—\-·]?\s*", "", titulo)
        r["_titulo"] = titulo
        herr = fila_ficha(meta, "Herramienta", "Prueba / mecanismo", "Prueba ART")
        if not herr:
            herr = "guion propio (bash)" if so == "linux" else "guion propio (PowerShell)"
        r["_herramienta"] = herr if len(herr) <= 160 else herr[:160].rsplit(" ", 1)[0] + "…"
        eventos = 0
        for p in glob.glob(os.path.join(C3, so, "raw_wazuh", "%s_iter1_archives_*.jsonl.gz" % ata)):
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                eventos += sum(1 for l in f if l.strip())
        exigir(eventos > 0, "sin eventos de la ventana de %s" % ata)
        r["_eventos"] = eventos
        base = os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh")
        bit = os.path.join(base, so + "_v4", "Bitacora", ata + ".json")
        with open(bit, encoding="utf-8-sig") as f:
            r["_prueba"] = str(json.load(f).get("prueba_de_efecto") or "salida del guion (columna siguiente)")[:300]
        r["_salida"] = ""
        buscado, mejor = C3L.ep(r["t0_utc"]), 600.0          # la ejecucion que puntua: la de hora mas cercana a la de T2
        for v in ("_v4", "_v3", "_v2"):
            carpeta = os.path.join(base, so + v, "Logs", "%s_%s" % (ata, r["ventana_canonica"]))
            for fichero in ("times.log", "lanzamiento.json"):
                ruta_t = os.path.join(carpeta, fichero)
                if not os.path.isfile(ruta_t):
                    continue
                with open(ruta_t, encoding="utf-8-sig", errors="replace") as f:
                    for m in re.finditer(r'(?:\bT0=|"t0":\s*")(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)', f.read()):
                        dif = abs(C3L.ep(m.group(1) + "Z") - buscado)
                        if dif < mejor:
                            mejor, r["_salida"] = dif, os.path.relpath(carpeta, REPO).replace(os.sep, "/")
        exigir(r["_salida"], "sin salida guardada de %s" % ata)
    return casos, t2


def wazuh_legitimo(so):
    """(M, [(regla, evento, nivel)]) de las 72 h, leyendo los registros completos del servidor."""
    agente = "001" if so == "linux" else "002"
    fuente = "wazuh_" + so
    t0, t1 = (x[:19] for x in VENTANA[fuente])
    m, avisos = 0, []
    ficheros = C3L.FICHEROS[fuente][1:] if so == "linux" else C3L.FICHEROS[fuente]   # el primero de Linux es el dia anterior
    for p in ficheros:
        abrir = gzip.open if p.endswith(".gz") else open
        nombre = os.path.basename(p)
        with abrir(p, "rt", encoding="utf-8", errors="replace") as fh:
            for i, l in enumerate(fh):
                if '"%s"' % agente not in l:
                    continue
                try:
                    d = json.loads(l, strict=False)
                except ValueError:
                    continue
                if (d.get("agent") or {}).get("id") != agente or not (t0 <= d.get("timestamp", "")[:19] < t1):
                    continue
                m += 1
                r = d.get("rule")
                if r and int(r.get("level", 0)) >= 3:
                    avisos.append((str(r["id"]), ref(so, "wz", "%s:%d" % (nombre, i)), int(r["level"])))
    return m, avisos


def legit(m, pares):
    """De [(regla, evento)] a la forma comun."""
    unid = collections.defaultdict(set)
    alert = collections.Counter()
    for r, u in pares:
        unid[r].add(u)
        alert[r] += 1
    return {"M": m, "unid": dict(unid), "alert": alert}


def datos_wazuh(so, casos, t2):
    t3 = leer(os.path.join(HOJAS, "T3_legitimo.csv" if so == "linux" else "T3_legitimo_windows.csv"))
    m, avisos = wazuh_legitimo(so)
    auditado = os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", so + "_v4", "Auditado")
    filas = {a: leer(os.path.join(auditado, "%s_%s-Audited.csv" % (a, r["ventana_canonica"]))) for a, r in casos.items()}
    out = {}
    for k, cfg in CFG.items():
        for i, (nivel, _, _) in enumerate(NIVELES):
            por_caso = {}
            for r in t2:
                if r["config"] != cfg or int(r["umbral"]) != nivel:
                    continue
                c = collections.Counter(x["rule_id"] for x in filas[r["ata_id"]] if x["categoria"] == M.CATEGORIA_DETECCION
                                        and x["rs_origen"] in M.CONFIGS[cfg] and float(x["rule_level"] or -1) >= nivel)
                exigir(sum(c.values()) == int(r["#Alertas"]) and len(c) == int(r["#rule.id_distintos"]),
                       "alertas por caso %s %s %s %d" % (so, r["ata_id"], cfg, nivel))
                por_caso[r["ata_id"]] = c
            exigir(len(por_caso) == len(casos), "faltan casos en T2 %s %s %d" % (so, cfg, nivel))
            mios = [(r, u) for r, u, lv in avisos if lv >= nivel and (cfg == "C1" or not 80700 <= int(r) <= 80799)]
            g = legit(m, mios)
            agg = [r for r in t3 if r["seccion"] == "agregado" and r["config"] == cfg and int(r["umbral"]) == nivel][0]
            det = {r["rule.id"]: int(r["#alertas_legitimas"]) for r in t3
                   if r["seccion"] == "detalle_ruleid" and r["config"] == cfg and int(r["umbral"]) == nivel}
            exigir(m == int(agg["#Unidades"]), "M de %s: %d frente a %s" % (so, m, agg["#Unidades"]))
            exigir(len(mios) == int(agg["#Alertas"]) and len(set().union(*g["unid"].values()) if g["unid"] else set()) == int(agg["#Unidades_FP"]),
                   "falsas alarmas de Wazuh %s %s %d" % (so, cfg, nivel))
            exigir(dict(g["alert"]) == {r: n for r, n in det.items() if n}, "falsas alarmas por regla %s %s %d" % (so, cfg, nivel))
            out[(k, i)] = {"casos": por_caso, "legit": g}
    return out, m


def avisos_normales(so, fuente, familia):
    """Avisos de las 72 h con los MISMOS filtros que c3_legitimo.f_resumen: [(regla, evento, nivel, conjunto)]."""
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
            out.append((ir.get("origen") or a["regla_id"], ref(so, familia, str(a.get("_ref"))), nv, ir["conjunto"]))
    return out


def eventos_evaluados(so, fuente):
    t0, t1 = (C3L.ep(x) for x in VENTANA[fuente])
    refs = set()
    with open(os.path.join(C3, "legitimo", "eventos_%s.jsonl" % fuente), encoding="utf-8") as fh:
        for l in fh:
            e = json.loads(l)
            t = e["System"]["TimeCreated"]["SystemTime"] if so == "windows" else float(e.get("_t") or 0)
            if t0 <= t < t1:
                refs.add(e.get("_ref"))
    return len(refs)


def datos_externas(so, casos, m_wazuh):
    contados = [r for r in leer(C3_CONTADOS[so]) if r["variante"] == "principal" and r["tag"].split("_", 1)[1] == "iter1"]
    fa = {(r["fuente"], r["conjunto"], r["umbral"]): int(r["avisos"]) for r in leer(os.path.join(RE, "falsas_alarmas_c3.csv"))}
    det = {(r["plataforma"], r["hids"], r["conjunto"], r["umbral"]): int(r["casos_principal"])
           for r in leer(os.path.join(RE, "deteccion_c3.csv"))}
    sensores = "velociraptor_ebpf" if so == "linux" else "velociraptor_etw"
    normales, unidades = {}, {}
    for familia, fuente in (("wz", "wazuh_" + so), ("vr", "vr_" + so), ("vr_ojo", "vr_%s_ojo" % so)):
        normales[familia] = avisos_normales(so, fuente, "wz" if familia == "wz" else familia)
        unidades[familia] = m_wazuh if familia == "wz" else eventos_evaluados(so, fuente)
        print("  %s %s: unidades %d, avisos en 72 h %d" % (so, fuente, unidades[familia], len(normales[familia])), flush=True)
    out = {}
    for k, (_n, fam, conjuntos, fuente_a, fuente_n) in RS.items():
        if fam not in ("xw", "xv"):
            continue
        fa_n = sensores if fuente_a == "sensores" else fuente_a
        familia = "wz" if fuente_n == "wazuh" else fuente_n
        nombre_normal = {"wazuh": "wazuh_" + so, "vr": "vr_" + so, "vr_ojo": "vr_%s_ojo" % so}[fuente_n]
        for i, (_w, _t, ext) in enumerate(NIVELES):
            if na(so, k):
                out[(k, i)] = None
                continue
            por_caso = {a: collections.Counter() for a in casos}
            for r in contados:
                a = r["tag"].split("_")[0]
                if r["fuente"] == fa_n and r["conjunto"] in conjuntos and int(r["nivel"]) >= ext and a in por_caso:
                    por_caso[a][regla_norm(so, r["rule_id"])] += 1
            leg = [(r, u) for r, u, nv, c in normales[familia] if nv >= ext and c in conjuntos]
            if ext in UMBRAL_TXT:
                conj = "TODOS" if len(conjuntos) > 1 else conjuntos[0]
                tp = sum(1 for v in por_caso.values() if v)
                exigir(tp == det.get((so, fa_n, conj, UMBRAL_TXT[ext]), 0), "casos %s %s %s: %d" % (so, k, UMBRAL_TXT[ext], tp))
                esperado = fa.get((nombre_normal, conj, UMBRAL_TXT[ext]), 0)
                exigir(len(leg) == esperado, "falsas alarmas %s %s %s: %d frente a %d" % (so, k, UMBRAL_TXT[ext], len(leg), esperado))
            out[(k, i)] = {"casos": por_caso, "legit": legit(unidades[familia], leg)}
    return out


def anadir_union(so, datos, casos):
    for i in range(len(NIVELES)):
        a, b = datos[("wz_c1", i)], datos[("wz_ext", i)]
        por_caso = {c: a["casos"][c] + b["casos"][c] for c in casos}
        unid = {**a["legit"]["unid"], **b["legit"]["unid"]}
        exigir(len(unid) == len(a["legit"]["unid"]) + len(b["legit"]["unid"]), "reglas repetidas en la suma")
        datos[("wz_union", i)] = {"casos": por_caso, "legit": {"M": a["legit"]["M"], "unid": unid, "alert": a["legit"]["alert"] + b["legit"]["alert"]}}


def v_caso(d, ata):
    c = d["casos"][ata]
    return sum(c.values()), len(c), set(c)


def v_legit(g):
    todos = set().union(*g["unid"].values()) if g["unid"] else set()
    return {"M": g["M"], "alertas": sum(g["alert"].values()), "correl": sum(len(s) for s in g["unid"].values()),
            "n_reglas": len(g["unid"]), "fp": len(todos)}


def metricas(d):
    n = len(d["casos"])
    tp = sum(1 for c in d["casos"].values() if c)
    a_tp = sum(sum(c.values()) for c in d["casos"].values())
    c_tp = sum(len(c) for c in d["casos"].values())
    g = v_legit(d["legit"])
    tpr, fpr = M.tpr(tp, n), M.fpr(g["fp"], g["M"])
    p = M.precision(a_tp, g["alertas"])
    return {"casos": n, "casos_TP": tp, "alertas_TP": a_tp, "correl_TP": c_tp, "unidades_M": g["M"], "unidades_FP": g["fp"],
            "alertas_FP": g["alertas"], "correl_FP": g["correl"], "TPR": tpr, "FPR": fpr, "GM": M.gm(tpr, M.tnr(fpr)), "Precision": p,
            "F1": M.f1(p, tpr), "Usabilidad": (g["alertas"] / a_tp) if a_tp else None,
            "Usabilidad_correl": (g["correl"] / c_tp) if c_tp else None, "FP_por_hora": g["alertas"] / 72}


# ====================================================================== poda (T5)
def poda(d):
    por_caso = {a: set(c) for a, c in d["casos"].items()}
    leg = d["legit"]
    n = len(por_caso)
    ataque = set().union(*por_caso.values()) if por_caso else set()
    legitimo = set(leg["alert"])
    activos = ataque | legitimo
    correl_regla = {r: len(s) for r, s in leg["unid"].items()}

    def medir(act):
        tp = sum(1 for s in por_caso.values() if s & act)
        a_tp = sum(len(s & act) for s in por_caso.values())
        vals = [leg["unid"][r] for r in act if r in leg["unid"]]
        fp = len(set().union(*vals)) if vals else 0
        a_fp = sum(leg["alert"].get(r, 0) for r in act)
        tpr = M.tpr(tp, n)
        return {"casos_tp": tp, "alertas_tp": a_tp, "a_fp": a_fp, "gm": M.gm(tpr, M.tnr(M.fpr(fp, leg["M"]))),
                "usab": M.usabilidad(a_fp, a_tp) if a_tp else None}

    variantes = {
        "No Pruning": M.reglas_pruning_no_pruning(activos),
        "Pruning 500": M.reglas_pruning_n(activos, correl_regla, 500),
        "Pruning 1000": M.reglas_pruning_n(activos, correl_regla, 1000),
        "Conservative": M.reglas_pruning_conservative(activos, legitimo, ataque),
        "Generalized Conservative": M.reglas_pruning_generalized(activos, legitimo),
    }
    variantes["Aggressive (G-Mean)"] = T5P._aggressive(variantes["Conservative"], sorted(legitimo & ataque, key=orden_regla), leg["alert"], medir)[0]
    res = {}
    for nombre in M.PRUNING_VARIANTES:
        act = variantes[nombre]
        m = medir(act)
        m["quitadas"] = sorted(activos - act, key=orden_regla)
        m["pct"] = m["casos_tp"] / n if n else 0
        res[nombre] = m
    return res


def comprobar_poda_wazuh(so, podas):
    suf = "" if so == "linux" else "_windows"
    t5 = {(r["variante"], r["config"], int(r["umbral"])): r for r in leer(os.path.join(HOJAS, "T5_pruning%s_v4.csv" % suf))}
    for k, cfg in CFG.items():
        for i, (nivel, _, _) in enumerate(NIVELES):
            for var, m in podas[(k, i)].items():
                r = t5[(var, cfg, nivel)]
                que = "poda %s %s %d %s" % (so, cfg, nivel, var)
                exigir(len(m["quitadas"]) == int(r["#reglas_quitadas"]), que + ": reglas")
                exigir(int(r["#Alertas_TP"]) == m["alertas_tp"] and int(r["#Alertas_FP"]) == m["a_fp"], que + ": alertas")
                exigir(abs(float(r["%Deteccion_casos"]) - 100 * m["pct"]) < 0.006, que + ": deteccion")
                if m["gm"] is not None and r["GM"]:
                    exigir(abs(float(r["GM"]) - m["gm"]) < 2e-6, que + ": GM")


# ====================================================================== estilo (colores de la plantilla)
def relleno(c):
    return PatternFill("solid", fgColor=c)


AMARILLO, MELOCOTON, ROSA, GRIS, GRIS2, CLARO = (relleno(c) for c in ("F7E993", "FFE2CC", "FFE1FF", "D9D9D9", "E6E6E6", "FFF2CC"))
CIAN = relleno("DAF1F3")
TONOS = [relleno(c) for c in ("FFF2CC", "FFE599", "FFD966", "F1C232")]
PESTANAS = ("FFD1DB", "FFA7BA", "FF6D8C", "FF3F68", "C00000")
FINO, GRUESO = Side(style="thin", color="999999"), Side(style="medium", color="000000")
CENTRO = Alignment(horizontal="center", vertical="center", wrap_text=True)


def fuente(color="000000", negrita=False, tam=10):
    return Font(name="Arial", size=tam, bold=negrita, color=color)


def celda(s, f, c, v, fmt=None, negrita=False, fondo=None, color="000000", izq=False, ajustar=False):
    x = s.cell(f, c, v)
    x.font = fuente(color, negrita)
    x.border = Border(left=GRUESO if izq else FINO, right=FINO, top=FINO, bottom=FINO)
    if fmt:
        x.number_format = fmt
    if fondo:
        x.fill = fondo
    if ajustar:
        x.alignment = Alignment(wrap_text=True, vertical="top")
    return x


def cab(s, f, c, texto, ancho=1, alto=1, fondo=AMARILLO, color="7030A0"):
    s.cell(f, c, texto)
    if ancho > 1 or alto > 1:
        s.merge_cells(start_row=f, start_column=c, end_row=f + alto - 1, end_column=c + ancho - 1)
    for i in range(f, f + alto):
        for j in range(c, c + ancho):
            x = s.cell(i, j)
            x.fill, x.font, x.alignment = fondo, fuente(color, True), CENTRO
            x.border = Border(left=GRUESO if j == c else FINO, right=FINO, top=FINO, bottom=FINO)


def titulo_rs(k, i):
    w, texto, _ = NIVELES[i]
    nombre, fam = RS[k][0], RS[k][1]
    nivel = "[nivel >= %d]" % w if fam == "w" else "[W >= %d · regla >= %s]" % (w, texto) if fam == "u" else "[regla >= %s]" % texto
    return "RS%d · %s\n%s" % (NUM[k], nombre, nivel)


def cabecera_rs(s, fila, col, ancho, i):
    """Dos pisos: familia (como Snort/FG/PA) y conjunto de reglas."""
    claves = list(RS)
    j = 0
    while j < len(claves):
        fam = RS[claves[j]][1]
        n = sum(1 for k in claves if RS[k][1] == fam)
        cab(s, fila, col + j * ancho, FAMILIAS[fam], ancho=n * ancho)
        j += n
    for j, k in enumerate(claves):
        cab(s, fila + 1, col + j * ancho, titulo_rs(k, i), ancho=ancho, fondo=MELOCOTON if RS[k][1] in ("w", "xv") else ROSA, color="C00000")
    s.row_dimensions[fila + 1].height = 30 if ancho > 2 else 54


def anchos(s, lista):
    for i, a in enumerate(lista, 1):
        s.column_dimensions[L(i)].width = a


def semaforo(s, rango):
    s.conditional_formatting.add(rango, CellIsRule(operator="equal", formula=["1"], fill=relleno("BDD7EE"), stopIfTrue=True))
    s.conditional_formatting.add(rango, CellIsRule(operator="equal", formula=["0"], fill=relleno("FFC7CE"), stopIfTrue=True))
    s.conditional_formatting.add(rango, CellIsRule(operator="between", formula=["0.000001", "0.999999"], fill=relleno("C6EFCE")))


def nota(s, f, texto, negrita=False, color="000000"):
    s.cell(f, 1, texto).font = fuente(color, negrita)


# ====================================================================== hojas
def hoja_t3(wb, datos):
    s = wb.create_sheet("Tabla 3 (Legítimo)")
    filas = ("#Eventos", "#Alerts", "#Correlated Alerts", "#rule.id", "#Eventos_FP", "#Eventos_TN", "%Eventos_FP", "%Eventos_TN",
             "Falsas alarmas por hora")
    pos, f = {}, 1
    for i in range(len(NIVELES)):
        for so in SISTEMAS:
            cab(s, f, 1, "%s · W>=%d, Ext>=%s" % ((NOMBRE_SO[so],) + NIVELES[i][:2]), alto=2, fondo=GRIS, color="000000")
            cabecera_rs(s, f, 2, 1, i)
            for n, t in enumerate(filas):
                celda(s, f + 2 + n, 1, t, negrita=True, fondo=GRIS, color="FF0000" if "_FP" in t else "0000FF" if "_TN" in t else "000000")
            for c, k in enumerate(RS, 2):
                d = datos[so][(k, i)]
                x = L(c)
                if d is None:
                    for n in range(len(filas)):
                        celda(s, f + 2 + n, c, "N/A", izq=True)
                    pos[(so, k, i)] = None
                    continue
                g = v_legit(d["legit"])
                for n, v in enumerate((g["M"], g["alertas"], g["correl"], g["n_reglas"], g["fp"])):
                    celda(s, f + 2 + n, c, v, "#,##0", izq=True)
                celda(s, f + 7, c, "=%s%d-%s%d" % (x, f + 2, x, f + 6), "#,##0", izq=True)
                celda(s, f + 8, c, "=%s%d/%s%d" % (x, f + 6, x, f + 2), "0.0000%", izq=True)
                celda(s, f + 9, c, "=1-%s%d" % (x, f + 8), "0.0000%", izq=True)
                celda(s, f + 10, c, "=%s%d/72" % (x, f + 3), "0.00", izq=True)
                pos[(so, k, i)] = {"M": "%s%d" % (x, f + 2), "alertas": "%s%d" % (x, f + 3), "correl": "%s%d" % (x, f + 4),
                                   "fp": "%s%d" % (x, f + 6), "tn": "%s%d" % (x, f + 7)}
            f += len(filas) + 3
    nota(s, f, "72 horas de actividad normal (GHOSTS): toda alarma es falsa.", True)
    nota(s, f + 1, "#Eventos = unidad legítima: en Wazuh, evento decodificado por el servidor (todas las columnas RS1-RS7); en Velociraptor, "
                   "registro que guarda (RS8-RS11) y, con sensores propios, también los eventos de sensor que las reglas leen (RS12).")
    nota(s, f + 2, "Por eso los porcentajes NO se comparan en crudo entre Wazuh y Velociraptor: para eso, las falsas alarmas por hora.")
    nota(s, f + 3, "Wazuh solo emite alertas de nivel 3 o más: los niveles W>=0 y W>=3 coinciden. Las reglas Sigma «informational» no cuentan.")
    nota(s, f + 4, "En Linux, a nivel bajo, la mayor parte de las falsas alarmas de las externas juntas (73 % sobre Wazuh, 89 % sobre Velociraptor) "
                   "la causa el vigilante del propio laboratorio (regla de threat hunting sobre pgrep).")
    anchos(s, [34] + [22] * len(RS))
    s.freeze_panes = "B1"
    return pos


def hoja_t2(wb, i, casos, datos):
    s = wb.create_sheet("T2 (At) W>=%d, Ext>=%s" % NIVELES[i][:2])
    s.sheet_properties.tabColor = PESTANAS[i]
    fijas = ("Nº", "Technique", "Description", "#casos", "#eventos", "#casos (#eventos)")
    sub = ("#Alerts", "#Correlated Alerts", "#Correlated Alerts (total)", "#rule.id", "%Detection_casos", "#Casos detectados")
    ancho = len(sub)
    pos, f = {}, 1
    for so in SISTEMAS:
        tecnicas = collections.OrderedDict()
        for ata, r in sorted(casos[so].items(), key=lambda x: (x[1]["_tec"], x[0])):
            tecnicas.setdefault(r["_tec"], []).append(ata)
        for c, t in enumerate(fijas, 1):
            cab(s, f, c, t if c > 1 else NOMBRE_SO[so], alto=3, fondo=GRIS, color="000000")
        s.cell(f, 2).value = "Technique"
        cabecera_rs(s, f, len(fijas) + 1, ancho, i)
        for j, k in enumerate(RS):
            for n, t in enumerate(sub):
                cab(s, f + 2, len(fijas) + 1 + j * ancho + n, t, fondo=GRIS2, color="000000")
        s.row_dimensions[f + 2].height = 28
        ini = f + 3
        for n, (tec, atas) in enumerate(tecnicas.items(), 1):
            y = ini + n - 1
            eventos = sum(casos[so][a]["_eventos"] for a in atas)
            for c, v in enumerate((n, tec, CORPUS.get(tec, {}).get("nombre", ""), len(atas), eventos, "%d (%d)" % (len(atas), eventos)), 1):
                celda(s, y, c, v)
            for j, k in enumerate(RS):
                c0 = len(fijas) + 1 + j * ancho
                d = datos[so][(k, i)]
                if d is None:
                    for m in range(ancho):
                        celda(s, y, c0 + m, "N/A", izq=(m == 0))
                    continue
                a = sum(v_caso(d, x)[0] for x in atas)
                corr = sum(v_caso(d, x)[1] for x in atas)
                celda(s, y, c0, a, "#,##0", izq=True)
                celda(s, y, c0 + 1, corr, "#,##0", color="00B050")
                celda(s, y, c0 + 2, "%d (%d)" % (corr, a))
                celda(s, y, c0 + 3, len(set().union(*(v_caso(d, x)[2] for x in atas))))
                celda(s, y, c0 + 5, sum(1 for x in atas if d["casos"][x]))
                celda(s, y, c0 + 4, "=%s%d/$D%d" % (L(c0 + 5), y, y), "0.00%")
        fin = ini + len(tecnicas) - 1
        t = fin + 1
        celda(s, t, 1, "TOTAL", negrita=True, fondo=CLARO)
        celda(s, t, 2, "%d técnicas" % len(tecnicas), negrita=True, fondo=CLARO)
        celda(s, t, 3, NOMBRE_SO[so], fondo=CLARO)
        celda(s, t, 4, "=SUM(D%d:D%d)" % (ini, fin), "#,##0", True, CLARO)
        celda(s, t, 5, "=SUM(E%d:E%d)" % (ini, fin), "#,##0", True, CLARO)
        celda(s, t, 6, "=D%d&\" (\"&E%d&\")\"" % (t, t), negrita=True, fondo=CLARO)
        pos[(so, "casos")] = "D%d" % t
        for j, k in enumerate(RS):
            c0 = len(fijas) + 1 + j * ancho
            d = datos[so][(k, i)]
            if d is None:
                for m in range(ancho):
                    celda(s, t, c0 + m, "N/A", fondo=CLARO, izq=(m == 0))
                pos[(so, k)] = None
                continue
            for m in (0, 1, 5):
                celda(s, t, c0 + m, "=SUM(%s%d:%s%d)" % (L(c0 + m), ini, L(c0 + m), fin), "#,##0", True, CLARO, izq=(m == 0))
            celda(s, t, c0 + 2, "=%s%d&\" (\"&%s%d&\")\"" % (L(c0 + 1), t, L(c0), t), negrita=True, fondo=CLARO)
            celda(s, t, c0 + 3, len(set().union(*(set(c) for c in d["casos"].values()))), negrita=True, fondo=CLARO)
            celda(s, t, c0 + 4, "=%s%d/$D%d" % (L(c0 + 5), t, t), "0.00%", True, CLARO)
            semaforo(s, "%s%d:%s%d" % (L(c0 + 4), ini, L(c0 + 4), t))
            pos[(so, k)] = {"alertas": "%s%d" % (L(c0), t), "correl": "%s%d" % (L(c0 + 1), t), "tp": "%s%d" % (L(c0 + 5), t)}
        f = t + 3
    nota(s, f, "%Detection_casos = casos de la técnica con al menos una alerta atribuida al ataque (regla de pertenencia causal) / casos de la técnica.")
    nota(s, f + 1, "#Correlated Alerts = una alerta por regla y caso (en actividad legítima, una por regla y evento). Entre paréntesis, las alertas brutas.")
    nota(s, f + 2, "#eventos = eventos que registró Wazuh durante la primera ejecución de cada ataque (da idea de su tamaño). Las alertas se cuentan en la ventana canónica.")
    nota(s, f + 3, "En 9 casos de Linux Wazuh usa la ejecución revisada y las reglas externas la primera (la que Velociraptor también ejecutó). "
                   "El único caso de Linux que Wazuh detecta a nivel 7 o más corresponde a la ejecución revisada.")
    anchos(s, [9, 12, 40, 8, 10, 14] + [11] * (len(RS) * ancho))
    s.freeze_panes = "G4"
    return pos


def hoja_t4(wb, i, pos2, pos3):
    s = wb.create_sheet("T4 (Rend) W>=%d, Ext>=%s" % NIVELES[i][:2])
    s.sheet_properties.tabColor = PESTANAS[i]
    t2, t3 = "'T2 (At) W>=%d, Ext>=%s'" % NIVELES[i][:2], "'Tabla 3 (Legítimo)'"
    filas = (("#Attack cases", ""), ("#Clear events", ""), ("#Total", ""), ("#Casos TP", "FF0000"), ("#Casos FN", "FF0000"),
             ("#Alerts TP", "FF0000"), ("#Correlated Alerts TP", "00B050"), ("#Events FP", "0000FF"), ("#Events TN", "0000FF"),
             ("#Alerts FP", "0000FF"), ("#Correlated Alerts FP", "00B050"), ("TPR", ""), ("FPR", ""), ("GM", ""),
             ("Operational Usability", ""), ("Operational Usability (correlated alerts)", ""), ("TNR", ""), ("Precision", ""), ("F1-Score", ""),
             ("Falsas alarmas por hora", ""))
    f = 1
    for so in SISTEMAS:
        cab(s, f, 1, "%s · Metric" % NOMBRE_SO[so], alto=2, fondo=GRIS, color="000000")
        cabecera_rs(s, f, 2, 1, i)
        base = f + 2
        r = {n: base + n for n in range(len(filas))}           # fila de cada metrica
        for n, (t, color) in enumerate(filas):
            celda(s, r[n], 1, t, negrita=True, fondo=GRIS, color=color or "000000")
        for c, k in enumerate(RS, 2):
            x = L(c)
            p2, p3 = pos2[(so, k)], pos3[(so, k, i)]
            if p2 is None or p3 is None:
                for n in range(len(filas)):
                    celda(s, r[n], c, "N/A", izq=True)
                continue
            q = lambda n: "%s%d" % (x, r[n])
            formulas = (
                ("=%s!%s" % (t2, pos2[(so, "casos")]), "#,##0"), ("=%s!%s" % (t3, p3["M"]), "#,##0"), ("=%s+%s" % (q(0), q(1)), "#,##0"),
                ("=%s!%s" % (t2, p2["tp"]), "#,##0"), ("=%s-%s" % (q(0), q(3)), "#,##0"), ("=%s!%s" % (t2, p2["alertas"]), "#,##0"),
                ("=%s!%s" % (t2, p2["correl"]), "#,##0"), ("=%s!%s" % (t3, p3["fp"]), "#,##0"), ("=%s!%s" % (t3, p3["tn"]), "#,##0"),
                ("=%s!%s" % (t3, p3["alertas"]), "#,##0"), ("=%s!%s" % (t3, p3["correl"]), "#,##0"),
                ("=%s/%s" % (q(3), q(0)), "0.0000"), ("=%s/%s" % (q(7), q(1)), "0.000000"), ("=SQRT(%s*(1-%s))" % (q(11), q(12)), "0.0000"),
                ('=IF(%s=0,"N/A",%s/%s)' % (q(5), q(9), q(5)), "0.00"), ('=IF(%s=0,"N/A",%s/%s)' % (q(6), q(10), q(6)), "0.00"),
                ("=1-%s" % q(12), "0.000000"), ("=IF(%s+%s=0,0,%s/(%s+%s))" % (q(5), q(9), q(5), q(5), q(9)), "0.0000"),
                ("=IF(%s+%s=0,0,2*%s*%s/(%s+%s))" % (q(17), q(11), q(17), q(11), q(17), q(11)), "0.0000"),
                ("=%s/(72)" % q(9), "0.00"))
            for n, (form, fmt) in enumerate(formulas):
                celda(s, r[n], c, form, fmt, negrita=(n == 13), fondo=CLARO if n < 11 else None, izq=True)
        f = base + len(filas) + 2
    explicacion = (
        ("* Cálculo: ataques por CASOS (TP, FN); actividad legítima por EVENTOS (FP, TN).", "", "", "", ""),
        ("Métrica", "Definición", "Fórmula", "Sobre", "Significado"),
        ("Recall o True Positive Rate (TPR)", "R = TPR = TP / (Total ataques)", "TP / (TP + FN)", "Ataques", "Proporción de ataques detectados"),
        ("FPR (False Positive Rate)", "FPR = FP / (Total legítimo)", "FP / (TN + FP)", "Legítimo", "Proporción de actividad normal con alarma"),
        ("Precisión", "P = TP / (Total alarmas)", "TP / (TP + FP)", "Alertas", "Proporción de alarmas correctas"),
        ("F1-Score (media armónica)", "F1", "2 · (P · R) / (P + R)", "Total", "Relación entre alarmas erróneas (P) y detecciones perdidas (R)"),
        ("GM (Geometric Mean)", "GM", "√(TPR · (1 − FPR))", "Total", "Equilibrio entre FP y TP"),
        ("TNR (Especificidad)", "TNR", "1 − FPR = TN / (TN + FP)", "Legítimo", "Proporción de actividad normal sin alarma"),
        ("Operational Usability (FTTAR)", "Operational Usability", "#Alertas_FP / #Alertas_TP", "Alertas", "Falsas alarmas a filtrar por cada detección; N/A si no detecta nada"),
        ("Óptimo: altos", "1", "(salvo FPR y Usabilidad, que interesan próximos a 0)", "", ""),
        ("Velociraptor no genera alertas propias: solo aparece con reglas externas. FPR y GM no se comparan en crudo entre Wazuh y Velociraptor "
         "(su evento no es el mismo): comparar las falsas alarmas por hora.", "", "", "", ""))
    for n, fila in enumerate(explicacion):
        for c, v in enumerate(fila, 1):
            if v:
                s.cell(f + n, c, v).font = fuente(negrita=(c == 1 or n == 1))
    anchos(s, [40] + [24] * len(RS))
    s.freeze_panes = "B3"


TITULOS_PODA = {"No Pruning": "No Pruning", "Pruning 500": "Pruning 500 (sin reglas con #Correlated Alerts FP > 500)",
                "Pruning 1000": "Pruning 1000 (sin reglas con #Correlated Alerts FP > 1000)",
                "Conservative": "Conservative Pruning (sin reglas FP que no son TP en ningún caso)",
                "Generalized Conservative": "Generalized Conservative Pruning (sin todas las reglas FP)",
                "Aggressive (G-Mean)": "Aggressive Pruning (además de las solo FP, quita reglas mixtas si el GM mejora)"}


def hoja_t5(wb, i, podas):
    s = wb.create_sheet("T5 (Pru) W>=%d, Ext>=%s" % NIVELES[i][:2])
    s.sheet_properties.tabColor = PESTANAS[i]
    nota(s, 1, "Mejora del Rendimiento (Pruning)", True)
    filas = (("GM", "gm", "0.0000"), ("rule.id removed", "lista", None), ("#rule.id removed", "n", None), ("%Detection/caso", "pct", "0.00%"),
             ("#Correlated Alerts", "total", "#,##0"), ("#Correlated Alerts TP", "alertas_tp", "#,##0"), ("#Correlated Alerts FP", "a_fp", "#,##0"),
             ("Operational Usability (correlated alerts)", "usab", "0.00"))
    f = 2
    for so in SISTEMAS:
        cab(s, f, 1, "%s · Metric" % NOMBRE_SO[so], alto=2, fondo=GRIS, color="000000")
        cabecera_rs(s, f, 2, 1, i)
        f += 2
        for var in M.PRUNING_VARIANTES:
            cab(s, f, 1, TITULOS_PODA[var], ancho=1 + len(RS), fondo=ROSA, color="C00000")
            s.cell(f, 1).alignment = Alignment(horizontal="left")
            f += 1
            for texto, clave, fmt in filas:
                if var == "No Pruning" and clave in ("lista", "n"):
                    continue
                celda(s, f, 1, texto, negrita=True, fondo=GRIS)
                for c, k in enumerate(RS, 2):
                    p = podas[so].get((k, i))
                    if p is None:
                        celda(s, f, c, "N/A", izq=True)
                        continue
                    m = p[var]
                    if clave == "lista":
                        v = "; ".join(nombre_regla(so, x) for x in m["quitadas"]) or "—"
                        v = v[:32000]
                    elif clave == "n":
                        v = len(m["quitadas"])
                    elif clave == "total":
                        v = m["alertas_tp"] + m["a_fp"]
                    else:
                        v = m[clave]
                        v = "N/A" if v is None else v
                    celda(s, f, c, v, fmt, negrita=(clave == "gm"), izq=True, ajustar=(clave == "lista"))
                if clave == "lista":
                    s.row_dimensions[f].height = 40
                f += 1
        f += 2
    nota(s, f, "La poda se elige mirando las mismas 72 horas en las que se mide: es el mejor caso posible. La lista completa está en la celda.")
    anchos(s, [42] + [26] * len(RS))
    s.freeze_panes = "B2"


def hoja_imple(wb, casos, datos):
    s = wb.create_sheet("Tabla 2 - Ataques detec (Imple)")
    fijas = ("Nº", "Nº Technique", "Sistema", "Caso (SubTécnica-Ataque)", "Technique", "#eventos")
    for c, t in enumerate(fijas, 1):
        cab(s, 1, c, t, alto=3, fondo=GRIS, color="000000")
    cabecera_rs(s, 1, len(fijas) + 1, 4, 0)
    for j, k in enumerate(RS):
        for n, t in enumerate(("#Alerts", "#Correlated Alerts", "#rule.id", "Detection")):
            cab(s, 3, len(fijas) + 1 + 4 * j + n, t, fondo=GRIS2, color="000000")
    f = 4
    orden = {}
    for so in SISTEMAS:
        for ata, r in sorted(casos[so].items()):
            orden.setdefault((so, r["_tec"]), len(orden) + 1)
            for c, v in enumerate((f - 3, orden[(so, r["_tec"])], NOMBRE_SO[so], "%s · %s-%s" % (ata, r["_sub"], r["_titulo"]), r["_tec"], r["_eventos"]), 1):
                celda(s, f, c, v)
            for j, k in enumerate(RS):
                c0 = len(fijas) + 1 + 4 * j
                d = datos[so][(k, 0)]
                vals = ("N/A",) * 4 if d is None else (v_caso(d, ata)[0], v_caso(d, ata)[1], len(v_caso(d, ata)[2]), 1 if d["casos"][ata] else 0)
                for n, v in enumerate(vals):
                    celda(s, f, c0 + n, v, "0%" if n == 3 else None, izq=(n == 0))
            f += 1
    celda(s, f, 1, "TOTAL", negrita=True, fondo=CLARO)
    for c in range(2, 6):
        celda(s, f, c, "", fondo=CLARO)
    celda(s, f, 6, "=SUM(F4:F%d)" % (f - 1), "#,##0", True, CLARO)
    for j, k in enumerate(RS):
        c0 = len(fijas) + 1 + 4 * j
        for n in (0, 1):
            celda(s, f, c0 + n, "=SUM(%s4:%s%d)" % (L(c0 + n), L(c0 + n), f - 1), "#,##0", True, CLARO, izq=(n == 0))
        celda(s, f, c0 + 2, "", fondo=CLARO)
        celda(s, f, c0 + 3, "=AVERAGE(%s4:%s%d)" % (L(c0 + 3), L(c0 + 3), f - 1), "0.00%", True, CLARO)
        semaforo(s, "%s4:%s%d" % (L(c0 + 3), L(c0 + 3), f))
    anchos(s, [6, 8, 9, 66, 10, 9] + [11] * (4 * len(RS)))
    s.freeze_panes = "G4"


SEIS = ("#Alertas", "#Alertas / rule.id", "#Alertas correlacionadas", "rule.id (sin repetición)", "#rule.id", "Detectado")


def seis(so, contador):
    orden = sorted(contador, key=orden_regla)
    return [sum(contador.values()), ", ".join("%s (%d)" % (nombre_regla(so, r), contador[r]) for r in orden)[:32000] or "—",
            len(contador), ", ".join(nombre_regla(so, r) for r in orden)[:32000] or "—", len(contador)]


def hoja_ataques(wb, casos, datos, otras):
    s = wb.create_sheet("(A) Ataques")
    desc = ["TÁCTICA", "OTRAS TÁCTICAS", "ID TÁCTICA", "TÉCNICA", "ID TÉCNICA", "SUBTÉCNICA", "ID SUBTÉCNICA", "ID CASO", "ATAQUE", "SISTEMA",
            "HERRAMIENTA / PRUEBA", "ORIGEN", "#eventos", "DURACIÓN (s)", "CARPETA DEL ATAQUE (guion y documentación)", "EJECUTADO Y COMPROBADO",
            "PRUEBA DE QUE CONSIGUIÓ SU EFECTO", "SALIDA GUARDADA DE LA EJECUCIÓN"]
    cab(s, 1, 1, "Técnica MITRE y características", ancho=9, alto=2, fondo=GRIS2, color="000000")
    cab(s, 1, 10, "Otras características, documentación y validez", ancho=len(desc) - 9, alto=2, fondo=GRIS2, color="000000")
    cabecera_rs(s, 1, len(desc) + 1, len(SEIS), 0)
    for c, t in enumerate(desc, 1):
        cab(s, 3, c, t, fondo=GRIS2, color="000000")
    for j, k in enumerate(RS):
        for n, t in enumerate(SEIS):
            cab(s, 3, len(desc) + 1 + j * len(SEIS) + n, t, fondo=TONOS[j % len(TONOS)], color="000000")
    ids_tac = {"Collection": "TA0009", "Exfiltration": "TA0010", "Impact": "TA0040", "Credential Access": "TA0006"}
    origen = {"propio": "Propio", "ART_adaptado": "Atomic Red Team adaptado", "ART_tal_cual": "Atomic Red Team tal cual"}
    f = 4
    for so in SISTEMAS:
        for ata, r in sorted(casos[so].items()):
            sub_id, tec = r["_sub"], r["_tec"]
            es_sub = "." in sub_id
            fila = [r["_tactica"], otras.get(sub_id) or "—", "; ".join(ids_tac.get(t.strip(), "") for t in r["_tactica"].split(";")), CORPUS.get(tec, {}).get("nombre", ""), tec,
                    CORPUS.get(sub_id, {}).get("nombre", "") if es_sub else "—", sub_id if es_sub else "—", ata, r["_titulo"], NOMBRE_SO[so],
                    r["_herramienta"], origen.get(r["_origen"], r["_origen"]), r["_eventos"], int(float(r["duracion_s"])), r["_ficha"],
                    "Sí (%s)" % PARCIALES[ata] if ata in PARCIALES else "Sí",
                    r["_prueba"], r["_salida"]]
            for c, v in enumerate(fila, 1):
                celda(s, f, c, v, fondo=CIAN)
            for j, k in enumerate(RS):
                c0 = len(desc) + 1 + j * len(SEIS)
                d = datos[so][(k, 0)]
                vals = ["N/A"] * len(SEIS) if d is None else seis(so, d["casos"][ata]) + [1 if d["casos"][ata] else 0]
                for n, v in enumerate(vals):
                    celda(s, f, c0 + n, v, "0%" if n == 5 else None, izq=(n == 0))
            f += 1
    total = sum(len(c) for c in casos.values())
    por_origen = collections.Counter(r["_origen"] for c in casos.values() for r in c.values())
    for j, k in enumerate(RS):
        c = len(desc) + 1 + j * len(SEIS) + 5
        semaforo(s, "%s4:%s%d" % (L(c), L(c), f - 1))
    nota(s, f + 1, "#casos: %d · propios: %d · Atomic Red Team adaptado: %d · tal cual: %d · técnicas: %d · técnicas y subtécnicas: %d" % (
        total, por_origen["propio"], por_origen["ART_adaptado"], por_origen["ART_tal_cual"],
        len({r["_tec"] for c in casos.values() for r in c.values()}), len({r["_sub"] for c in casos.values() for r in c.values()})), True)
    nota(s, f + 2, "Cada caso es un «paquete» (equivale al pcap): guion, ficha, ventana de tiempo y registros. #Alertas: las atribuidas al ataque.")
    anchos(s, [13, 13, 10, 26, 10, 24, 11, 9, 46, 9, 34, 22, 9, 10, 46, 16, 50, 52] + [10, 34, 12, 30, 8, 10] * len(RS))
    s.freeze_panes = "J4"


def hoja_legitimo(wb, datos):
    s = wb.create_sheet("(B) Legitimo")
    fijas = ("Dataset", "Tipo de actividad", "Fechas (2026)", "Duración (h)", "Tamaño guardado (MB/h)", "#Acciones GHOSTS", "#Eventos")
    cab(s, 1, 1, "Características del dataset", ancho=len(fijas), alto=2, fondo=GRIS2, color="000000")
    for c, t in enumerate(fijas, 1):
        cab(s, 3, c, t, fondo=GRIS2, color="000000")
    sub = ("#Alertas", "#Alertas / rule.id", "#Alertas correlacionadas", "rule.id (sin repetición)", "#rule.id", "#Eventos con alerta")
    cabecera_rs(s, 1, len(fijas) + 1, len(sub), 0)
    for j, k in enumerate(RS):
        for n, t in enumerate(sub):
            cab(s, 3, len(fijas) + 1 + j * len(sub) + n, t, fondo=TONOS[j % len(TONOS)], color="000000")
    fechas = {("linux", "w"): ("2 al 5 de noviembre", 504), ("windows", "w"): ("17 al 20 de noviembre", 502),
              ("linux", "v"): ("25 al 28 de noviembre", 504), ("windows", "v"): ("7 al 10 de diciembre", 502)}
    coste = leer(os.path.join(AF, "coste.csv"))
    f = 4
    for so in SISTEMAS:
        for letra, hids in (("w", "Wazuh"), ("v", "Velociraptor")):
            mias = [k for k in RS if (RS[k][1] != "xv") == (letra == "w")]
            fecha, acciones = fechas[(so, letra)]
            mb = [float(r["MB_por_hora"]) for r in coste if r["sistema"] == so and r["hids"] == hids.lower()
                  and (letra == "w" or "sensor" in r["que"])][0]
            propia = datos[so][("wz_c1" if letra == "w" else "vr_ext", 0)]["legit"]["M"]
            for c, v in enumerate(("Ventana de %s en %s" % (hids, NOMBRE_SO[so]), "Legítima: usuario simulado con GHOSTS", fecha, 72, mb, acciones, propia), 1):
                celda(s, f, c, v, "#,##0" if c == 7 else None, fondo=CIAN)
            for j, k in enumerate(RS):
                c0 = len(fijas) + 1 + j * len(sub)
                d = datos[so][(k, 0)]
                if k not in mias or d is None:
                    vals = ["—" if k not in mias else "N/A"] * len(sub)
                else:
                    g = d["legit"]
                    vals = seis(so, g["alert"]) + [v_legit(g)["fp"]]
                    vals[2] = v_legit(g)["correl"]
                for n, v in enumerate(vals):
                    celda(s, f, c0 + n, v, "#,##0" if n in (0, 2, 5) else None, izq=(n == 0), ajustar=n in (1, 3))
            s.row_dimensions[f].height = 90
            f += 1
    nota(s, f + 1, "Velociraptor: #Eventos y la columna RS8-RS11 son los registros del sistema; con sensores propios (RS12) las reglas leen %s eventos en Linux "
                   "y %s en Windows. El tamaño en MB/h de Velociraptor es el de sus sensores." % (
                       format(datos["linux"][("vr_sen", 0)]["legit"]["M"], ",").replace(",", " "),
                       format(datos["windows"][("vr_sen", 0)]["legit"]["M"], ",").replace(",", " ")))
    anchos(s, [32, 34, 22, 11, 14, 12, 12] + [11, 40, 13, 34, 8, 12] * len(RS))
    s.freeze_panes = "H4"


def contar_reglas_wazuh():
    total = auditd = 0
    with open(os.path.join(REGLAS_COPIADAS, "..", "..", "etc", "ossec.conf"), encoding="utf-8", errors="replace") as f:
        excluidas = set(re.findall(r"<rule_exclude>([^<]+)</rule_exclude>", f.read()))
    for p in glob.glob(os.path.join(REGLAS_COPIADAS, "*.xml")):
        if os.path.basename(p) in excluidas:
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            texto = re.sub(r"<!--.*?-->", "", f.read(), flags=re.S)
        n = len(re.findall(r"<rule\s+id=", texto))
        total += n
        if "auditd" in os.path.basename(p):
            auditd += n
    return total - auditd, auditd


def hoja_reglas(wb):
    s = wb.create_sheet("RuleSets", 0)
    base, auditd = contar_reglas_wazuh()
    # activas: sin las 3 comentadas de dos ficheros ni las 2 de 0215-policy_rules.xml, excluido en ossec.conf
    exigir((base, auditd) == (4466, 44), "reglas de Wazuh copiadas del servidor: %d y %d" % (base, auditd))
    n_l = collections.Counter(r["conjunto"] for r in INV_L.values())
    n_w = collections.Counter(r["conjunto"] for r in INV_W.values())
    columnas = ["Paquete de Reglas", "Descripción", "Fichero / carpeta", "Nº reglas Linux", "Nº reglas Windows", "Versión", "Fecha"]
    for c, t in enumerate(columnas, 1):
        cab(s, 1, c, t, alto=2, fondo=GRIS, color="000000")
    cabecera_rs(s, 1, len(columnas) + 1, 1, 0)
    for c, k in enumerate(RS, len(columnas) + 1):
        s.cell(2, c).value = "RS%d · %s" % (NUM[k], RS[k][0])
    cab(s, 1, len(columnas) + len(RS) + 1, "URL", alto=2, fondo=GRIS, color="000000")
    marca = lambda claves: ["✔" if k in claves else "" for k in RS]
    wz, uni = ("wz_c0", "wz_c1", "wz_union"), ("wz_c1", "wz_union")
    filas = (
        ["Wazuh · reglas base", "Reglas que trae Wazuh y están activas (todas menos las de auditd; 0215-policy_rules.xml va excluido en ossec.conf)", "/var/ossec/ruleset/rules/*.xml", base, base, "Wazuh 4.14.7",
         "2026-09"] + marca(wz) + ["https://github.com/wazuh/wazuh"],
        ["Wazuh · reglas de auditd", "Reglas que trae Wazuh para la auditoría de Linux (en Windows no actúan)", "0365-auditd_rules.xml", auditd, "—",
         "Wazuh 4.14.7", "2026-09"] + marca(uni) + ["https://github.com/wazuh/wazuh"],
        ["SigmaHQ core", "Reglas Sigma principales. En Windows, las versiones traducidas por Hayabusa a los registros (varios ficheros por regla). "
         "En Linux, 5 de red solo con sensores", "rules/", n_l[S1], n_w[S1], "Linux: SigmaHQ ddf1d4f · Windows: hayabusa-rules c12b721", "2026-11-28"] + marca(("wz_core", "wz_ext", "wz_union", "vr_core", "vr_ext", "vr_sen")) +
        ["https://github.com/SigmaHQ/sigma"],
        ["SigmaHQ threat hunting", "Reglas Sigma de búsqueda de sospechas", "rules-threat-hunting/", n_l[S2], n_w[S2],
         "Linux: SigmaHQ ddf1d4f · Windows: hayabusa-rules c12b721", "2026-11-28"]
        + marca(("wz_th", "wz_ext", "wz_union", "vr_th", "vr_ext", "vr_sen")) + ["https://github.com/SigmaHQ/sigma"],
        ["Hayabusa", "Reglas propias del proyecto Hayabusa (solo Windows)", "hayabusa-rules/hayabusa", "—", n_w[S3], "commit c12b721", "2026-12-02"]
        + marca(("wz_hay", "wz_ext", "wz_union", "vr_hay", "vr_ext", "vr_sen")) + ["https://github.com/Yamato-Security/hayabusa-rules"],
    )
    for n, fila in enumerate(filas, 3):
        for c, v in enumerate(fila, 1):
            celda(s, n, c, v, ajustar=c in (2, 3))
    informativas = [sum(1 for r in inv.values() if r["conjunto"] == c and C3L.NIVEL.get(r.get("nivel"), 0) == 0)
                    for inv in (INV_L, INV_W) for c in TODOS]
    f = 3 + len(filas) + 1
    nota(s, f, "El número de reglas es el de ficheros de regla cargados. Incluye reglas «informational», que no avisan: Linux %d (core) y %d (hunting); "
               "Windows %d (core), %d (hunting) y %d (Hayabusa)." % (informativas[0], informativas[1], informativas[3], informativas[4], informativas[5]))
    f += 2
    for titulo, cuerpo in (
        ("WAZUH (HIDS con reglas de alarma)", (
            ("Versión del motor", "4.14.7 (servidor y agentes)"), ("Servidor", "Ubuntu Server 24.04 LTS (máquina virtual wazuh-server)"),
            ("Alertas que guarda", "nivel 3 o más (valor por defecto). Registro completo de eventos (logall_json) activado durante las mediciones"),
            ("Telemetría Linux", "auditd con 5 reglas de recogida (3_Configuracion/Wazuh/equipo_linux/auditd)"),
            ("Telemetría Windows", "Sysmon 15.22 con la configuración de SwiftOnSecurity, y los registros de Windows"))),
        ("VELOCIRAPTOR (recogida y análisis)", (
            ("Versión", "0.77.3 (servidor y clientes)"), ("Alarmas propias", "ninguna en este montaje"),
            ("Qué recoge en Linux", "audit.log (auditd) y sensor EBPF"), ("Qué recoge en Windows", "registros .evtx (incluido Sysmon) y sensores ETW"),
            ("Motor de las reglas externas", "función sigma() de Velociraptor 0.77.3, fuera de línea, para los datos de los DOS HIDS"))),
        ("RuleSets omitidos", (
            ("Velociraptor de fábrica", "no genera alertas"), ("Reglas propias", "ninguna: fuera del alcance del trabajo"),
            ("Reglas Sigma «informational»", "etiquetan eventos, no avisan"), ("Reglas obsoletas, de campañas concretas y plantillas", "fuera"))),
    ):
        cab(s, f, 1, titulo, ancho=3, fondo=AMARILLO)
        for n, (a, b) in enumerate(cuerpo, 1):
            celda(s, f + n, 1, a, negrita=True, fondo=GRIS)
            celda(s, f + n, 2, b)
            s.merge_cells(start_row=f + n, start_column=2, end_row=f + n, end_column=3)
        f += len(cuerpo) + 2
    cab(s, f, 1, "Niveles de severidad emparejados", ancho=3, fondo=AMARILLO)
    for c, t in enumerate(("Hoja", "Wazuh (rule.level)", "Reglas externas (Sigma)"), 1):
        cab(s, f + 1, c, t, fondo=GRIS, color="000000")
    for n, (w, texto, _) in enumerate(NIVELES, 2):
        for c, v in enumerate(("W>=%d, Ext>=%s" % (w, texto), "%d o más" % w, "%s o más" % texto), 1):
            celda(s, f + n, c, v)
    nota(s, f + 8, "Atención: las escalas de Wazuh y de Sigma no son equivalentes; se emparejan para poder leerlas juntas.", True, "C00000")
    anchos(s, [46, 62, 30, 12, 12, 15, 12] + [15] * len(RS) + [48])
    s.freeze_panes = "B3"


def hoja_tabla(wb, nombre, filas, ancho_max=60, notas=()):
    s = wb.create_sheet(nombre)
    for i, fila in enumerate(filas, 1):
        for j, v in enumerate(fila, 1):
            x = celda(s, i, j, v, ajustar=i > 1)
            if i == 1:
                x.fill, x.font, x.alignment = AMARILLO, fuente("7030A0", True), CENTRO
    for n, t in enumerate(notas):
        nota(s, len(filas) + 2 + n, t)
    for j in range(1, len(filas[0]) + 1):
        a = max(len(str(f[j - 1])) if j - 1 < len(f) and f[j - 1] is not None else 0 for f in filas[:200])
        s.column_dimensions[L(j)].width = max(9, min(ancho_max, a + 2))
    s.freeze_panes = "A2"
    return s


def hojas_anexas(wb, casos):
    tec = collections.OrderedDict()
    for so in SISTEMAS:
        for ata, r in sorted(casos[so].items()):
            tec.setdefault(r["_sub"], {"linux": [], "windows": []})[so].append(ata)
    filas = [["Technique", "Name", "Tactic Names", "#casos Linux", "#casos Windows", "Casos"]]
    for t in sorted(tec):
        filas.append([t, CORPUS.get(t, {}).get("nombre", ""), CORPUS.get(t, {}).get("tacticas", "").replace(";", ", "),
                      len(tec[t]["linux"]), len(tec[t]["windows"]), " ".join(tec[t]["linux"] + tec[t]["windows"])])
    hoja_tabla(wb, "Techniques", filas)


def visibilidad():
    """Rastro que queda de cada ataque (huellas), por sistema y tipo; Wazuh en Windows sin y con la vigilancia añadida."""
    ficheros = {"linux": (os.path.join(AF, "visibilidad_linux.csv"), ("wazuh", "vr_audit", "vr_ebpf")),
                "windows": (os.path.join(REPO, "_fases", "velociraptor-windows", "datos", "visibilidad_campana.csv"), ("wazuh", "vr_evtx", "vr_etw"))}
    sin = {x["tipo"]: int(x["huellas_vistas"]) for x in leer(os.path.join(AF, "visibilidad_windows_wazuh_sin_fim.csv"))
           if x["vigilancia_sobre_la_carpeta_de_ataques"] == "sin"}
    filas = [["Sistema", "Tipo de huella", "#huellas", "Wazuh (%)", "Velociraptor: solo registros (%)", "Velociraptor: registros + sensores (%)",
              "Wazuh con la vigilancia extra de la carpeta de ataques (%)"]]
    for so, (ruta, (w, e, o)) in ficheros.items():
        por = collections.defaultdict(dict)
        for r in leer(ruta):
            if r["iter"] == "1":
                por[(r["ata"], r["evaluador"], r["tipo"], r["patron"])][r["fuente"]] = int(r["visto"])
        t = collections.defaultdict(lambda: [0, 0, 0, 0])
        for (_a, _ev, tipo, _p), d in por.items():
            for clave in (tipo, "TOTAL"):
                t[clave][0] += d.get(w, 0)
                t[clave][1] += d.get(e, 0)
                t[clave][2] += int(bool(d.get(e, 0) or d.get(o, 0)))
                t[clave][3] += 1
        for tipo in sorted(t, key=lambda x: (x == "TOTAL", x)):
            vw, ve, vs, n = t[tipo]
            propio = sin.get(tipo, vw) if so == "windows" else vw
            filas.append([NOMBRE_SO[so], tipo.replace("_", " "), n, round(100 * propio / n, 1), round(100 * ve / n, 1), round(100 * vs / n, 1),
                          round(100 * vw / n, 1) if so == "windows" else "—"])
    return filas


def hojas_extra(wb):
    hoja_tabla(wb, "Rastro", visibilidad(), notas=(
        "Huella = acción concreta del ataque que debería quedar registrada (primera ejecución).",
        "En Windows se puso al agente de Wazuh una vigilancia en tiempo real de la carpeta de los ataques; la columna «Wazuh» es sin ella."))
    coste = leer(os.path.join(AF, "coste.csv"))
    filas = [["Sistema", "HIDS", "Qué se mide", "Eventos en 72 h", "MB por hora", "Eventos por hora"]]
    for r in coste:
        filas.append([NOMBRE_SO.get(r["sistema"], r["sistema"]), r["hids"].capitalize(), r["que"].replace("estadisticas", "estadísticas"), int(r["eventos"]), float(r["MB_por_hora"]),
                      float(r["eventos_por_hora"])])
    hoja_tabla(wb, "Volumen", filas, notas=(
        "Wazuh: lo que el servidor recibe del equipo vigilado. Velociraptor: lo que envían sus sensores (EBPF o ETW); además recoge los "
        "registros del sistema (audit.log o .evtx), que no se suman aquí.",))


def hojas_texto(wb):
    with open(os.path.join(AF, "requisitos_estudio_v2.csv"), encoding="utf-8-sig", newline="") as f:
        req = list(csv.reader(l for l in f if not l.startswith("# ")))
    cambios = (("la regla causal R1-R5", "la regla de pertenencia causal"), (": ver cobertura_p1_windows.csv", ""), (" (ver docs/datos.md)", ""),
               ("V1-V10 en PASS; ", ""), (" (C3)", ""))
    for fila in req:
        for j, v in enumerate(fila):
            for a, b in cambios:
                v = v.replace(a, b)
            fila[j] = v
    hoja_tabla(wb, "Requisitos", [["Requisito", "Wazuh", "Velociraptor", "Nota"]] + req[1:], 90)
    hoja_tabla(wb, "Leyenda", [["Término", "Qué significa", "Equivale en los trabajos de red a"]] + [list(x) for x in (
        ("Caso (ATA001–ATA109)", "Un ataque ejecutado, con su guion, ventana de tiempo y registros", "pcap"),
        ("Evento", "Registro que el HIDS recibe o guarda", "flujo"), ("rule.id", "Identificador de la regla que avisa", "SID"),
        ("RS1 … RS12", "Conjunto de reglas de cada columna (hoja RuleSets)", "RS1 … RS9"),
        ("C0 / C1", "Wazuh con sus reglas base / además con las de auditd (de fábrica)", "—"),
        ("Reglas externas", "Reglas públicas Sigma y Hayabusa, iguales para los dos HIDS", "—"),
        ("W>=n, Ext>=x", "Nivel mínimo de Wazuh y de las reglas externas que se cuenta en la hoja", "Priority / severity"),
        ("Ventana canónica", "La ejecución del ataque que se puntúa", "—"),
        ("Pertenencia causal", "Una alerta cuenta solo si la ha provocado el ataque", "alertas correlacionadas con el flujo de ataque"),
        ("#Correlated Alerts", "Una por regla y caso (o por regla y evento en actividad legítima)", "Flow-correlated alerts"),
        ("TPR / FPR / TNR", "Ataques detectados / actividad normal con alarma / sin alarma", "igual"),
        ("Precisión / F1 / GM", "Alarmas correctas / media armónica / media geométrica", "igual"),
        ("Operational Usability", "Falsas alarmas por cada detección (N/A si no detecta nada)", "igual"),
        ("Pruning", "Quitar reglas ruidosas y volver a medir", "igual"), ("N/A", "No aplica", "N/A"),
    )], 90)


def leeme(wb):
    s = wb.create_sheet("Leeme", 0)
    lineas = (
        ("Resultados del TFG · Detección de ataques locales (MITRE ATT&CK) con Wazuh y Velociraptor, en Linux y Windows", 13, True),
        ("Misma estructura que la plantilla de los trabajos de red, adaptada a HIDS (pcap = caso; flujo = evento; SID = rule.id).", 10, False),
        ("", 10, False),
        ("RuleSets · qué reglas usa cada columna RS1 a RS12, versiones y niveles.", 10, False),
        ("Tabla 3 (Legítimo) · 72 horas de actividad normal.", 10, False),
        ("T2 (At), T4 (Rend), T5 (Pru) · detección por técnica, métricas y poda; una de cada una por nivel de gravedad. Linux arriba, Windows abajo.", 10, False),
        ("Tabla 2 - Ataques detec (Imple) · los 109 casos uno a uno.   Techniques · técnicas cubiertas.", 10, False),
        ("(A) Ataques y (B) Legitimo · descripción de los datos y todas las alertas de cada columna.", 10, False),
        ("Rastro, Volumen · qué queda registrado de cada ataque y cuánto ocupa.   Requisitos y Leyenda.", 10, False),
        ("", 10, False),
        ("RS3 a RS6 son SOLO las reglas externas aplicadas a lo que guardó Wazuh; la suma con las reglas de Wazuh es RS7.", 10, True),
    )
    for i, (t, tam, negrita) in enumerate(lineas, 1):
        s.cell(i, 1, t).font = fuente(negrita=negrita, tam=tam)
    s.column_dimensions["A"].width = 130


def tabla1(destino):
    t1 = leer(os.path.join(HOJAS, "T1_clasificacion.csv"))
    with open(os.path.join(HOJAS, "T1_clasificacion.csv"), encoding="utf-8-sig", newline="") as f:
        crudo = list(csv.reader(l for l in f if not (l.startswith("# ") or l.startswith('"# '))))
    detalle = con_windows(crudo)
    titulos = detalle[0]
    i_est_l, i_est_w = titulos.index("estado_Linux"), titulos.index("estado_Windows")
    i_tec, i_sub, i_tac = titulos.index("id_tecnica"), titulos.index("id_subtecnica"), titulos.index("tactica")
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
        cab(s, 1, c, t)
    usadas = {so: {r["tecnica"] for r in leer(os.path.join(AF, "origen_ataques.csv")) if r["sistema"] == so} for so in SISTEMAS}
    i_plat = titulos.index("plataformas")
    ataques = {so_: collections.defaultdict(list) for so_ in SISTEMAS}
    for r in leer(os.path.join(AF, "origen_ataques.csv")):
        ataques[r["sistema"]][r["tecnica"]].append(r["ata"])
    for f in detalle[1:]:
        if clave(f) in usadas["linux"]:
            f[i_est_l] = "medida"
        elif "Linux" not in f[i_plat]:
            f[i_est_l] = "no aplica (técnica sin Linux)"
        if clave(f) not in usadas["windows"] and "Windows" not in f[i_plat]:
            f[i_est_w] = "no aplica (técnica sin Windows)"
        for so_, i_est, i_casos in (("linux", i_est_l, titulos.index("casos_Linux")), ("windows", i_est_w, titulos.index("casos_Windows"))):
            mios = " ".join(ataques[so_].get(clave(f), []))
            if mios:
                f[i_est], f[i_casos] = "medida", mios
            else:
                if f[i_est] == "medida":
                    f[i_est] = "cubierta por subtécnicas"
                if re.match(r"^ATA\d", str(f[i_casos])):
                    f[i_casos] = "—"
        for j, v in enumerate(f):
            f[j] = re.sub(r"fuera por la decision D14 \([^)]*\):", "fuera del laboratorio:", str(v))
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
    celda(s, fin + 1, 2, "TOTAL (con repetición entre tácticas)", negrita=True, fondo=CLARO)
    for c in range(3, 12):
        celda(s, fin + 1, c, "=SUM(%s2:%s%d)" % (L(c), L(c), fin), negrita=True, fondo=CLARO)
    unicos = list(CORPUS.values())
    celda(s, fin + 2, 2, "TOTAL sin repetición", negrita=True, fondo=CLARO)
    t_u = [r for r in unicos if r["es_subtecnica"] == "no"]
    s_u = [r for r in unicos if r["es_subtecnica"] != "no"]
    for c, v in enumerate((len(t_u), sum(r["host_eligible"] == "YES" for r in t_u), sum(r["host_eligible"] != "YES" for r in t_u),
                           len(s_u), sum(r["host_eligible"] == "YES" for r in s_u), sum(r["host_eligible"] != "YES" for r in s_u),
                           len(detalle) - 1, sum(1 for f in detalle[1:] if clave(f) in usadas["linux"]),
                           sum(1 for f in detalle[1:] if clave(f) in usadas["windows"])), 3):
        celda(s, fin + 2, c, v, negrita=True, fondo=CLARO)
    s.cell(fin + 4, 1, "MITRE ATT&CK Enterprise v19.1. «Host» = detectable desde el propio equipo. P1 = Collection, Exfiltration e Impact "
                       "(alcance del trabajo; las que salen en otras tácticas son compartidas con ellas); «con ataque» = ejecutada y medida.")
    anchos(s, [5, 36, 13, 16, 22, 15, 20, 24, 16, 22, 24])
    s.freeze_panes = "C2"
    hoja_tabla(wb, "P1 (detalle)", [[llano(c) for c in f] for f in detalle], 45)
    cols = ["tecnica_id", "nombre", "es_subtecnica", "tacticas", "plataformas", "data_components", "dc_host", "dc_red", "host_eligible", "priority"]
    hoja_tabla(wb, "Techniques", [cols] + [[r.get(c, "") for c in cols] for r in CORPUS.values()], 50)
    presentar(wb)
    apaisado(wb)
    wb.save(destino)
    for so in SISTEMAS:
        print("  P1 con ataque en %s: %d" % (so, sum(1 for f in detalle[1:] if clave(f) in usadas[so])))
    return len(t_u) + len(s_u), sum(r["host_eligible"] == "YES" for r in unicos), len(detalle) - 1


PRESENTACION = (("*mock*", "simulados"), ("*", ""), ("control de ART", "prueba de Atomic Red Team"), ("captura de entrada, custom contenido", "captura de entrada acotada, propio"),
                ("(co-locado)", "(atacante y víctima en la misma máquina)"), ("arnes ", "arnés "), ("linea de comandos", "línea de comandos"),
                ("de los DOS HIDS", "de los dos HIDS"), ("la columna RS8-RS11 son", "las columnas RS8-RS11 son"),
                ("502 acciones de la receta", "502 de las 504 acciones simuladas previstas"),
                ("8 técnicas P1 no factibles en Linux", "8 técnicas P1 (Collection, Exfiltration e Impact) no factibles en Linux"),
                ("sin audio/video/web publica/aplicacion vulnerable; simularlas seria inventar", "no hay audio, vídeo, web pública ni aplicación vulnerable"),
                ("ninguna subtecnica factible", "ninguna subtécnica factible"), ("Windows-only", "solo Windows"), ("dejaria", "dejaría"))
EXACTOS = {"p1_res": "Prioridad", "only_network_detection_v17": "Solo detectable por red (v17)", "network_detection_v17": "Detectable por red (v17)",
           "host_eligible_v191": "Detectable desde el equipo (v19.1)", "dc_host": "Fuentes de datos del equipo (n.º)",
           "dc_red": "Fuentes de datos de red (n.º)", "casos_Linux": "Casos Linux", "estado_Linux": "Estado Linux", "estado_Windows": "Estado Windows",
           "casos_Windows": "Casos o motivo (Windows)", "nota_desfase": "Nota (diferencias v17 / v19.1)", "no_factible": "no factible",
           "cubierta_parcial": "cubierta en parte", "cubierta_por_subtecnicas": "cubierta por subtécnicas"}


def presentar(wb):
    """Ultimo retoque de los textos que se leen: sin jerga interna ni marcas de formato."""
    for s in wb.worksheets:
        for fila in s.iter_rows():
            for c in fila:
                v = c.value
                if not isinstance(v, str) or v.startswith("="):
                    continue
                if s.title == "P1 (detalle)" and v in EXACTOS:
                    c.value = EXACTOS[v]
                    continue
                for a, b in PRESENTACION:
                    if a in v:
                        v = v.replace(a, b)
                if v != c.value:
                    c.value = v


def apaisado(wb):
    for s in wb.worksheets:
        s.page_setup.orientation = "landscape"
        s.page_setup.paperSize = s.PAPERSIZE_A4
        s.sheet_properties.pageSetUpPr.fitToPage = True
        s.page_setup.fitToWidth, s.page_setup.fitToHeight = 1, 0
        s.page_margins.left = s.page_margins.right = 0.3
        s.sheet_view.zoomScale = 85


def con_valores(ruta):
    """LibreOffice recalcula y guarda los resultados de las formulas, para que se vean en cualquier visor."""
    tmp = os.path.join(os.path.dirname(ruta), "_recalculado")
    os.makedirs(tmp, exist_ok=True)
    subprocess.run([SOFFICE, "--headless", "--norestore", "--convert-to", "xlsx", "--outdir", tmp, ruta], check=True, capture_output=True, timeout=600)
    os.replace(os.path.join(tmp, os.path.basename(ruta)), ruta)
    os.rmdir(tmp)


def main():
    os.makedirs(SALIDA, exist_ok=True)
    os.makedirs(DATOS, exist_ok=True)
    casos, datos, podas = {}, {}, {}
    for so in SISTEMAS:
        casos[so], t2 = casos_de(so)
        print(so, "casos:", len(casos[so]), flush=True)
        datos[so], m = datos_wazuh(so, casos[so], t2)
        print("  Wazuh: casos y falsas alarmas iguales a T2 y T3 v4", flush=True)
        datos[so].update(datos_externas(so, casos[so], m))
        anadir_union(so, datos[so], casos[so])
        print("  reglas externas: casos y falsas alarmas iguales al bloque reglas-externas", flush=True)
        podas[so] = {k: poda(d) for k, d in datos[so].items() if d is not None}
        comprobar_poda_wazuh(so, podas[so])
        print("  poda de Wazuh: igual a T5 v4", flush=True)

    wb = Workbook()
    wb.remove(wb.active)
    pos3 = hoja_t3(wb, datos)
    for i in range(len(NIVELES)):
        pos2 = hoja_t2(wb, i, casos, datos)
        hoja_t4(wb, i, pos2, pos3)
        hoja_t5(wb, i, podas)
    sep = wb.create_sheet("Separador")
    sep.sheet_properties.tabColor = "000000"
    hoja_imple(wb, casos, datos)
    hojas_anexas(wb, casos)
    otras = {}
    for r in leer(os.path.join(HOJAS, "T1_clasificacion.csv")):
        s = r["id_subtecnica"]
        otras[(r["id_tecnica"] + s) if s.startswith(".") else (s if s not in ("", "—") else r["id_tecnica"])] = r.get("otras_tacticas", "")
    hoja_ataques(wb, casos, datos, otras)
    hoja_legitimo(wb, datos)
    hojas_extra(wb)
    hojas_texto(wb)
    hoja_reglas(wb)
    leeme(wb)
    presentar(wb)
    apaisado(wb)
    ruta = os.path.join(SALIDA, LIBRO)
    wb.save(ruta)
    con_valores(ruta)

    resumen = [["sistema", "rs", "conjunto", "nivel_wazuh", "nivel_externas", "casos", "casos_TP", "alertas_TP", "correl_TP", "unidades_M",
                "unidades_FP", "alertas_FP", "correl_FP", "TPR", "FPR", "GM", "Precision", "F1", "Usabilidad", "Usabilidad_correl", "FP_por_hora"]]
    podas_csv = [["sistema", "rs", "conjunto", "nivel_wazuh", "variante", "GM", "pct_deteccion", "reglas_quitadas", "alertas_TP", "alertas_FP",
                  "Usabilidad"]]
    red = lambda v, n=6: "N/A" if v is None else round(v, n)
    for so in SISTEMAS:
        for k in RS:
            for i, (w, texto, _) in enumerate(NIVELES):
                d = datos[so][(k, i)]
                if d is None:
                    continue
                x = metricas(d)
                resumen.append([so, "RS%d" % NUM[k], RS[k][0], w, texto, x["casos"], x["casos_TP"], x["alertas_TP"], x["correl_TP"], x["unidades_M"],
                                x["unidades_FP"], x["alertas_FP"], x["correl_FP"], red(x["TPR"]), red(x["FPR"]), red(x["GM"]), red(x["Precision"]),
                                red(x["F1"]), red(x["Usabilidad"], 4), red(x["Usabilidad_correl"], 4), red(x["FP_por_hora"], 3)])
                for var, m in podas[so][(k, i)].items():
                    podas_csv.append([so, "RS%d" % NUM[k], RS[k][0], w, var, red(m["gm"]), red(m["pct"]), len(m["quitadas"]), m["alertas_tp"],
                                      m["a_fp"], red(m["usab"], 4)])
    for nombre, filas in (("t4_todas_las_herramientas.csv", resumen), ("t5_todas_las_herramientas.csv", podas_csv)):
        with open(os.path.join(DATOS, nombre), "w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows(filas)
    tabla1(os.path.join(SALIDA, TABLA1))
    con_valores(os.path.join(SALIDA, TABLA1))
    for so in SISTEMAS:
        print("  %s casos detectados (cualquier nivel):" % so, {k: sum(1 for c in datos[so][(k, 0)]["casos"].values() if c) for k in RS if datos[so][(k, 0)]})
        print("  %s casos detectados (W>=7 / medio):   " % so, {k: sum(1 for c in datos[so][(k, 2)]["casos"].values() if c) for k in RS if datos[so][(k, 2)]})
    print("hecho ->", ruta)


if __name__ == "__main__":
    main()
