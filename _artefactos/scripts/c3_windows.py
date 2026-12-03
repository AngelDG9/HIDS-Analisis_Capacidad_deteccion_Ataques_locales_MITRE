#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_windows.py - bloque `reglas-externas`: capa C3 en las ventanas de ataque de WINDOWS, para Wazuh y para Velociraptor.

Fases (cada una deja sus ficheros en --dir; se pueden repetir por separado):
  eventos  108 ventanas x 2 fuentes -> eventos comunes (`c3_eventos.py`) + `raw_<fuente>/<tag>_archives_002.jsonl.gz`
           (Wazuh: el `archives` original; Velociraptor: los .evtx convertidos al formato de Wazuh, para el lector de procedencia)
  sigma    el motor `sigma()` de Velociraptor con S1+S2+S3 sobre cada fuente (`c3_sigma.py`)
  rastro   cada aviso -> linea de alerta al estilo de Wazuh -> lector de procedencia y regla R1-R5 del recuento (SIN cambios:
           `recuento_procedencia.Windows`, `recuento_regla`) -> fondo por (fuente, conjunto) -> candidatos para los evaluadores
  contar   con las listas (R3) y los juicios (R5) de los dos evaluadores: casos detectados por fuente, conjunto y umbral
Niveles de Sigma -> numero (para guardar en `rule.level`): informational 0, low 3, medium 7, high 10, critical 12.
Uso: python c3_windows.py --fase eventos|sigma|rastro|contar --dir D:\\TFG-VMs\\c3\\windows [--datos <carpeta de juicios>]
"""
from __future__ import annotations

import argparse
import collections
import csv
import gzip
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c3_eventos as E                # noqa: E402
import c3_sigma as CS                 # noqa: E402
import recuento_procedencia as P      # noqa: E402
import recuento_regla as R            # noqa: E402
import recuento_extraer as X          # noqa: E402
import recuento_contar as C           # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
VR_OUT = os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Velociraptor", "windows_v1")
VR_RAW = r"D:\TFG-VMs\vr-windows-campana\raw"
WAZUH = {"v2": (os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", "windows_v2"), r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw"),
         "v4": (os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Wazuh", "windows_v4"), r"D:\TFG-VMs\repetir-windows-2026-12\raw")}
REPETIDOS_V4 = {"ATA058", "ATA078", "ATA080", "ATA091", "ATA098", "ATA099", "ATA100", "ATA101", "ATA102", "ATA106"}
HAYABUSA = r"D:\TFG-VMs\material-sigma\hayabusa\hayabusa-rules"
INVENTARIO = r"D:\TFG-VMs\c3\inventario_reglas.json"
CONJUNTOS = ("S1_sigma_core", "S2_sigma_threat_hunting", "S3_hayabusa")
NIVEL = {"informational": 0, "low": 3, "medium": 7, "high": 10, "critical": 12}
UMBRALES = {"low+": 3, "medium+": 7, "high+": 10}
# velociraptor_etw = los .evtx de Velociraptor MAS su ojo propio (ETW traducido al esquema de Sysmon, c3_eventos.etw_a_sysmon)
FUENTES = ("wazuh", "velociraptor", "velociraptor_etw")
MARGEN_FIN = X.MARGEN_FIN


def ep(s):
    return P.epoch(s)


def ventanas():
    return sorted(t for t in os.listdir(os.path.join(VR_OUT, "Logs")) if "_iter" in t)


def tiempos(fuente, tag):
    if fuente in ("velociraptor", "velociraptor_etw"):
        lj = json.load(open(os.path.join(VR_OUT, "Logs", tag, "lanzamiento.json"), encoding="utf-8"))
        return ep(lj["t0"]), ep(lj["t1"])
    out, _ = WAZUH["v4" if tag.split("_")[0] in REPETIDOS_V4 else "v2"]
    lj = json.load(open(os.path.join(out, "Logs", tag, "lanzamiento.json"), encoding="utf-8"))
    return ep(lj["t0"]), ep(lj["t1"])


def inventario():
    return {r["id"]: r for r in json.load(open(INVENTARIO, encoding="utf-8"))}


def anadir_origen(inv):
    """`origen` = id de la regla ORIGINAL de SigmaHQ (campo `related: derived` de Hayabusa): las variantes Sysmon/Security
    son la misma regla. En las propias de Hayabusa, su id."""
    import yaml
    for r in inv.values():
        if r["conjunto"] in ("S1_sigma_core", "S2_sigma_threat_hunting"):
            doc = next(yaml.safe_load_all(open(os.path.join(HAYABUSA, r["fichero"]), encoding="utf-8")))
            rel = [x.get("id") for x in (doc.get("related") or []) if x.get("type") == "derived"]
            r["origen"] = rel[0] if rel else r["id"]
    return inv


def reglas_de_conjuntos(inv):
    return [os.path.join(HAYABUSA, r["fichero"]) for r in inv.values() if r["conjunto"] in CONJUNTOS]


# ------------------------------------------------------------------ fase eventos
ESQUEMA = r"D:\TFG-VMs\c3\esquema_campos_evtx.json"
SOLO = None          # --solo wazuh|velociraptor: rehacer eventos y sigma de una fuente


def f_eventos(d):
    esquema = E.cargar_esquema(ESQUEMA) if os.path.isfile(ESQUEMA) else {}
    for fuente in [f for f in FUENTES if SOLO in (None, f)]:
        raw = os.path.join(d, "raw_" + fuente)
        os.makedirs(raw, exist_ok=True)
        n_total = 0
        with open(os.path.join(d, "eventos_%s.jsonl" % fuente), "w", encoding="utf-8") as fe:
            for tag in ventanas():
                t0, t1 = tiempos(fuente, tag)
                dst = os.path.join(raw, "%s_archives_002.jsonl.gz" % tag)
                n = 0
                if fuente == "velociraptor_etw":
                    n = _eventos_etw(d, tag, t0, t1, dst, fe)
                elif fuente == "wazuh":
                    _, wraw = WAZUH["v4" if tag.split("_")[0] in REPETIDOS_V4 else "v2"]
                    org = os.path.join(wraw, "%s_archives_002.jsonl.gz" % tag)
                    # copia con los valores de `data.win.eventdata` DESESCAPADOS (igual que ve el motor); misma linea por linea
                    with gzip.open(org, "rt", encoding="utf-8", errors="replace") as fh, gzip.GzipFile(dst, "wb", mtime=0) as gz:
                        for i, l in enumerate(fh):
                            l = l.rstrip("\n")
                            try:
                                d0 = json.loads(l, strict=False)
                            except ValueError:
                                gz.write((l + "\n").encode("utf-8"))
                                continue
                            e = E.de_wazuh(d0, tag)          # ANTES de tocar d0 (se desescapa una sola vez)
                            if e and esquema:
                                E.restaurar_campos(e, esquema)   # campos con `-` que Wazuh no guarda
                            w = (d0.get("data") or {}).get("win") or {}
                            if isinstance(w.get("eventdata"), dict):
                                w["eventdata"] = {k: E.desescapar_wazuh(v) for k, v in w["eventdata"].items()}
                            gz.write((json.dumps(d0, ensure_ascii=False) + "\n").encode("utf-8"))
                            if e:
                                e["_ref"] = i
                                fe.write(json.dumps(e, ensure_ascii=False) + "\n")
                                n += 1
                else:
                    with gzip.GzipFile(dst, "wb", mtime=0) as gz:
                        for i, e in enumerate(E.vr_evtx(os.path.join(VR_RAW, tag, "evtx"), t0 - 60, t1 + 120, os.path.join(d, "tmp"), tag)):
                            gz.write((json.dumps(E.a_archivo_wazuh(e), ensure_ascii=False) + "\n").encode("utf-8"))
                            e["_ref"] = i
                            fe.write(json.dumps(e, ensure_ascii=False) + "\n")
                            n += 1
                n_total += n
                print(fuente, tag, n, flush=True)
        print("FUENTE", fuente, "eventos", n_total, flush=True)


_EVTX_VR = None


def _eventos_etw(d, tag, t0, t1, dst, fe):
    """Eventos de la ventana: los del .evtx de Velociraptor (ya convertidos) + los de ETW traducidos a Sysmon."""
    global _EVTX_VR
    if _EVTX_VR is None:
        _EVTX_VR = collections.defaultdict(list)
        for l in open(os.path.join(d, "eventos_velociraptor.jsonl"), encoding="utf-8"):
            e = json.loads(l)
            _EVTX_VR[e["_ventana"]].append(e)
    evtx = sorted(_EVTX_VR.get(tag, []), key=lambda e: e["_ref"])
    procs = collections.defaultdict(list)            # pid -> [(t, guid)] de los inicios de proceso de Sysmon
    for e in evtx:
        if e["System"]["EventID"]["Value"] == 1 and "Sysmon" in e["System"]["Channel"]:
            ed = e["EventData"]
            procs[str(ed.get("ProcessId", ""))].append((e["System"]["TimeCreated"]["SystemTime"], ed.get("ProcessGuid", ""),
                                                        ed.get("Image", ""), ed.get("User", "")))

    def _ultimo(pid, t):
        c = [x for x in procs.get(str(pid), []) if x[0] <= t + 2]
        return max(c) if c else None

    def guid_de(pid, t):
        u = _ultimo(pid, t)
        return u[1] if u else ""

    def imagen_de(pid, t):
        u = _ultimo(pid, t)
        return (u[2], u[3]) if u else ("", "")
    sinteticos = []
    for sensor in ("Windows.ETW.KernelFile", "Windows.ETW.KernelNetwork", "Windows.ETW.DNS"):
        p = os.path.join(VR_RAW, tag, sensor + ".jsonl.gz")
        if not os.path.isfile(p):
            continue
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            for l in fh:
                try:
                    e = E.etw_a_sysmon(json.loads(l), sensor, guid_de, tag, imagen_de)
                except (ValueError, TypeError):
                    continue
                if e and t0 - 60 <= e["System"]["TimeCreated"]["SystemTime"] <= t1 + 120:
                    sinteticos.append(e)
    n = 0
    with gzip.GzipFile(dst, "wb", mtime=0) as gz:
        for i, e in enumerate(evtx + sinteticos):
            e = dict(e, _ref=i, _fuente="velociraptor_etw")
            gz.write((json.dumps(E.a_archivo_wazuh(e), ensure_ascii=False) + "\n").encode("utf-8"))
            fe.write(json.dumps(e, ensure_ascii=False) + "\n")
            n += 1
    return n


# ------------------------------------------------------------------ fase sigma
def f_sigma(d):
    inv = inventario()
    fs = reglas_de_conjuntos(inv)
    for fuente in [f for f in FUENTES if SOLO in (None, f)]:
        rc, nc, nf = CS.ejecutar(os.path.join(d, "eventos_%s.jsonl" % fuente), fs, os.path.join(d, "avisos_%s.jsonl" % fuente))
        n = sum(1 for _ in open(os.path.join(d, "avisos_%s.jsonl" % fuente), "rb"))
        print("SIGMA", fuente, "reglas", len(fs), "campos", nc, "fuentes", nf, "rc", rc, "avisos", n, flush=True)


# ------------------------------------------------------------------ fase rastro
def origen_sigma(inv_regla):
    """Id de la regla ORIGINAL de SigmaHQ (las variantes Sysmon/Security de Hayabusa son la misma regla); si no, la de Hayabusa."""
    return inv_regla.get("origen") or inv_regla["id"]


_PATRONES = {}


def patron_de_regla(inv, hid):
    """Expresion con los textos que la regla busca en el texto del guion (ScriptBlockText/Payload/ContextInfo), para ensenar
    al evaluador las lineas que la disparan (igual que el recuento de Wazuh con sus reglas de texto)."""
    if hid in _PATRONES:
        return _PATRONES[hid]
    import re
    import yaml
    trozos = []
    r = inv.get(hid)
    if r:
        doc = next(yaml.safe_load_all(open(os.path.join(HAYABUSA, r["fichero"]), encoding="utf-8")))

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    campo, *mods = str(k).split("|")
                    if campo in ("ScriptBlockText", "Payload", "ContextInfo", "HostApplication"):
                        vals = v if isinstance(v, list) else [v]
                        for x in vals:
                            if isinstance(x, str) and x.strip():
                                trozos.append(x if "re" in mods else re.escape(x))
                    elif isinstance(v, (dict, list)):
                        walk(v)
            elif isinstance(o, list):
                for x in o:
                    walk(x)
        walk({k: v for k, v in (doc.get("detection") or {}).items() if k != "condition"})
    _PATRONES[hid] = "|".join(trozos) if trozos else ""
    return _PATRONES[hid]


def f_rastro(d):
    import yaml
    inv = inventario()
    # id original de SigmaHQ (campo `related: derived`) para juntar variantes
    anadir_origen(inv)
    ventanas_todas = []
    for fuente in FUENTES:
        raw = os.path.join(d, "raw_" + fuente)
        lineas = {}
        avisos = collections.defaultdict(list)
        for l in open(os.path.join(d, "avisos_%s.jsonl" % fuente), encoding="utf-8"):
            a = json.loads(l)
            avisos[a["_ventana"]].append(a)
        for tag in ventanas():
            t0, t1 = tiempos(fuente, tag)
            fin = t1 + MARGEN_FIN
            arch = os.path.join(raw, "%s_archives_002.jsonl.gz" % tag)
            with gzip.open(arch, "rt", encoding="utf-8", errors="replace") as fh:
                lineas = fh.read().split("\n")
            with gzip.GzipFile(os.path.join(raw, "%s_alerts_002.jsonl.gz" % tag), "wb", mtime=0) as gz:
                for a in avisos.get(tag, []):
                    ir = inv.get(a["regla_id"])
                    if not ir or ir["conjunto"] not in CONJUNTOS:
                        continue
                    # nivel `informational`: segun la especificacion de Sigma son reglas para ENRIQUECER eventos, «no case or
                    # alerting should be triggered»; no son avisos y no se cuentan (declarado en el plan)
                    if NIVEL.get(a.get("nivel") or ir["nivel"], 0) == 0:
                        continue
                    base = json.loads(lineas[int(a["_ref"])], strict=False)
                    base["rule"] = {"id": origen_sigma(ir), "level": NIVEL.get(a.get("nivel") or ir["nivel"], 0),
                                    "description": a.get("regla") or ir["titulo"], "groups": [ir["conjunto"], ir["id"]]}
                    base["timestamp"] = E.a_archivo_wazuh(a)["timestamp"]
                    gz.write((json.dumps(base, ensure_ascii=False) + "\n").encode("utf-8"))
            lector = P.Windows(raw, tag, fin)
            if lector.n_raices != 1:
                print("AVISO %s %s: %d procesos del guion" % (fuente, tag, lector.n_raices), flush=True)
            als = list(lector.alertas()) if lector.n_raices == 1 else []
            for al in als:
                al["grupo"] = R.grupo_inicial("windows", al, lector.inicio, fin)
                al["seg"] = None if al["hora"] is None else round(al["hora"] - lector.inicio, 3)
                al["conjunto"] = al["grupos"].split(",")[0]
                al["fuente"] = fuente
            ventanas_todas.append({"tag": tag, "plataforma": "windows", "fuente": fuente, "guion": X.guion_de("windows", tag),
                                   "inicio": lector.inicio, "fin": fin, "alertas": als, "raices": lector.n_raices})
            print("RASTRO", fuente, tag, len(als), flush=True)
    # fondo (R5): por fuente y conjunto, como si cada combinacion fuera su propio recuento
    for fuente in FUENTES:
        for conj in CONJUNTOS:
            sub = [{"tag": v["tag"], "plataforma": "windows", "alertas": [a for a in v["alertas"] if a["conjunto"] == conj]}
                   for v in ventanas_todas if v["fuente"] == fuente]
            R.aplicar_fondo(sub)
    for v in ventanas_todas:
        X.marcar_momentos(v["alertas"])
    cand = collections.OrderedDict()
    with gzip.GzipFile(os.path.join(d, "rastro.jsonl.gz"), "wb", mtime=0) as gz:
        for v in ventanas_todas:
            for al in v["alertas"]:
                fila = {k: al[k] for k in ("ts", "rule_id", "nivel", "grupos", "descripcion", "tipo", "origen", "orden", "seg",
                                           "rutas", "objeto", "texto_guion", "grupo", "conjunto", "fuente")}
                fila.update(tag=v["tag"], plataforma="windows", guion=v["guion"], programas=sorted(al["programas"]))
                if al["grupo"] == "R5_candidato":
                    fila["candidato"] = X.id_candidato("windows", v["guion"], al)
                    if fila["candidato"] not in cand:
                        quien = X.ORIGEN_LLANO[al["origen"]]
                        if al["origen"] in ("GUION", "ARBOL", "DELEGADO", "SISTEMA") and al["orden"]:
                            quien += " [%s]" % al["orden"][:220]
                        cuando = "sin hora" if al["seg"] is None else "%+.0f s desde el arranque del guion" % al["seg"]
                        objeto = al["objeto"].split(" ", 1)[1] if al["texto_guion"] else al["objeto"]
                        if al["texto_guion"]:
                            hall = X.lineas_que_disparan(patron_de_regla(inv, al["grupos"].split(",")[1]), al["bloque"],
                                                         X.guion_original("windows", v["guion"]))
                            objeto = ("TEXTO DE GUION POWERSHELL; lineas que disparan la regla: " + " || ".join(hall)) if hall \
                                else "TEXTO DE GUION POWERSHELL (principio): " + objeto
                        cand[fila["candidato"]] = {"id": fila["candidato"], "sistema": "windows", "guion": v["guion"],
                                                   "aviso": al["descripcion"], "objeto": " ".join(objeto.split())[:1300],
                                                   "quien": " ".join(quien.split()), "cuando": cuando}
                fila["orden"] = fila["orden"][:600]
                gz.write((json.dumps(fila, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
    with open(os.path.join(d, "candidatos.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, ["id", "sistema", "guion", "aviso", "objeto", "quien", "cuando"])
        w.writeheader()
        w.writerows(sorted(cand.values(), key=lambda c: (c["guion"], c["id"])))
    for fuente in FUENTES:
        vs = [v for v in ventanas_todas if v["fuente"] == fuente]
        print("==", fuente, "ventanas", len(vs), "sin raiz unica", sum(1 for v in vs if v["raices"] != 1))
        print("  por grupo:", dict(collections.Counter(a["grupo"] for v in vs for a in v["alertas"]).most_common()))
    print("candidatos distintos:", len(cand))


# ------------------------------------------------------------------ fase contar
def f_contar(d, datos):
    with gzip.open(os.path.join(d, "rastro.jsonl.gz"), "rt", encoding="utf-8") as fh:
        rastro = [json.loads(l) for l in fh]
    guiones = {X.guion_de("windows", t) for t in ventanas()}
    lw = os.path.join(REPO, "_fases", "recuento-wazuh", "datos")
    l1 = {g: v for g, v in C.leer_lista(os.path.join(lw, "listas_evaluador1.csv"), _todos_guiones(lw)).items() if g in guiones}
    l2 = {g: v for g, v in C.leer_lista(os.path.join(lw, "listas_evaluador2.csv"), _todos_guiones(lw)).items() if g in guiones}
    listas = {"principal": {g: l1[g] & l2[g] for g in guiones}, "alta": {g: l1[g] | l2[g] for g in guiones}, "originales": {}}
    ids = {f["candidato"] for f in rastro if f["grupo"] == "R5_candidato"}
    juicios = (C.leer_juicios(os.path.join(datos, "juicios_evaluador1.csv"), ids),
               C.leer_juicios(os.path.join(datos, "juicios_evaluador2.csv"), ids))
    contadas = []
    for f in rastro:
        for variante in ("principal", "alta"):
            cuenta, motivo = C.decidir(f, variante, listas, juicios)
            if cuenta:
                contadas.append(dict(f, variante=variante, motivo=motivo))
    # ventana canonica = repeticion 1 (como en la metrica); la repeticion 2 sirve para comprobar la reproducibilidad
    det = collections.defaultdict(set)
    rep2 = collections.defaultdict(set)
    for f in contadas:
        for u, n in UMBRALES.items():
            if f["nivel"] >= n and f["tag"].endswith("_iter2"):
                for conj in (f["conjunto"], "TODOS"):
                    rep2[(f["fuente"], conj, f["variante"], u)].add(f["tag"].split("_")[0])
            if f["nivel"] >= n and f["tag"].endswith("_iter1"):
                det[(f["fuente"], f["conjunto"], f["variante"], u)].add(f["tag"].split("_")[0])
                det[(f["fuente"], "TODOS", f["variante"], u)].add(f["tag"].split("_")[0])
    with open(os.path.join(d, "casos_detectados.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["fuente", "conjunto", "variante", "umbral", "casos", "lista", "casos_rep2", "coinciden_rep1_rep2"])
        for k in sorted(set(det) | set(rep2)):
            w.writerow(list(k) + [len(det[k]), " ".join(sorted(det[k])), len(rep2[k]), len(det[k] & rep2[k])])
    with open(os.path.join(d, "avisos_contados.csv"), "w", encoding="utf-8", newline="") as fh:
        cols = ["fuente", "conjunto", "variante", "tag", "rule_id", "nivel", "descripcion", "grupo", "origen", "motivo", "objeto"]
        w = csv.DictWriter(fh, cols, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(contadas)
    for k in sorted(det):
        if k[2] == "principal":
            print(k, len(det[k]))


def _todos_guiones(lw):
    return {f["guion"].strip() for f in C.leer_csv(os.path.join(lw, "listas_evaluador1.csv"))}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fase", required=True, choices=("eventos", "sigma", "rastro", "contar"))
    ap.add_argument("--dir", required=True)
    ap.add_argument("--datos", default="")
    ap.add_argument("--solo", default=None, choices=("wazuh", "velociraptor", "velociraptor_etw"))
    a = ap.parse_args(argv)
    global SOLO
    SOLO = a.solo
    os.makedirs(a.dir, exist_ok=True)
    {"eventos": f_eventos, "sigma": f_sigma, "rastro": f_rastro}.get(a.fase, lambda d: f_contar(d, a.datos))(a.dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
