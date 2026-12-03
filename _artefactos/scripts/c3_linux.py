#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_linux.py - bloque `reglas-externas`: capa C3 en las ventanas de ataque de LINUX (auditd), para Wazuh y Velociraptor.

Los dos HIDS leen los MISMOS bytes de auditd (Wazuh: `archives`, con el texto original en `full_log`; Velociraptor: `audit.log`
subido en cada ventana). De cada suceso de auditd (registros con el mismo numero de serie) salen, con la MISMA funcion:
  * `auditd`            un evento por registro (type=SYSCALL/EXECVE/PATH/...), campos tal cual (texto en hexadecimal decodificado)
  * `process_creation`  por cada execve: Image, CommandLine, CurrentDirectory, User, ProcessId, ParentProcessId y el padre
                        (ParentImage/ParentCommandLine) siguiendo los execve anteriores de la ventana
  * `file_event`        por cada PATH con nametype=CREATE: TargetFilename (ruta absoluta) e Image
Reglas: SigmaHQ `rules/linux` y `rules-threat-hunting/linux` de esas tres clases (commit fijado). Las de palabras sueltas sobre
syslog y las de red quedan fuera (no salen de auditd). Atribucion: `recuento_procedencia.Linux` y `recuento_regla` SIN cambios.
Fases como `c3_windows.py`. Uso: python c3_linux.py --fase eventos|sigma|rastro|contar --dir D:\\TFG-VMs\\c3\\linux [--datos ...]
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import glob
import gzip
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c3_sigma as CS                 # noqa: E402
import recuento_procedencia as P      # noqa: E402
import recuento_regla as R            # noqa: E402
import recuento_extraer as X          # noqa: E402
import recuento_contar as C           # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
RES = os.path.join(REPO, "Dataset", "Ataques", "Resultados")
FUENTES = ("wazuh", "velociraptor")
SIGMA = r"D:\TFG-VMs\material-sigma\sigma"
CONJ_DE_CARPETA = {"rules": "S1_sigma_core", "rules-threat-hunting": "S2_sigma_threat_hunting"}
CATEGORIAS = ("process_creation", "auditd", "file_event")
NIVEL = {"informational": 0, "low": 3, "medium": 7, "high": 10, "critical": 12}
UMBRALES = {"low+": 3, "medium+": 7, "high+": 10}
MARGEN_FIN = X.MARGEN_FIN
RE_REG = re.compile(r"(?=type=[A-Z_0-9]+ msg=audit\()")
RE_CAMPO = re.compile(r'(\w+)=("[^"]*"|\S+)')
HEX_DECODIFICABLE = re.compile(r"^(a\d+|name|proctitle|cwd|comm|exe|key|data|old-?\w*|new-?\w*)$")


# ------------------------------------------------------------------ ventanas y crudo
def ventanas():
    tags = sorted(t for t in os.listdir(os.path.join(RES, "Wazuh", "linux_v2", "Logs")) if re.match(r"ATA\d{3}_iter[12]$", t))
    return tags


def wazuh_origen(tag):
    if tag.startswith("ATA049"):
        return os.path.join(RES, "Wazuh", "linux_v4"), r"D:\TFG-VMs\repetir-windows-2026-12\linux\raw"
    return os.path.join(RES, "Wazuh", "linux_v2"), r"D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw"


def vr_origen(tag):
    if tag.startswith("ATA049"):
        return os.path.join(RES, "Velociraptor", "linux_v4", "cfgS"), r"D:\TFG-VMs\repetir-windows-2026-12\vr-linux\raw\cfgS"
    return os.path.join(RES, "Velociraptor", "linux_v1", "cfgS"), r"D:\TFG-VMs\ataques-velociraptor-linux-v1\raw\cfgS"


def tiempos(fuente, tag):
    base = (wazuh_origen if fuente == "wazuh" else vr_origen)(tag)[0]
    t = {}
    for l in open(os.path.join(base, "Logs", tag, "times.log"), encoding="utf-8"):
        k, _, v = l.strip().partition("=")
        t[k] = v
    return P.epoch(t["T0"]), P.epoch(t["T1"])


# ------------------------------------------------------------------ auditd -> eventos comunes (funciones puras)
def _valor(campo, v, tipo):
    if v.startswith('"') and v.endswith('"') and len(v) >= 2:
        return v[1:-1]
    if (re.fullmatch(r"[0-9A-F]+", v) and len(v) % 2 == 0 and HEX_DECODIFICABLE.match(campo)
            and not (tipo == "SYSCALL" and re.fullmatch(r"a\d+", campo))):
        try:
            return bytes.fromhex(v).decode("utf-8", "replace")
        except ValueError:
            return v
    return v


def registros(texto):
    """[(tipo, epoch, serie, {campo: valor})] de un texto de auditd (lineas de audit.log o `full_log` de Wazuh)."""
    out = []
    for trozo in RE_REG.split((texto or "").replace("\x1d", " ")):
        m = re.match(r"type=([A-Z_0-9]+) msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)", trozo.strip(), re.S)
        if not m:
            continue
        tipo, t, serie, resto = m.group(1), float(m.group(2)), int(m.group(3)), m.group(4)
        campos = {}
        for k, v in RE_CAMPO.findall(resto):
            if k not in campos:
                campos[k] = _valor(k, v, tipo)
        out.append((tipo, t, serie, campos))
    return out


def eventos_de_suceso(regs, padres, tag, ref):
    """Eventos comunes de un suceso (registros con la misma serie). `padres`: pid -> (Image, CommandLine) de execve anteriores."""
    if not regs:
        return []
    t = regs[0][1]
    sc = next((c for tp, _t, _s, c in regs if tp == "SYSCALL"), {})
    cwd = next((c.get("cwd", "") for tp, _t, _s, c in regs if tp == "CWD"), "")
    comun = {"_ventana": tag, "_ref": ref, "_t": t, "_pid": sc.get("pid", ""), "_ppid": sc.get("ppid", ""), "_exe": sc.get("exe", "")}
    out = []
    for tp, _t, _s, c in regs:
        ev = dict(c)
        ev.update(type=tp, _categoria="auditd", **comun)
        if "key" not in ev and sc.get("key"):
            ev["key"] = sc["key"]
        out.append(ev)
    ex = next((c for tp, _t, _s, c in regs if tp == "EXECVE"), None)
    if sc.get("syscall") in ("59", "322") and ex is not None:
        args = []
        for i in range(0, 256):
            if "a%d" % i not in ex:
                break
            args.append(ex["a%d" % i])
        img, cmd = sc.get("exe", ""), " ".join(args)
        pimg, pcmd = padres.get(sc.get("ppid"), ("", ""))
        out.append(dict(comun, _categoria="process_creation", Image=img, CommandLine=cmd, CurrentDirectory=cwd,
                        User=sc.get("UID", sc.get("uid", "")), ProcessId=sc.get("pid", ""), ParentProcessId=sc.get("ppid", ""),
                        LogonId=sc.get("ses", ""), ParentImage=pimg, ParentCommandLine=pcmd))
        padres[sc.get("pid")] = (img, cmd)
    for tp, _t, _s, c in regs:
        if tp == "PATH" and c.get("nametype") == "CREATE" and c.get("name"):
            n = c["name"]
            if not n.startswith("/"):
                n = os.path.normpath((cwd or "/").rstrip("/") + "/" + n).replace("\\", "/")
            out.append(dict(comun, _categoria="file_event", TargetFilename=n, Image=sc.get("exe", "")))
    return out


def linea_wazuh_de_suceso(regs, lineas_texto):
    """Linea de `archives` al estilo de Wazuh (para el lector de procedencia, que no se toca) a partir de un suceso de audit.log."""
    sc = next((c for tp, _t, _s, c in regs if tp == "SYSCALL"), {})
    cwd = next((c.get("cwd", "") for tp, _t, _s, c in regs if tp == "CWD"), "")
    t = regs[0][1]
    audit = {"type": regs[0][0], "id": str(regs[0][2])}
    for k_w, k_a in (("syscall", "syscall"), ("success", "success"), ("ppid", "ppid"), ("pid", "pid"), ("auid", "auid"),
                     ("uid", "uid"), ("session", "ses"), ("command", "comm"), ("exe", "exe"), ("key", "key")):
        if sc.get(k_a) is not None:
            audit[k_w] = sc[k_a]
    if cwd:
        audit["cwd"] = cwd
    iso = dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "+0000"
    return {"timestamp": iso, "agent": {"id": "001", "name": "victima-linux"}, "full_log": " ".join(lineas_texto),
            "data": {"audit": audit}, "location": "/var/log/audit/audit.log"}


def _sucesos_de_auditlog(rutas, t_ini, t_fin):
    """[(regs, lineas)] del audit.log (varios ficheros, gz), en [t_ini, t_fin], agrupando por serie y en orden."""
    grupos = collections.OrderedDict()
    for r in rutas:
        with gzip.open(r, "rt", encoding="utf-8", errors="replace") as fh:
            for l in fh:
                l = l.rstrip("\n")
                m = re.search(r"msg=audit\((\d+\.\d+):(\d+)\)", l)
                if not m or not (t_ini <= float(m.group(1)) <= t_fin):
                    continue
                k = (float(m.group(1)), int(m.group(2)))
                grupos.setdefault(k, []).append(l.replace("\x1d", " "))
    out = []
    for k in sorted(grupos):
        regs = registros("\n".join(grupos[k]))
        if regs:
            out.append((regs, grupos[k]))
    return out


# ------------------------------------------------------------------ fases
def f_eventos(d):
    for fuente in FUENTES:
        raw = os.path.join(d, "raw_" + fuente)
        os.makedirs(raw, exist_ok=True)
        tot = 0
        with open(os.path.join(d, "eventos_%s.jsonl" % fuente), "w", encoding="utf-8") as fe:
            for tag in ventanas():
                t0, t1 = tiempos(fuente, tag)
                dst = os.path.join(raw, "%s_archives_001.jsonl.gz" % tag)
                padres, n = {}, 0
                with gzip.GzipFile(dst, "wb", mtime=0) as gz:
                    if fuente == "wazuh":
                        _, wraw = wazuh_origen(tag)
                        lineas = []
                        for p in sorted(glob.glob(os.path.join(wraw, "%s_archives_001*.jsonl.gz" % tag))):
                            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                                lineas += [l.rstrip("\n") for l in fh if l.strip()]
                        sucesos = []
                        for i, l in enumerate(lineas):
                            gz.write((l + "\n").encode("utf-8"))
                            try:
                                dd = json.loads(l, strict=False)
                            except ValueError:
                                continue
                            if (dd.get("data") or {}).get("audit"):
                                regs = registros(dd.get("full_log", ""))
                                if regs:
                                    sucesos.append((regs[0][1], regs[0][2], i, regs))
                        for _t, _s, i, regs in sorted(sucesos, key=lambda x: (x[0], x[1])):
                            for ev in eventos_de_suceso(regs, padres, tag, i):
                                fe.write(json.dumps(ev, ensure_ascii=False) + "\n")
                                n += 1
                    else:
                        _, vraw = vr_origen(tag)
                        rutas = sorted(glob.glob(os.path.join(vraw, tag, "audit.log*.gz")), reverse=True)  # .1 (antiguo) primero
                        for i, (regs, lineas) in enumerate(_sucesos_de_auditlog(rutas, t0 - 60, t1 + 120)):
                            gz.write((json.dumps(linea_wazuh_de_suceso(regs, lineas), ensure_ascii=False) + "\n").encode("utf-8"))
                            for ev in eventos_de_suceso(regs, padres, tag, i):
                                fe.write(json.dumps(ev, ensure_ascii=False) + "\n")
                                n += 1
                tot += n
                print(fuente, tag, n, flush=True)
        print("FUENTE", fuente, "eventos", tot, flush=True)


def reglas_linux():
    import yaml
    out, inv = [], {}
    for carpeta, conj in CONJ_DE_CARPETA.items():
        for f in sorted(glob.glob(os.path.join(SIGMA, carpeta, "linux", "**", "*.yml"), recursive=True)):
            doc = next(yaml.safe_load_all(open(f, encoding="utf-8")))
            ls = doc.get("logsource") or {}
            cat = ls.get("category") or ls.get("service")
            if cat not in CATEGORIAS:
                continue
            out.append(f)
            inv[doc["id"]] = {"id": doc["id"], "conjunto": conj, "nivel": doc.get("level"), "titulo": doc.get("title"),
                              "fichero": os.path.relpath(f, SIGMA).replace("\\", "/"), "categoria": cat}
    return out, inv


def f_sigma(d):
    fs, inv = reglas_linux()
    json.dump(inv, open(os.path.join(d, "inventario_reglas_linux.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=0)
    for fuente in FUENTES:
        sal = os.path.join(d, "avisos_%s.jsonl" % fuente)
        rc, nc, nf = CS.ejecutar(os.path.join(d, "eventos_%s.jsonl" % fuente), fs, sal, plataforma="linux")
        print("SIGMA", fuente, "reglas", len(fs), "campos", nc, "fuentes", nf, "rc", rc, "avisos", sum(1 for _ in open(sal, "rb")), flush=True)


def f_rastro(d):
    inv = json.load(open(os.path.join(d, "inventario_reglas_linux.json"), encoding="utf-8"))
    ventanas_todas = []
    for fuente in FUENTES:
        raw = os.path.join(d, "raw_" + fuente)
        avisos = collections.defaultdict(list)
        for l in open(os.path.join(d, "avisos_%s.jsonl" % fuente), encoding="utf-8"):
            a = json.loads(l)
            avisos[a["_ventana"]].append(a)
        for tag in ventanas():
            t0, t1 = tiempos(fuente, tag)
            fin = t1 + MARGEN_FIN
            with gzip.open(os.path.join(raw, "%s_archives_001.jsonl.gz" % tag), "rt", encoding="utf-8", errors="replace") as fh:
                lineas = fh.read().split("\n")
            vistos = set()
            with gzip.GzipFile(os.path.join(raw, "%s_alerts_001.jsonl.gz" % tag), "wb", mtime=0) as gz:
                for a in avisos.get(tag, []):
                    ir = inv.get(a["regla_id"])
                    if not ir or NIVEL.get(a.get("nivel") or ir["nivel"], 0) == 0:
                        continue
                    k = (a["regla_id"], a["_ref"])          # una regla avisa una vez por suceso (aunque case varios registros)
                    if k in vistos:
                        continue
                    vistos.add(k)
                    base = json.loads(lineas[int(a["_ref"])], strict=False)
                    base["rule"] = {"id": ir["id"], "level": NIVEL.get(a.get("nivel") or ir["nivel"], 0),
                                    "description": a.get("regla") or ir["titulo"], "groups": [ir["conjunto"], ir["id"]]}
                    gz.write((json.dumps(base, ensure_ascii=False) + "\n").encode("utf-8"))
            lector = P.Linux(raw, tag, fin)
            als = list(lector.alertas()) if lector.n_raices == 1 else []
            if lector.n_raices != 1:
                print("AVISO %s %s: %d raices" % (fuente, tag, lector.n_raices), flush=True)
            for al in als:
                al["grupo"] = R.grupo_inicial("linux", al, lector.inicio, fin)
                al["seg"] = None if al["hora"] is None else round(al["hora"] - lector.inicio, 3)
                al["conjunto"] = al["grupos"].split(",")[0]
                al["fuente"] = fuente
            ventanas_todas.append({"tag": tag, "fuente": fuente, "guion": X.guion_de("linux", tag), "alertas": als,
                                   "raices": lector.n_raices})
            print("RASTRO", fuente, tag, len(als), flush=True)
    for fuente in FUENTES:
        for conj in set(CONJ_DE_CARPETA.values()):
            R.aplicar_fondo([{"tag": v["tag"], "plataforma": "linux", "alertas": [a for a in v["alertas"] if a["conjunto"] == conj]}
                             for v in ventanas_todas if v["fuente"] == fuente])
    for v in ventanas_todas:
        X.marcar_momentos(v["alertas"])
    cand = collections.OrderedDict()
    with gzip.GzipFile(os.path.join(d, "rastro.jsonl.gz"), "wb", mtime=0) as gz:
        for v in ventanas_todas:
            for al in v["alertas"]:
                fila = {k: al[k] for k in ("ts", "rule_id", "nivel", "grupos", "descripcion", "tipo", "origen", "orden", "seg",
                                           "rutas", "objeto", "texto_guion", "grupo", "conjunto", "fuente")}
                fila.update(tag=v["tag"], plataforma="linux", guion=v["guion"], programas=sorted(al["programas"]))
                if al["grupo"] == "R5_candidato":
                    fila["candidato"] = X.id_candidato("linux", v["guion"], al)
                    if fila["candidato"] not in cand:
                        quien = X.ORIGEN_LLANO[al["origen"]]
                        if al["origen"] in ("GUION", "ARBOL", "DELEGADO", "SISTEMA") and al["orden"]:
                            quien += " [%s]" % al["orden"][:220]
                        cuando = "sin hora" if al["seg"] is None else "%+.0f s desde el arranque del guion" % al["seg"]
                        cand[fila["candidato"]] = {"id": fila["candidato"], "sistema": "linux", "guion": v["guion"],
                                                   "aviso": al["descripcion"], "objeto": " ".join(al["objeto"].split())[:1300],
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


def f_contar(d, datos):
    with gzip.open(os.path.join(d, "rastro.jsonl.gz"), "rt", encoding="utf-8") as fh:
        rastro = [json.loads(l) for l in fh]
    lw = os.path.join(REPO, "_fases", "recuento-wazuh", "datos")
    todos = {f["guion"].strip() for f in C.leer_csv(os.path.join(lw, "listas_evaluador1.csv"))}
    guiones = {X.guion_de("linux", t) for t in ventanas()}
    l1 = C.leer_lista(os.path.join(lw, "listas_evaluador1.csv"), todos)
    l2 = C.leer_lista(os.path.join(lw, "listas_evaluador2.csv"), todos)
    listas = {"principal": {g: l1[g] & l2[g] for g in guiones}, "alta": {g: l1[g] | l2[g] for g in guiones}, "originales": {}}
    ids = {f["candidato"] for f in rastro if f["grupo"] == "R5_candidato"}
    juicios = (C.leer_juicios(os.path.join(datos, "juicios_evaluador1.csv"), ids),
               C.leer_juicios(os.path.join(datos, "juicios_evaluador2.csv"), ids)) if ids else ({}, {})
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


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fase", required=True, choices=("eventos", "sigma", "rastro", "contar"))
    ap.add_argument("--dir", required=True)
    ap.add_argument("--datos", default="")
    a = ap.parse_args(argv)
    os.makedirs(a.dir, exist_ok=True)
    {"eventos": f_eventos, "sigma": f_sigma, "rastro": f_rastro}.get(a.fase, lambda d: f_contar(d, a.datos))(a.dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
