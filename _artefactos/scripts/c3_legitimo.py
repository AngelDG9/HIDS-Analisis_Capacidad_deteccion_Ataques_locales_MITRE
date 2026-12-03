#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_legitimo.py - bloque `reglas-externas`, paso E5: las MISMAS reglas (y el mismo motor) sobre las 72 h de actividad normal.

Fuentes (crudo ya guardado; solo lee):
  wazuh_windows   `archives` 17-19 nov (agente 002)          ventana 2026-11-17T00:00Z -> 2026-11-20T00:00Z
  wazuh_linux     `archives` 2-5 nov (agente 001)            ventana 2026-11-02T00:00Z -> 2026-11-05T00:00Z
  vr_linux        `audit.log` copiado de la victima          ventana 2026-11-25T00:00Z -> 2026-11-28T00:00Z
  vr_windows      `.evtx` subidos por Velociraptor (cuando exista la ventana; --vr-windows <carpeta crudo_vr> --t0 --t1)
Cada aviso (sin los de nivel `informational`) se atribuye por su ARBOL DE PROCESOS a quien lo causo:
  receta            desciende del cliente del simulador (GHOSTS: `ghosts.exe` / cliente de Linux)
  instrumentacion   desciende del latido/vigilante del laboratorio (`tfg_keepalive*`)
  hids              lo provoca el propio HIDS (agente de Wazuh, cliente de Velociraptor)
  sistema           el resto con proceso conocido
  sin_proceso       el evento no lleva proceso (p. ej. inicios de sesion)
Salidas en --dir: avisos por fuente, `falsas_alarmas.csv` (fuente, conjunto, umbral, origen, avisos, reglas distintas),
`reglas_en_normal.csv` (reglas que saltan en lo normal, para la lectura «regla que no salta en lo normal»).
Uso: python c3_legitimo.py --dir D:\\TFG-VMs\\c3\\legitimo [--fuentes wazuh_windows,wazuh_linux,vr_linux] [--fase eventos|sigma|resumen|todo]
"""
from __future__ import annotations

import argparse
import collections
import csv
import glob
import gzip
import io
import json
import os
import re
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c3_eventos as E                # noqa: E402
import c3_linux as CL                 # noqa: E402
import c3_sigma as CS                 # noqa: E402
import c3_windows as CW               # noqa: E402

VENTANAS = {
    "wazuh_windows": ("2026-11-17T00:00:00Z", "2026-11-20T00:00:00Z"),
    "wazuh_linux": ("2026-11-02T00:00:00Z", "2026-11-05T00:00:00Z"),
    "vr_linux": ("2026-11-25T00:00:00Z", "2026-11-28T00:00:00Z"),
}
FICHEROS = {
    "wazuh_windows": sorted(glob.glob(r"D:\TFG-VMs\legitimo-windows-2026-11-17\crudo\archives\ossec-archive-1[789].json.gz")),
    # el dia ANTERIOR (crudo completo del manager) solo para reconstruir los procesos que arrancaron antes de t0
    "wazuh_linux": [r"D:\TFG-VMs\crudo-linux\extract\archives\2026\Nov\ossec-archive-01.json.gz"] +
                   sorted(glob.glob(r"D:\TFG-VMs\legitimo-2026-11-02\denominador\ossec-archive-0[2345].json*")),
    "vr_linux": [r"D:\TFG-VMs\legitimo-vr-2026-11-25\evidencia\root_audit.tar.gz"],
}
NIVEL = CW.NIVEL
UMBRALES = CW.UMBRALES


def ep(s):
    return E.iso_a_epoch(s)


def _abrir(p):
    return gzip.open(p, "rt", encoding="utf-8", errors="replace") if p.endswith(".gz") else open(p, encoding="utf-8", errors="replace")


# ------------------------------------------------------------------ eventos
def eventos_windows_wazuh(fuente, fe):
    t0, t1 = (ep(x) for x in VENTANAS[fuente])
    n = 0
    for p in FICHEROS[fuente]:
        with _abrir(p) as fh:
            for i, l in enumerate(fh):
                if '"win"' not in l or '"002"' not in l:
                    continue
                try:
                    e = E.de_wazuh(json.loads(l, strict=False), fuente)
                except ValueError:
                    continue
                if e and t0 <= e["System"]["TimeCreated"]["SystemTime"] < t1:
                    e["_ref"] = "%s:%d" % (os.path.basename(p), i)
                    fe.write(json.dumps(e, ensure_ascii=False) + "\n")
                    n += 1
    return n


def eventos_windows_vr(carpeta_evtx, t0, t1, fe, tmp):
    n = 0
    for i, e in enumerate(E.vr_evtx(carpeta_evtx, t0, t1, tmp, "vr_windows")):
        e["_ref"] = i
        fe.write(json.dumps(e, ensure_ascii=False) + "\n")
        n += 1
    return n


def _lineas_audit_vr(p):
    with tarfile.open(p) as tf:
        for m in sorted(tf.getmembers(), key=lambda m: m.name):
            if m.isfile() and "audit.log" in m.name:
                for l in io.TextIOWrapper(tf.extractfile(m), encoding="utf-8", errors="replace"):
                    yield l.rstrip("\n")


PREVIO_S = 6 * 3600          # horas antes de t0 que se leen SOLO para reconstruir el arbol de procesos (sus avisos no cuentan)


def eventos_linux(fuente, fe):
    t0, t1 = (ep(x) for x in VENTANAS[fuente])
    t0 -= PREVIO_S
    sucesos = []
    if fuente == "wazuh_linux":
        for p in FICHEROS[fuente]:
            with _abrir(p) as fh:
                for i, l in enumerate(fh):
                    if '"audit"' not in l:
                        continue
                    try:
                        d = json.loads(l, strict=False)
                    except ValueError:
                        continue
                    if (d.get("agent") or {}).get("id") != "001" or not (d.get("data") or {}).get("audit"):
                        continue
                    regs = CL.registros(d.get("full_log", ""))
                    if regs and t0 <= regs[0][1] < t1:
                        sucesos.append((regs[0][1], regs[0][2], "%s:%d" % (os.path.basename(p), i), regs))
    else:
        grupos = collections.OrderedDict()
        for l in _lineas_audit_vr(FICHEROS[fuente][0]):
            m = re.search(r"msg=audit\((\d+\.\d+):(\d+)\)", l)
            if m and t0 <= float(m.group(1)) < t1:
                grupos.setdefault((float(m.group(1)), int(m.group(2))), []).append(l.replace("\x1d", " "))
        for k, ls in grupos.items():
            regs = CL.registros("\n".join(ls))
            if regs:
                sucesos.append((k[0], k[1], "%.3f:%d" % k, regs))
    padres, n = {}, 0
    for _t, _s, ref, regs in sorted(sucesos, key=lambda x: (x[0], x[1])):
        for ev in CL.eventos_de_suceso(regs, padres, fuente, ref):
            fe.write(json.dumps(ev, ensure_ascii=False) + "\n")
            n += 1
    return n


# ------------------------------------------------------------------ origen de cada aviso
def clase_de_texto(x):
    x = (x or "").lower()
    if "tfg_keepalive" in x:                       # antes que «ghosts»: el vigilante vive en la carpeta del cliente
        return "instrumentacion"
    if "ghosts" in x:
        return "receta"
    if "ossec-agent" in x or "wazuh" in x or "velociraptor" in x:
        return "hids"
    return None


def clase_de_cadena(textos):
    """Textos del proceso y de sus antecesores, del mas cercano al mas lejano: manda el PRIMERO que se reconoce (el simulador
    lo relanza el vigilante, y lo que lanza el simulador es receta, no instrumentacion)."""
    for x in textos:
        c = clase_de_texto(x)
        if c:
            return c
    return "sistema"


class ArbolWindows:
    def __init__(self, eventos):
        self.p = {}
        self.pid = collections.defaultdict(list)
        for e in eventos:
            s, d = e["System"], e["EventData"]
            if s["EventID"]["Value"] == 1 and "Sysmon" in s["Channel"]:
                g = d.get("ProcessGuid", "").strip("{}").lower()
                self.p[g] = (d.get("ParentProcessGuid", "").strip("{}").lower(), d.get("Image", ""), d.get("CommandLine", ""),
                             d.get("ParentImage", ""), d.get("ParentCommandLine", ""))
                try:
                    self.pid[int(d.get("ProcessId", "0"))].append((s["TimeCreated"]["SystemTime"], g))
                except ValueError:
                    pass

    def cadena(self, g):
        out, visto = [], set()
        while g in self.p and g not in visto:
            visto.add(g)
            pg, img, cmd, pimg, pcmd = self.p[g]
            out += [img, cmd, pimg, pcmd]
            g = pg
        return out

    def guid_de(self, e):
        d, s = e["EventData"], e["System"]
        for k in ("ProcessGuid", "SourceProcessGuid", "SourceProcessGUID"):
            if d.get(k):
                return d[k].strip("{}").lower()
        pid = None
        if s["EventID"]["Value"] == 4688 and d.get("NewProcessId", "").startswith("0x"):
            pid = int(d["NewProcessId"], 16)
        elif d.get("ProcessId", "").startswith("0x"):
            pid = int(d["ProcessId"], 16)
        elif s.get("Execution", {}).get("ProcessID", "").isdigit() and "PowerShell" in s["Channel"]:
            pid = int(s["Execution"]["ProcessID"])
        if pid is None:
            return None
        t = s["TimeCreated"]["SystemTime"]
        c = [(tt, g) for tt, g in self.pid.get(pid, []) if tt <= t + 2]
        return max(c)[1] if c else None

    def origen(self, e):
        g = self.guid_de(e)
        if not g:
            d = e["EventData"]
            txt = [d.get("Image", ""), d.get("CommandLine", ""), d.get("NewProcessName", ""), d.get("ParentProcessName", "")]
            return clase_de_cadena(txt) if any(txt) else "sin_proceso"
        cad = self.cadena(g)
        return clase_de_cadena(cad) if cad else "sistema"


class ArbolLinux:
    def __init__(self, eventos):
        self.p = {}
        for e in eventos:
            if e.get("_categoria") == "process_creation":
                self.p[e["ProcessId"]] = (e["ParentProcessId"], e["Image"], e["CommandLine"])

    def origen(self, e):
        pid = e.get("ProcessId") or e.get("_pid")
        if not pid:
            return "sin_proceso"
        out, visto, x = [e.get("_exe", ""), e.get("Image", ""), e.get("CommandLine", "")], set(), pid
        while x in self.p and x not in visto:
            visto.add(x)
            pp, img, cmd = self.p[x]
            out += [img, cmd]
            x = pp
        return clase_de_cadena(out)


# ------------------------------------------------------------------ fases
def plataforma(fuente):
    return "linux" if "linux" in fuente else "windows"


def f_eventos(d, fuentes, vr_win):
    for f in fuentes:
        with open(os.path.join(d, "eventos_%s.jsonl" % f), "w", encoding="utf-8") as fe:
            if f == "vr_windows":
                n = eventos_windows_vr(vr_win["evtx"], ep(vr_win["t0"]), ep(vr_win["t1"]), fe, os.path.join(d, "tmp"))
            elif plataforma(f) == "windows":
                n = eventos_windows_wazuh(f, fe)
            else:
                n = eventos_linux(f, fe)
        print("EVENTOS", f, n, flush=True)


def f_sigma(d, fuentes):
    inv_w = CW.inventario()
    fs_w = CW.reglas_de_conjuntos(inv_w)
    fs_l, inv_l = CL.reglas_linux()
    for f in fuentes:
        pl = plataforma(f)
        sal = os.path.join(d, "avisos_%s.jsonl" % f)
        rc, nc, nf = CS.ejecutar(os.path.join(d, "eventos_%s.jsonl" % f), fs_w if pl == "windows" else fs_l, sal, plataforma=pl)
        print("SIGMA", f, "rc", rc, "avisos", sum(1 for _ in open(sal, "rb")), flush=True)


def f_resumen(d, fuentes, vr_win):
    inv_w = CW.inventario()
    _, inv_l = CL.reglas_linux()
    filas, reglas_normal = [], []
    for f in fuentes:
        pl = plataforma(f)
        eventos = [json.loads(l) for l in open(os.path.join(d, "eventos_%s.jsonl" % f), encoding="utf-8")]
        arbol = ArbolWindows(eventos) if pl == "windows" else ArbolLinux(eventos)
        t0, t1 = (ep(x) for x in (VENTANAS.get(f) or (vr_win["t0"], vr_win["t1"])))
        horas = (t1 - t0) / 3600.0
        cuenta = collections.defaultdict(collections.Counter)
        reglas = collections.defaultdict(set)
        vistos = set()
        with open(os.path.join(d, "avisos_origen_%s.csv" % f), "w", encoding="utf-8", newline="") as fo:
            w = csv.writer(fo, lineterminator="\n")
            w.writerow(["t", "conjunto", "regla_id", "regla_origen", "nivel", "titulo", "origen"])
            for l in open(os.path.join(d, "avisos_%s.jsonl" % f), encoding="utf-8"):
                a = json.loads(l)
                inv = inv_w if pl == "windows" else inv_l
                ir = inv.get(a["regla_id"])
                if not ir:
                    continue
                if pl == "windows" and ir["conjunto"] not in CW.CONJUNTOS:
                    continue
                nv = NIVEL.get(a.get("nivel") or ir["nivel"], 0)
                if nv == 0:
                    continue
                ta = a["System"]["TimeCreated"]["SystemTime"] if pl == "windows" else float(a.get("_t") or 0)
                if not (t0 <= ta < t1):              # lo leido antes de t0 solo sirve para el arbol
                    continue
                k = (a["regla_id"], a.get("_ref"), a.get("_categoria", ""))
                if k in vistos:
                    continue
                vistos.add(k)
                orig = arbol.origen(a)
                rid = ir.get("origen") or a["regla_id"]
                t = a["System"]["TimeCreated"]["SystemTime"] if pl == "windows" else a.get("_t")
                w.writerow(["%.3f" % float(t or 0), ir["conjunto"], a["regla_id"], rid, nv, ir["titulo"], orig])
                for u, n in UMBRALES.items():
                    if nv >= n:
                        for conj in (ir["conjunto"], "TODOS"):
                            cuenta[(conj, u)][orig] += 1
                            reglas[(conj, u, orig)].add(rid)
                            reglas[(conj, u, "*")].add(rid)
        for (conj, u), c in sorted(cuenta.items()):
            tot = sum(c.values())
            filas.append([f, conj, u, tot, round(tot / horas, 2), c.get("receta", 0), round(c.get("receta", 0) / 504.0, 3),
                          c.get("instrumentacion", 0), c.get("hids", 0), c.get("sistema", 0), c.get("sin_proceso", 0),
                          len(reglas[(conj, u, "*")])])
        for (conj, u, orig), rs in sorted(reglas.items()):
            for r in sorted(rs):
                reglas_normal.append([f, conj, u, orig, r])
        print("RESUMEN", f, "listo", flush=True)
    with open(os.path.join(d, "falsas_alarmas.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["fuente", "conjunto", "umbral", "avisos", "avisos_por_hora", "receta", "receta_por_accion", "instrumentacion",
                    "hids", "sistema", "sin_proceso", "reglas_distintas"])
        w.writerows(filas)
    with open(os.path.join(d, "reglas_en_normal.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["fuente", "conjunto", "umbral", "origen", "regla"])
        w.writerows(reglas_normal)
    for r in filas:
        if r[1] == "TODOS":
            print(r)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--fuentes", default="wazuh_windows,wazuh_linux,vr_linux")
    ap.add_argument("--fase", default="todo", choices=("eventos", "sigma", "resumen", "todo"))
    ap.add_argument("--vr-windows", default="")
    ap.add_argument("--t0", default="")
    ap.add_argument("--t1", default="")
    a = ap.parse_args(argv)
    os.makedirs(a.dir, exist_ok=True)
    fuentes = [x for x in a.fuentes.split(",") if x]
    vr_win = {"evtx": a.vr_windows, "t0": a.t0, "t1": a.t1}
    if a.fase in ("eventos", "todo"):
        f_eventos(a.dir, fuentes, vr_win)
    if a.fase in ("sigma", "todo"):
        f_sigma(a.dir, fuentes)
    if a.fase in ("resumen", "todo"):
        f_resumen(a.dir, fuentes, vr_win)
    return 0


if __name__ == "__main__":
    sys.exit(main())
