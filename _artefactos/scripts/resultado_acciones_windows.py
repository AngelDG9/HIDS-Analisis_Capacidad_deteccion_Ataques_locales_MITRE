#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""resultado_acciones_windows.py - ¿cada accion de la actividad normal de Windows se EJECUTO y que resultado dio?

Sirve para las dos ventanas de 72 h de Windows (Wazuh 17-20 nov y Velociraptor) con la misma regla. SOLO LEE lo guardado:
  * el registro de GHOSTS (`history_timeline`: hora, orden y SALIDA que guardo el cliente),
  * Sysmon de la victima (.evtx de la cosecha): inicio de proceso (evento 1) con la linea de comandos,
  * el registro web del PC (`web_access.log`) para las acciones `curl`.
Por accion: `proceso_visto` (Sysmon 1 de un `cmd.exe` con esa orden entre -120 s y +120 s), `salida` (texto guardado por GHOSTS),
`web` (peticiones de la victima al PC en +-120 s, con su codigo), `error_programado` (la receta provoca ese fallo a proposito y lo
anota en `errores.log`) y un `resultado`:
  ok_comprobada     proceso visto y, si es web, al menos una respuesta 200 del PC
  ok_sin_prueba     proceso visto, pero sin prueba del efecto (web sin 200)
  error_programado  fallo provocado a proposito por la receta (proceso visto)
  no_visto          GHOSTS la anoto pero no hay inicio de proceso en Sysmon
Uso: python resultado_acciones_windows.py --acciones <csv o csv.gz de history_timeline> --sysmon <Sysmon.evtx> --web <web_access.log>
        --t0 ... --t1 ... --salida <csv> [--resumen <txt>]
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import gzip
import io
import json
import os
import re
import subprocess
import sys

VR_EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
VENT_S = 120
IP_VICTIMA = "192.168.65.130"


def iso(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()


def t_ghosts(s):
    return dt.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()


def norm(s):
    # GHOSTS lanza `cmd /c <orden>` escapando `%` como `%%` (medido en Sysmon): se deshace para comparar
    return re.sub(r"\s+", " ", (s or "").replace('"', "").replace("%%", "%")).strip().lower()


def clave(cmd):
    """Trozo distintivo de la orden: lo que va detras del `cd /d <carpeta> && ` (hasta 70 caracteres, normalizado)."""
    c = norm(cmd)
    if "&&" in c:
        c = c.split("&&", 1)[1].strip()
    return c[:70]


def es_web(cmd):
    return "curl" in (cmd or "").lower()


def es_error_programado(cmd):
    return "errores.log" in (cmd or "").lower()


def puertos_web(cmd):
    """Servicios del PC a los que va la orden (8080 web, 9090 receptor, 9092 nube WebDAV)."""
    return sorted(set(re.findall(r"\.local:(8080|9090|9092)", cmd or "")))


def clasificar(accion, procesos, web):
    """Funcion pura. accion: dict(t, command, result). procesos: [(t, cmdline_normalizada)]. web: [(t, puerto, codigo)]
    (codigo HTTP para la web; `rx` = el receptor anoto la peticion)."""
    t, cmd = accion["t"], accion["command"]
    k = clave(cmd)
    visto = any(abs(tp - t) <= VENT_S and k and k in cl for tp, cl in procesos)
    cerca = [(p, c) for tw, p, c in web if abs(tw - t) <= VENT_S] if es_web(cmd) else []
    if not visto:
        res = "no_visto"
    elif es_error_programado(cmd):
        res = "error_programado"
    elif es_web(cmd):
        # prueba del efecto: CADA servicio al que va la orden anoto la peticion (web: codigo 2xx) o curl escribio un codigo 2xx
        # que GHOSTS guardo (WebDAV PROPFIND: 207; el receptor no lo anota)
        por_puerto = all(any(p == q and (c == "rx" or c.startswith("2")) for p, c in cerca) for q in puertos_web(cmd))
        en_salida = re.search(r"(^|\D)2\d\d($|\D)", accion.get("result") or "")
        res = "ok_comprobada" if (puertos_web(cmd) and por_puerto) or en_salida else "ok_sin_prueba"
    else:
        res = "ok_comprobada"
    return {"proceso_visto": int(visto), "web": ",".join("%s:%s" % pc for pc in cerca), "salida": (accion.get("result") or "").strip()[:200],
            "resultado": res}


def leer_acciones(p, t0, t1):
    csv.field_size_limit(10 ** 9)
    fh = io.TextIOWrapper(gzip.open(p), encoding="utf-8", errors="replace", newline="") if p.endswith(".gz") else open(p, encoding="utf-8", errors="replace", newline="")
    out = []
    for r in csv.DictReader(fh):
        if (r.get("handler") or "") != "Command":
            continue
        t = t_ghosts(r["createdutc"])
        if t0 <= t < t1:
            out.append({"id": r.get("id"), "createdutc": r["createdutc"], "t": t, "command": r.get("command") or "", "result": r.get("result") or ""})
    return out


def leer_sysmon(p, t0, t1):
    q = ("SELECT System.TimeCreated.SystemTime AS t, EventData.CommandLine AS c FROM parse_evtx(filename='%s') "
         "WHERE System.EventID.Value = 1 AND t >= %f AND t <= %f" % (p.replace("\\", "/"), t0 - 300, t1 + 300))
    env = dict(os.environ, __COMPAT_LAYER="RunAsInvoker")
    r = subprocess.run([VR_EXE, "query", q, "--format", "jsonl"], capture_output=True, env=env, timeout=3600)
    out = []
    for l in r.stdout.decode("utf-8", "replace").splitlines():
        if l.startswith("{"):
            d = json.loads(l)
            out.append((float(d["t"]), norm(d.get("c"))))
    return out


def leer_web(rutas, t0, t1):
    """[(t, puerto, codigo)] de las peticiones de la victima: `web_access.log` (8080, con codigo), `sink_http.log` (9090) y
    `sink_webdav.log` (9092) (estos dos solo anotan lo que reciben: codigo `rx`)."""
    if isinstance(rutas, str):
        rutas = [rutas]
    out = []
    for p in rutas:
        if not os.path.isfile(p):
            continue
        for l in open(p, encoding="utf-8", errors="replace"):
            m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (\S+) \"[^\"]*\" (\d{3})", l)
            if m and m.group(2) == IP_VICTIMA:
                puerto, cod = "8080", m.group(3)
            else:
                m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) \S+ \S+ from=(\S+)", l)
                if not (m and m.group(2) == IP_VICTIMA):
                    continue
                puerto, cod = ("9092" if "webdav" in os.path.basename(p).lower() else "9090"), "rx"
            t = iso(m.group(1))
            if t0 - 300 <= t <= t1 + 300:
                out.append((t, puerto, cod))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--acciones", required=True)
    ap.add_argument("--sysmon", required=True)
    ap.add_argument("--web", action="append", required=True, help="web_access.log, sink_http.log, sink_webdav.log (repetible)")
    ap.add_argument("--t0", required=True)
    ap.add_argument("--t1", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--resumen", default="")
    a = ap.parse_args(argv)
    t0, t1 = iso(a.t0), iso(a.t1)
    acc = leer_acciones(a.acciones, t0, t1)
    proc = leer_sysmon(a.sysmon, t0, t1)
    web = leer_web(a.web, t0, t1)
    filas = []
    for x in acc:
        c = clasificar(x, proc, web)
        filas.append([x["id"], x["createdutc"], x["command"][:300], c["proceso_visto"], c["web"], c["salida"], c["resultado"]])
    with open(a.salida, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["id", "createdutc", "orden", "proceso_visto", "web_codigos", "salida_ghosts", "resultado"])
        w.writerows(filas)
    cnt = collections.Counter(f[6] for f in filas)
    dias = collections.Counter(f[1][:10] for f in filas)
    res = ["acciones=%d (Command) en [%s, %s)" % (len(filas), a.t0, a.t1), "por dia: %s" % dict(sorted(dias.items())),
           "resultado: %s" % dict(cnt.most_common()), "procesos Sysmon 1 leidos=%d; peticiones web de la victima=%d" % (len(proc), len(web))]
    if a.resumen:
        open(a.resumen, "w", encoding="utf-8", newline="\n").write("\n".join(res) + "\n")
    print("\n".join(res))


if __name__ == "__main__":
    sys.exit(main())
