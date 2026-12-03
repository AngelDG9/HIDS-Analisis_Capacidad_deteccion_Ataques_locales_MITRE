#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""resultado_acciones_linux.py - ¿cada accion de la actividad normal de LINUX se ejecuto? Misma idea que resultado_acciones_windows.py.

GHOSTS ejecuta cada orden como `bash -c "<orden>"`; auditd guarda ese EXECVE (argumento en hexadecimal si lleva espacios). Fuentes
(SOLO LEE): el registro de GHOSTS (`history_timeline`), los EXECVE de auditd (ficheros `audit.log*`, un `.tar.gz` con ellos o los
`archives` de Wazuh, que llevan las lineas de auditd en `full_log`) y el registro web del PC para las acciones `curl`.
Resultado por accion: ok_comprobada | ok_sin_prueba (web sin 2xx) | error_programado | no_visto (sin EXECVE en +-120 s).
Uso: python resultado_acciones_linux.py --acciones <history_timeline csv[.gz]> --audit <fichero|carpeta|tar.gz> [--audit ...]
        --web <web_access.log> --t0 ... --t1 ... --salida <csv> [--resumen <txt>]
"""
from __future__ import annotations

import argparse
import collections
import csv
import gzip
import io
import os
import re
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import resultado_acciones_windows as RW        # noqa: E402

IP_VICTIMA = "192.168.65.129"
RE_EXECVE = re.compile(r'type=EXECVE msg=audit\((\d+\.\d+):\d+\): argc=\d+ a0="(?:/usr/bin/|/bin/)?bash" a1="-c" (a2=(?:"[^"]*"|[0-9A-Fa-f]+)|a2_len=\d+(?: a2\[\d+\]=[0-9A-Fa-f]+)+)')


def decodificar(arg):
    """Valor de a2 tal como lo escribe auditd: entre comillas (texto), hexadecimal, o partido en trozos a2[i]=HEX."""
    if arg.startswith('a2="'):
        return arg[4:-1]
    if arg.startswith("a2="):
        h = arg[3:]
    else:
        h = "".join(re.findall(r"a2\[\d+\]=([0-9A-Fa-f]+)", arg))
    try:
        return bytes.fromhex(h).decode("utf-8", "replace")
    except ValueError:
        return ""


def execves_de_texto(texto):
    """[(epoch, orden)] de un texto con lineas de auditd (sirve tambien para `full_log` de Wazuh, con comillas escapadas)."""
    texto = texto.replace('\\"', '"')
    return [(float(m.group(1)), decodificar(m.group(2))) for m in RE_EXECVE.finditer(texto)]


def leer_audit(rutas, t0, t1):
    out = []

    def mete(texto):
        for t, c in execves_de_texto(texto):
            if t0 - 300 <= t <= t1 + 300:
                out.append((t, RW.norm(c)))

    for r in rutas:
        if os.path.isdir(r):
            for raiz, _, fs in os.walk(r):
                for f in fs:
                    mete(_leer(os.path.join(raiz, f)))
        elif r.endswith((".tar.gz", ".tgz")):
            with tarfile.open(r) as tf:
                for m in tf.getmembers():
                    if m.isfile():
                        mete(tf.extractfile(m).read().decode("utf-8", "replace"))
        else:
            mete(_leer(r))
    return out


def _leer(p):
    if p.endswith(".gz"):
        with gzip.open(p, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    with open(p, "rb") as fh:
        return fh.read().decode("utf-8", "replace")


def clave(cmd):
    """La orden completa normalizada (bash -c recibe la orden entera, con su `cd`): los primeros 90 caracteres."""
    return RW.norm(cmd)[:90]


def clasificar(accion, execs, web):
    """Igual que en Windows, pero el proceso se busca en los EXECVE de `bash -c`."""
    t, cmd = accion["t"], accion["command"]
    k = clave(cmd)
    visto = any(abs(te - t) <= RW.VENT_S and k and c.startswith(k) for te, c in execs)
    r = RW.clasificar(accion, [(t, RW.norm(cmd))] if visto else [], web)
    return r


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--acciones", required=True)
    ap.add_argument("--audit", action="append", required=True)
    ap.add_argument("--web", action="append", required=True)
    ap.add_argument("--t0", required=True)
    ap.add_argument("--t1", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--resumen", default="")
    a = ap.parse_args(argv)
    t0, t1 = RW.iso(a.t0), RW.iso(a.t1)
    acc = [x for x in RW.leer_acciones(a.acciones, t0, t1) if x["command"].startswith("cd /home/")]
    execs = leer_audit(a.audit, t0, t1)
    RW.IP_VICTIMA = IP_VICTIMA
    web = RW.leer_web(a.web, t0, t1)
    filas = []
    for x in acc:
        c = clasificar(x, execs, web)
        filas.append([x["id"], x["createdutc"], x["command"][:300], c["proceso_visto"], c["web"], c["salida"], c["resultado"]])
    with open(a.salida, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["id", "createdutc", "orden", "proceso_visto", "web_codigos", "salida_ghosts", "resultado"])
        w.writerows(filas)
    cnt = collections.Counter(f[6] for f in filas)
    dias = collections.Counter(f[1][:10] for f in filas)
    res = ["acciones=%d (Linux) en [%s, %s)" % (len(filas), a.t0, a.t1), "por dia: %s" % dict(sorted(dias.items())),
           "resultado: %s" % dict(cnt.most_common()), "EXECVE bash -c leidos=%d; peticiones web de la victima=%d" % (len(execs), len(web))]
    if a.resumen:
        open(a.resumen, "w", encoding="utf-8", newline="\n").write("\n".join(res) + "\n")
    print("\n".join(res))


if __name__ == "__main__":
    sys.exit(main())
