#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_sigma.py - bloque `reglas-externas` (capa C3): aplica un conjunto de reglas Sigma con el motor `sigma()` de Velociraptor
0.77.3 (sin servidor) a un fichero de eventos comunes de Windows (`c3_eventos.py`). Mismo motor y mismo diccionario de campos para
los datos de Wazuh y de Velociraptor.

Diccionario de campos: cada campo que usan las reglas se busca en `EventData.<campo>`; `EventID`, `Channel`, `Computer` y
`Provider_Name` en `System` (como hace Velociraptor con los registros de Windows). Fuente de eventos: `*/windows/*` (todas):
las reglas de Hayabusa llevan dentro el canal y el numero de evento.
Uso: python c3_sigma.py --eventos <jsonl> --reglas <carpeta|fichero> [--reglas ...] --salida <jsonl> [--log <txt>]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys

VR_EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
SISTEMA = {"EventID": "x=>x.System.EventID.Value", "Channel": "x=>x.System.Channel", "Computer": "x=>x.System.Computer",
           "ComputerName": "x=>x.System.Computer", "Provider_Name": "x=>x.System.Provider.Name", "ProviderName": "x=>x.System.Provider.Name"}


def ficheros_reglas(rutas):
    out = []
    for r in rutas:
        if os.path.isdir(r):
            out += sorted(glob.glob(os.path.join(r, "**", "*.yml"), recursive=True))
        else:
            out.append(r)
    return out


def campos_de_regla(d, acc):
    det = (d or {}).get("detection") or {}

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                acc.add(str(k).split("|")[0])
                walk(v) if isinstance(v, (dict, list)) and not isinstance(v, str) else None
        elif isinstance(o, list):
            for x in o:
                if isinstance(x, dict):
                    walk(x)
    for k, v in det.items():
        if k not in ("condition", "timeframe"):
            walk(v)


def clave_fuente(ls):
    """Clave de `sigma_log_sources` para el logsource de una regla: categoria/producto[/servicio] (el motor NO admite comodin
    en la categoria: `*/windows/*` no casa nada; comprobado el 3-dic)."""
    ls = ls or {}
    k = "%s/%s" % (ls.get("category") or "*", ls.get("product") or "*")
    return k + ("/" + ls["service"] if ls.get("service") else "")


def mapa_campos(ficheros, fuentes=None):
    import yaml                      # solo hace falta al ejecutar (entorno con PyYAML)
    campos = set()
    for f in ficheros:
        try:
            for d in yaml.safe_load_all(open(f, encoding="utf-8")):
                campos_de_regla(d, campos)
                if fuentes is not None and isinstance(d, dict) and d.get("logsource"):
                    fuentes.add(clave_fuente(d["logsource"]))
        except yaml.YAMLError:
            continue
    m = {}
    for c in sorted(campos):
        if not c or not c.replace("_", "").replace("-", "").isalnum():
            continue
        m[c] = SISTEMA.get(c, "x=>x.EventData.`%s`" % c)
    return m


CATEGORIAS_LINUX = {"process_creation/linux": "process_creation", "*/linux/auditd": "auditd", "file_event/linux": "file_event",
                    "network_connection/linux": "network_connection"}


def ejecutar(eventos, ficheros, salida, log=None, lista_reglas=None, plataforma="windows"):
    fuentes = set()
    mapa = mapa_campos(ficheros, fuentes)
    if plataforma == "linux":
        # Linux: un solo fichero con tres clases de evento (`_categoria`); cada fuente de las reglas lee solo la suya.
        # Los campos estan en la raiz del evento (como los escribe auditd o como se reconstruye la creacion de procesos).
        mapa = {c: "x=>x.`%s`" % c for c in mapa}
        fuentes = sorted(f for f in fuentes if f in CATEGORIAS_LINUX)
        consulta = {f: "{SELECT * FROM parse_jsonl(filename=Fichero) WHERE _categoria = '%s'}" % CATEGORIAS_LINUX[f] for f in fuentes}
    else:
        fuentes = sorted(f for f in fuentes if "/windows" in f)
        consulta = {f: "{SELECT * FROM parse_jsonl(filename=Fichero)}" for f in fuentes}
    # todas las reglas en UN fichero, separadas por lineas `---` (como espera el motor); se guarda junto a la salida
    lista = lista_reglas or (salida + ".reglas.yml")
    with open(lista, "w", encoding="utf-8", newline="\n") as fh:
        for f in ficheros:
            fh.write(open(f, encoding="utf-8").read().strip("\n") + "\n---\n")
    vql = ("SELECT *, _Rule.Id AS regla_id, _Rule.Title AS regla, _Rule.Level AS nivel "
           "FROM sigma(rules=read_file(filename=Lista, length=1000000000), "
           "log_sources=sigma_log_sources(%s), "
           "field_mapping=dict(%s), debug=FALSE)" % (", ".join("`%s`=%s" % (f, consulta[f]) for f in fuentes),
                                                     ", ".join('%s="%s"' % (k, v) for k, v in mapa.items())))
    with open(salida, "wb") as fo, open(log or (salida + ".log"), "wb") as fe:
        p = subprocess.run([VR_EXE, "query", "--format", "jsonl", "--env", "Lista=%s" % lista.replace("\\", "/"),
                            "--env", "Fichero=%s" % eventos.replace("\\", "/"), vql], stdout=fo, stderr=fe,
                           env=dict(os.environ, __COMPAT_LAYER="RunAsInvoker"))
    return p.returncode, len(mapa), len(fuentes)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--eventos", required=True)
    ap.add_argument("--reglas", action="append", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--log", default=None)
    ap.add_argument("--plataforma", default="windows", choices=("windows", "linux"))
    a = ap.parse_args(argv)
    fs = ficheros_reglas(a.reglas)
    rc, n, nf = ejecutar(a.eventos, fs, a.salida, a.log, plataforma=a.plataforma)
    hits = sum(1 for _ in open(a.salida, "rb"))
    print("reglas=%d campos=%d fuentes=%d rc=%d avisos=%d" % (len(fs), n, nf, rc, hits))
    return rc


if __name__ == "__main__":
    sys.exit(main())
