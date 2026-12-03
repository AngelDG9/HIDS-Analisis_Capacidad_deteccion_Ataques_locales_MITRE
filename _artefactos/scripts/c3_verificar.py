#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_verificar.py - bloque `reglas-externas`, paso E3: comprueba el motor `sigma()` de Velociraptor con un evaluador de Sigma
ESCRITO APARTE (no usa nada de Velociraptor; ampliado del de la prueba del 29-nov).

  (a) cada aviso del motor: la regla, evaluada aparte sobre ese evento, debe cumplirse        -> «avisos de mas»
  (b) cada regla que avisó: evaluada sobre TODOS los eventos debe dar los mismos avisos      -> «avisos que faltan»
  (c) una muestra fija (semilla) de reglas que NO avisaron: evaluadas sobre todo, 0 avisos   -> «faltan en reglas mudas»
Lo que este evaluador no sabe leer (modificador o condicion rara) se CUENTA como «no verificable», no se ignora en silencio.
Uso: python c3_verificar.py --plataforma windows|linux --eventos <jsonl> --avisos <jsonl> --reglas <fichero .reglas.yml del motor>
        --salida <json> [--muestra 150]
"""
from __future__ import annotations

import argparse
import collections
import json
import random
import re
import sys

import yaml

MODS_OK = {"contains", "startswith", "endswith", "all", "re", "windash", "i", "m", "s"}


def patron(valor, mods):
    trozos, i, s = [], 0, str(valor)
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            trozos.append(re.escape(s[i + 1]))
            i += 2
            continue
        trozos.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    cuerpo = "".join(trozos)
    ini = "" if ("contains" in mods or "endswith" in mods) else r"\A"
    fin = "" if ("contains" in mods or "startswith" in mods) else r"\Z"
    return re.compile(ini + cuerpo + fin, re.I | re.S)


class NoVerificable(Exception):
    pass


def valor_campo(ev, campo, plataforma):
    if plataforma == "windows":
        s = ev.get("System") or {}
        if campo == "EventID":
            return str((s.get("EventID") or {}).get("Value", ""))
        if campo == "Channel":
            return s.get("Channel")
        if campo in ("Computer", "ComputerName"):
            return s.get("Computer")
        if campo in ("Provider_Name", "ProviderName"):
            return (s.get("Provider") or {}).get("Name")
        return (ev.get("EventData") or {}).get(campo)
    return ev.get(campo)


def variantes_windash(v):
    s = str(v)
    if s[:1] in "-/":
        return [s, "-" + s[1:], "/" + s[1:], "–" + s[1:], "—" + s[1:], "―" + s[1:]]
    return [s]


def compilar_mapa(m, plataforma):
    pruebas = []
    for clave, val in m.items():
        campo, *mods = str(clave).split("|")
        if not set(mods) <= MODS_OK:
            raise NoVerificable("modificador %s" % clave)
        vals = val if isinstance(val, list) else [val]
        exps = []
        for v in vals:
            if v is None:
                exps.append(None)
            elif "re" in mods:
                fl = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
                exps.append(re.compile(str(v), fl))
            else:
                for w in (variantes_windash(v) if "windash" in mods else [v]):
                    exps.append(patron(w if not isinstance(w, bool) else str(w).lower(), mods))
        comb = all if "all" in mods else any

        def prueba(ev, c=campo, e=exps, k=comb):
            x = valor_campo(ev, c, plataforma)
            res = []
            for p in e:
                if p is None:
                    res.append(x is None or x == "")
                else:
                    res.append(x is not None and bool(p.search(str(x))))
            return k(res)
        pruebas.append(prueba)
    return lambda ev: all(p(ev) for p in pruebas)


def compilar_seleccion(sel, plataforma):
    if isinstance(sel, dict):
        return compilar_mapa(sel, plataforma)
    if isinstance(sel, list) and all(isinstance(x, dict) for x in sel):
        fs = [compilar_mapa(x, plataforma) for x in sel]
        return lambda ev: any(f(ev) for f in fs)
    raise NoVerificable("seleccion de palabras sueltas")


def compilar_condicion(cond, sels):
    if isinstance(cond, list):
        if len(cond) != 1:
            raise NoVerificable("varias condiciones")
        cond = cond[0]
    if not isinstance(cond, str):
        raise NoVerificable("sin condicion")
    toks = re.findall(r"\(|\)|[\w*]+", cond)
    pos = [0]

    def ver():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def tomar():
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def nombres(patron_):
        rx = re.compile("^" + re.escape(patron_).replace("\\*", ".*") + "$")
        n = [k for k in sels if rx.match(k)]
        if not n:
            raise NoVerificable("sin selecciones para %s" % patron_)
        return n

    def atomo():
        t = tomar()
        if t == "(":
            r = o()
            if tomar() != ")":
                raise NoVerificable("parentesis")
            return r
        if t == "not":
            a = atomo()
            return lambda ev: not a(ev)
        if t in ("1", "all") and ver() == "of":
            tomar()
            p = tomar()
            fs = [sels[n] for n in (list(sels) if p == "them" else nombres(p))]
            return (lambda ev: any(f(ev) for f in fs)) if t == "1" else (lambda ev: all(f(ev) for f in fs))
        if t not in sels:
            raise NoVerificable("seleccion desconocida %s" % t)
        return sels[t]

    def y():
        a = atomo()
        while ver() == "and":
            tomar()
            b = atomo()
            a = (lambda x, p=a, q=b: p(x) and q(x))
        return a

    def o():
        a = y()
        while ver() == "or":
            tomar()
            b = y()
            a = (lambda x, p=a, q=b: p(x) or q(x))
        return a
    r = o()
    if ver() is not None:
        raise NoVerificable("resto de condicion")
    return r


def compilar_regla(doc, plataforma):
    det = doc.get("detection") or {}
    if "timeframe" in det:
        raise NoVerificable("timeframe")
    sels = {k: compilar_seleccion(v, plataforma) for k, v in det.items() if k not in ("condition", "timeframe")}
    return compilar_condicion(det.get("condition"), sels)


def categoria(doc):
    ls = doc.get("logsource") or {}
    return ls.get("category") or ls.get("service")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--plataforma", required=True, choices=("windows", "linux"))
    ap.add_argument("--eventos", required=True)
    ap.add_argument("--avisos", required=True)
    ap.add_argument("--reglas", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--muestra", type=int, default=150)
    ap.add_argument("--ventanas", type=int, default=0, help="si >0, solo una muestra fija (semilla) de N ventanas")
    a = ap.parse_args(argv)
    docs = [d for d in yaml.safe_load_all(open(a.reglas, encoding="utf-8")) if isinstance(d, dict) and d.get("id")]
    reglas = {d["id"]: d for d in docs}
    eventos = [json.loads(l) for l in open(a.eventos, encoding="utf-8")]
    elegidas = None
    if a.ventanas:
        todas = sorted({e["_ventana"] for e in eventos})
        random.seed(7)
        elegidas = set(random.sample(todas, min(a.ventanas, len(todas))))
        eventos = [e for e in eventos if e["_ventana"] in elegidas]
    # un evento = ventana + suceso (+ en Linux: clase, tipo de registro, numero de PATH y fichero creado)
    clave = (lambda e: (e["_ventana"], e["_ref"], e.get("_categoria", ""), e.get("type", ""), str(e.get("item", "")),
                        e.get("TargetFilename", ""))) if a.plataforma == "linux" else (lambda e: (e["_ventana"], e["_ref"]))
    motor = collections.defaultdict(set)
    for l in open(a.avisos, encoding="utf-8"):
        h = json.loads(l)
        ev = {k: v for k, v in h.items() if k not in ("regla_id", "regla", "nivel", "_Rule", "_Match", "Details")}
        if elegidas is None or ev.get("_ventana") in elegidas:
            motor[h["regla_id"]].add(clave(ev))
    res = {"ventanas": sorted(elegidas) if elegidas else "todas", "reglas": len(reglas), "eventos": len(eventos), "reglas_que_avisaron": len(motor), "no_verificables": {},
           "avisos_de_mas": 0, "avisos_que_faltan": 0, "reglas_mudas_muestra": 0, "faltan_en_reglas_mudas": 0, "detalle": []}
    random.seed(20261203)
    mudas = sorted(set(reglas) - set(motor))
    muestra = random.sample(mudas, min(a.muestra, len(mudas)))
    for rid in sorted(motor) + muestra:
        doc = reglas.get(rid)
        if not doc:
            res["detalle"].append("regla %s del motor no esta en el fichero de reglas" % rid)
            continue
        try:
            f = compilar_regla(doc, a.plataforma)
        except NoVerificable as ex:
            res["no_verificables"][rid] = str(ex)
            continue
        cat = categoria(doc)
        mios = set()
        for e in eventos:
            if a.plataforma == "linux" and e.get("_categoria") != cat:
                continue
            try:
                if f(e):
                    mios.add(clave(e))
            except re.error:
                res["no_verificables"][rid] = "expresion"
                break
        if rid in motor:
            de_mas, faltan = motor[rid] - mios, mios - motor[rid]
            res["avisos_de_mas"] += len(de_mas)
            res["avisos_que_faltan"] += len(faltan)
            if de_mas or faltan:
                res["detalle"].append("%s %s: de mas %d, faltan %d" % (rid, doc.get("title"), len(de_mas), len(faltan)))
        else:
            res["reglas_mudas_muestra"] += 1
            res["faltan_en_reglas_mudas"] += len(mios)
            if mios:
                res["detalle"].append("%s %s (muda en el motor): el evaluador ve %d" % (rid, doc.get("title"), len(mios)))
    res["n_no_verificables"] = len(res["no_verificables"])
    json.dump(res, open(a.salida, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps({k: v for k, v in res.items() if k not in ("no_verificables", "detalle")}, ensure_ascii=False))
    for x in res["detalle"][:30]:
        print("  ", x)
    return 0


if __name__ == "__main__":
    sys.exit(main())
