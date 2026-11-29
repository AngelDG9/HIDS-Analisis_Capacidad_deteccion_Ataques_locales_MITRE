#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prueba_sigma_verificar.py - VERIFICACION: evaluador de Sigma INDEPENDIENTE (no usa nada de Velociraptor). Evalua todas las
reglas sobre todos los eventos y compara, aviso por aviso (evento, regla), con lo que dio el motor de Velociraptor.
Soporta justo lo que usan las reglas probadas: contains, startswith, endswith, all, re, comodines, y condiciones con
and/or/not/parentesis/'1 of'/'all of'. Si una regla usa otra cosa, se detiene (no se ignora en silencio).
Uso (venv con PyYAML): python prueba_sigma_verificar.py <dir_analisis> <carpeta_reglas>
"""
import collections
import fnmatch
import glob
import json
import os
import re
import sys

import yaml

out, carpeta = sys.argv[1], sys.argv[2]
CAMPOS = {"Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "CurrentDirectory", "LogonId"}


def patron(valor, mods):
    """convierte un valor Sigma (con comodines * ? y escapes) en una expresion regular sin distinguir mayusculas"""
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


def compilar_mapa(m):
    pruebas = []
    for clave, val in m.items():
        campo, *mods = clave.split("|")
        assert campo in CAMPOS, "campo no soportado: %s" % campo
        assert set(mods) <= {"contains", "startswith", "endswith", "all", "re"}, "modificador no soportado: %s" % clave
        vals = val if isinstance(val, list) else [val]
        exps = []
        for v in vals:
            if v is None:
                exps.append(re.compile(r"\A\Z"))
            elif "re" in mods:
                exps.append(re.compile(str(v)))
            else:
                exps.append(patron(v, mods))
        comb = all if "all" in mods else any
        pruebas.append(lambda ev, c=campo, e=exps, k=comb: k(x.search(ev.get(c) or "") for x in e))
    return lambda ev: all(p(ev) for p in pruebas)


def compilar_seleccion(sel):
    if isinstance(sel, dict):
        return compilar_mapa(sel)
    assert isinstance(sel, list) and all(isinstance(x, dict) for x in sel), "seleccion no soportada"
    fs = [compilar_mapa(x) for x in sel]
    return lambda ev: any(f(ev) for f in fs)


def compilar_condicion(texto, sels):
    toks = re.findall(r"\(|\)|[^\s()]+", texto)
    pos = [0]

    def mira():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def come():
        pos[0] += 1
        return toks[pos[0] - 1]

    def o():
        fs = [y()]
        while mira() == "or":
            come()
            fs.append(y())
        return fs[0] if len(fs) == 1 else (lambda ev, fs=fs: any(f(ev) for f in fs))

    def y():
        fs = [n()]
        while mira() == "and":
            come()
            fs.append(n())
        return fs[0] if len(fs) == 1 else (lambda ev, fs=fs: all(f(ev) for f in fs))

    def n():
        t = come()
        if t == "not":
            f = n()
            return lambda ev: not f(ev)
        if t == "(":
            f = o()
            assert come() == ")"
            return f
        if t in ("1", "all") and mira() == "of":
            come()
            p = come()
            nombres = [k for k in sels if (p == "them" and not k.startswith("_")) or fnmatch.fnmatchcase(k, p)]
            assert nombres, "patron sin selecciones: %s" % p
            comb = any if t == "1" else all
            return lambda ev, nn=nombres, c=comb: c(sels[k](ev) for k in nn)
        assert t in sels, "seleccion desconocida: %s" % t
        return sels[t]

    f = o()
    assert pos[0] == len(toks), "condicion no entendida: %s" % texto
    return f


reglas = []
for p in sorted(glob.glob(os.path.join(carpeta, "*.yml"))):
    d = yaml.safe_load(open(p, encoding="utf-8"))
    det = d["detection"]
    sels = {k: compilar_seleccion(v) for k, v in det.items() if k != "condition"}
    cond = det["condition"]
    assert isinstance(cond, str), "condicion en lista: %s" % p
    reglas.append({"id": d["id"], "titulo": d["title"], "nivel": d.get("level"), "f": compilar_condicion(cond, sels), "fichero": os.path.basename(p),
                   "etiquetas": [t for t in d.get("tags", []) if t.startswith("attack.t")]})
assert len({r["id"] for r in reglas}) == len(reglas), "ids repetidos"
print("reglas compiladas por el evaluador independiente:", len(reglas), flush=True)

informe = {"reglas": len(reglas)}
for nombre, entrada in (("ataques", "v1_eventos.jsonl"), ("legitimo", "v1l_eventos.jsonl")):
    mio, n = set(), 0
    for line in open(os.path.join(out, entrada), encoding="utf-8"):
        ev = json.loads(line)
        n += 1
        for r in reglas:
            if r["f"](ev):
                mio.add((ev["_id"], r["id"]))
    motor = collections.Counter()
    for line in open(os.path.join(out, "sigma_%s.jsonl" % nombre), encoding="utf-8"):
        a = json.loads(line)
        motor[(a["_id"], a["regla_id"])] += 1
    solo_mio, solo_motor = mio - set(motor), set(motor) - mio
    tit = {r["id"]: r["titulo"] for r in reglas}
    informe[nombre] = {"eventos": n, "avisos_motor_VR": sum(motor.values()), "avisos_evaluador_propio": len(mio), "coinciden": len(mio & set(motor)),
                       "solo_evaluador_propio": len(solo_mio), "solo_motor_VR": len(solo_motor), "repetidos_en_motor": sum(v - 1 for v in motor.values()),
                       "reglas_solo_propio": collections.Counter(tit.get(r, r) for _, r in solo_mio).most_common(12),
                       "reglas_solo_motor": collections.Counter(tit.get(r, r) for _, r in solo_motor).most_common(12),
                       "ejemplos_solo_propio": sorted(solo_mio)[:6], "ejemplos_solo_motor": sorted(solo_motor)[:6]}
    print(nombre, json.dumps(informe[nombre], indent=1, ensure_ascii=False), flush=True)
json.dump(informe, open(os.path.join(out, "C_verificacion_sigma.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
json.dump([{k: r[k] for k in ("id", "titulo", "nivel", "fichero", "etiquetas")} for r in reglas],
          open(os.path.join(out, "reglas_probadas.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print("DONE")
