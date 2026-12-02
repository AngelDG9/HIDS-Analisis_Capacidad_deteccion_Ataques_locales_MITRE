#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""validez_ataques.py - ¿cada ejecucion guardada consiguio el efecto de su ataque?

Aplica criterios por guion (CSV `guion,tipo,patron,motivo`; tipos exito/parada/parcial) escritos
por evaluadores que solo vieron el codigo del guion (instruccion:
`_fases/repetir-windows/instrucciones/C_criterio_de_validez.md`) a la SALIDA guardada de cada ventana.

Salida de la ventana ("texto"):
  * Linux:   `ejecucion.out` (lo que el guion escribio por pantalla).
  * Windows: todos los ficheros de texto de `evidencias/` (p. ej. `efecto_local.txt`, `ejecucion.out`).

Resultado por ventana y evaluador:
  * `no_ejecutado`: coincide alguna linea `parada`, o NO coincide ningun patron `exito`.
  * `parcial`:      coincide alguna linea `parcial`, o coinciden solo algunos `exito`.
  * `sin_comprobacion`: el guion no escribe nada comprobable (patron SIN_COMPROBACION).
  * `valido`:       coinciden todos los `exito` y ninguna `parada`/`parcial`.
Con varios evaluadores gana el resultado MAS EXIGENTE (orden: valido < sin_comprobacion < parcial < no_ejecutado).

Uso:
  python validez_ataques.py --logs <.../Logs> --plataforma linux|windows \
      --criterios ev1.csv --criterios ev2.csv --salida validez.csv
Como biblioteca: `evaluar_ventana(dir_ventana, plataforma, criterios) -> dict`.
"""
from __future__ import annotations

import argparse
import csv
import os
import re
import sys

ORDEN = {"valido": 0, "sin_comprobacion": 1, "parcial": 2, "no_ejecutado": 3}
EXT_TEXTO = (".txt", ".out", ".log", ".csv", ".json", ".md", ".err")


def leer_criterios(ruta):
    """{guion: {"exito": [re], "parada": [re], "parcial": [re]}}; los patrones se compilan una vez."""
    res = {}
    with open(ruta, encoding="utf-8", newline="") as fh:
        for fila in csv.DictReader(fh):
            g = fila["guion"].strip()
            g = re.sub(r"\.(sh|ps1)$", "", g).replace("_ataque", "")   # ATA049_ataque.sh -> ATA049; ATA024_ataque_rev.sh -> ATA024_rev
            t = fila["tipo"].strip().lower()
            if t not in ("exito", "parada", "parcial"):
                raise ValueError("tipo desconocido %r en %s" % (t, ruta))
            res.setdefault(g, {"exito": [], "parada": [], "parcial": []})[t].append(
                re.compile(fila["patron"], re.MULTILINE))
    return res


def leer_texto(ruta):
    """UTF-8, o UTF-16 (PowerShell 5.1 escribe asi lo que redirige con `*>>`): se detecta por BOM o por NUL."""
    b = open(ruta, "rb").read()
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", errors="replace")
    if b"\x00" in b[:200]:
        return b.decode("utf-16-le", errors="replace")
    return b.decode("utf-8", errors="replace")


def texto_ventana(d, plataforma):
    partes = []
    if plataforma == "linux":
        p = os.path.join(d, "ejecucion.out")
        if os.path.isfile(p):
            partes.append(leer_texto(p))
    else:
        ev = os.path.join(d, "evidencias")
        for raiz, _ds, fs in os.walk(ev):
            for f in sorted(fs):
                if f.lower().endswith(EXT_TEXTO):
                    partes.append(leer_texto(os.path.join(raiz, f)))
    return "\n".join(partes).replace("\r", "")


def une_valores_partidos(texto):
    """PowerShell 5.1 escribe `clave=` y el valor en la linea siguiente cuando el guion mezcla comas y `+` en un array
    (ATA063, 066, 072...). Los evaluadores lo previeron de dos maneras distintas; se mira el texto en las DOS formas."""
    return re.sub(r"(?m)^([\w.]+)=[ \t]*\r?\n(True|False|-?\d+)([ \t\r]*)$", r"\1=\2\3", texto)


def evaluar_texto(texto, crit):
    if not crit or not crit["exito"]:
        return "no_ejecutado", "sin criterio"
    texto2 = une_valores_partidos(texto)
    busca = lambda r: bool(r.search(texto) or (texto2 != texto and r.search(texto2)))
    if any(busca(r) for r in crit["parada"]):
        return "no_ejecutado", "parada"
    if any(p.pattern == "SIN_COMPROBACION" for p in crit["exito"]):
        return "sin_comprobacion", "el guion no escribe prueba del efecto"
    hits = [busca(r) for r in crit["exito"]]
    if not any(hits):
        if any(busca(r) for r in crit["parcial"]):      # el guion declara que se ejecuto sin lograr el efecto
            return "parcial", "linea parcial sin exito"
        return "no_ejecutado", "ningun exito"
    if not all(hits):
        return "parcial", "exito %d/%d" % (sum(hits), len(hits))
    if any(busca(r) for r in crit["parcial"]):
        return "parcial", "linea parcial"
    return "valido", ""


def evaluar_ventana(d, plataforma, criterios):
    """criterios: lista de dicts (uno por evaluador). Devuelve estado combinado + detalle."""
    tag = os.path.basename(d.rstrip("/\\"))
    ata = tag.split("_")[0]
    m = re.match(r"^(ATA\d+)_rev\d+$", tag)             # repeticion `rev`: es OTRO guion (ATA024_ataque_rev.sh)
    if m:
        ata = m.group(1) + "_rev"
    texto = texto_ventana(d, plataforma)
    por_ev, peor = [], "valido"
    for crit in criterios:
        est, why = evaluar_texto(texto, crit.get(ata))
        por_ev.append("%s(%s)" % (est, why) if why else est)
        if ORDEN[est] > ORDEN[peor]:
            peor = est
    if not texto.strip():
        peor = "no_ejecutado"
        por_ev.append("sin salida guardada")
    return {"ventana": tag, "ata": ata, "estado": peor, "por_evaluador": " | ".join(por_ev),
            "bytes_salida": len(texto.encode("utf-8"))}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True)
    ap.add_argument("--plataforma", required=True, choices=("linux", "windows"))
    ap.add_argument("--criterios", action="append", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--solo", default="", help="lista de ATA separados por coma")
    a = ap.parse_args(argv)
    crit = [leer_criterios(r) for r in a.criterios]
    solo = {x.strip() for x in a.solo.split(",") if x.strip()}
    filas = []
    for n in sorted(os.listdir(a.logs)):
        d = os.path.join(a.logs, n)
        if not os.path.isdir(d) or not re.match(r"ATA\d+_", n):
            continue
        if solo and n.split("_")[0] not in solo:
            continue
        filas.append(evaluar_ventana(d, a.plataforma, crit))
    with open(a.salida, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["ventana", "ata", "estado", "por_evaluador", "bytes_salida"])
        w.writeheader()
        w.writerows(filas)
    cuenta = {}
    for f in filas:
        cuenta[f["estado"]] = cuenta.get(f["estado"], 0) + 1
    print("ventanas=%d %s" % (len(filas), cuenta))
    return 0


if __name__ == "__main__":
    sys.exit(main())
