#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inventario_ataques.py - bloque `analisis-final`: dos tablas para la memoria, leidas de lo que ya existe (no toca nada):

  origen_ataques.csv    un caso por fila: sistema, ATA, tecnica, tactica, origen (ART_tal_cual | ART_adaptado | propio) y el motivo
                        tal como lo dice la ficha del ataque (`Dataset/Ataques/Comandos/.../*.md`)
  cobertura_p1_windows.csv  las 89 tecnicas P1 aplicables a un equipo (`Hojas/inventario_p1_windows.csv`) y que paso con cada una
                        en Windows: medida (con su ATA), cubierta por sus subtecnicas, no factible (motivo del inventario), o no medida
                        (con el motivo de la tabla de Linux si alli tampoco se pudo; si no, queda «sin justificar» para revisarla)
Uso: python inventario_ataques.py [--salida carpeta]
"""
from __future__ import annotations

import argparse
import collections
import csv
import glob
import os
import re
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
R = lambda *p: os.path.join(REPO, *p)                                        # noqa: E731


def leer(p):
    with open(p, encoding="utf-8-sig") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


def texto_ficha(carpeta):
    t = ""
    for f in sorted(glob.glob(os.path.join(R(carpeta.rstrip("/")), "*.md"))):
        with open(f, encoding="utf-8", errors="replace") as fh:
            t += fh.read() + "\n"
    return t


def limpiar(s):
    return re.sub(r"\s+", " ", re.sub(r"[*`>]", "", s)).strip()


def origen_de(texto):
    """(origen, motivo) segun lo que declara la ficha. Orden: campo normalizado > campo «Via» > primera marca en negrita."""
    m = re.search(r"\|\s*Fuente normalizada\s*\|\s*`?([A-Za-z_]+)", texto)
    if m:
        o = m.group(1)
        mm = re.search(r"\*\*ART (tal cual|adaptado)\*\*[^\n]*", texto)
        return ("ART_tal_cual" if o.lower().endswith("tal_cual") else "ART_adaptado" if "adapt" in o.lower() else o,
                limpiar(mm.group(0))[:200] if mm else "")
    m = re.search(r"\|\s*V[ií]a\s*\|\s*([^|\n]+)", texto)
    if m:
        v = limpiar(m.group(1))
        lv = v.lower()
        if "art adaptado" in lv:
            return "ART_adaptado", v[:200]
        if "atomic red team" in lv:
            return "ART_tal_cual", v[:200]
        return "propio", v[:200]
    m = re.search(r"\*\*(ART tal cual|ART adaptado|Manual)\*\*[^\n]*", texto)
    if m:
        return {"ART tal cual": "ART_tal_cual", "ART adaptado": "ART_adaptado", "Manual": "propio"}[m.group(1)], limpiar(m.group(0))[:200]
    if re.search(r"Fuente de la at[oó]mica \(Atomic Red Team\)", texto):
        p = re.search(r"\|\s*Path en el clon\s*\|\s*`([^`]+)`", texto)
        return "ART_adaptado", "ficha: «Fuente de la atómica (Atomic Red Team)» %s" % (p.group(1) if p else "")
    if re.search(r"No hay test ART", texto):
        return "propio", limpiar(re.search(r"[^\n]*No hay test ART[^\n]*", texto).group(0))[:200]
    return "sin_dato", ""


# Correcciones del 10-dic (auditoria): la ficha de cada ataque manda sobre el indice en la subtecnica, y ATA001 no es
# «tal cual» (cambia las ordenes de la atomica: RSA -> openssl enc).
ORIGEN_CORREGIDO = {"ATA001": "ART_adaptado"}


def tecnica_de_la_ficha(so, ata, por_defecto):
    ruta = R("Dataset", "Ataques", "Resultados", "Wazuh", so, ata + "_meta.md")
    with open(ruta, encoding="utf-8-sig", errors="replace") as fh:
        m = re.search(r'^tecnica:\s*"?(T\d{4}(?:\.\d{3})?)', fh.read(), re.M)
    return m.group(1) if m else por_defecto


def origen_ataques():
    """Linux: la auditoria caso a caso de la fase 3 (`Hojas/auditoria_origen.csv`, columna `fuente`), que es la fuente
    con criterio declarado; la lectura automatica de la ficha discrepa en ATA002/008/013 (ART con parametros cambiados:
    la auditoria los llama «tal cual») y ATA018. Windows: no hay auditoria equivalente, se lee la ficha."""
    audit = {r["ata_id"]: r for r in leer(R("Hojas", "auditoria_origen.csv"))}
    filas = []
    for so, idx in (("linux", "ATA_index.csv"), ("windows", "ATA_index_windows_b2.csv")):
        for r in leer(R("Hojas", idx)):
            if so == "linux" and r["ata_id"] in audit:
                a = audit[r["ata_id"]]
                o, mot = a["fuente"], "auditoria fase 3: " + limpiar(a["como_se_construyo"] or a["motivo_detalle"])[:180]
            else:
                o, mot = origen_de(texto_ficha(r["artefacto"]))
            filas.append([so, r["ata_id"], tecnica_de_la_ficha(so, r["ata_id"], r["tecnica"]), r["tactica"],
                          ORIGEN_CORREGIDO.get(r["ata_id"], o), mot, r["artefacto"]])
    return filas


# decisiones declaradas al disenar Windows (no estan en el inventario): _fases/fase-03b-b2/plan.md, decision D14
FUERA_WINDOWS = {t: "fuera por la decision D14 (_fases/fase-03b-b2/plan.md): sin audio/video/web publica/aplicacion vulnerable; "
                    "simularlas seria inventar" for t in ("T1123", "T1125", "T1491.002", "T1499.004")}


def cobertura_windows():
    inv = leer(R("Hojas", "inventario_p1_windows.csv"))
    casos = collections.defaultdict(list)
    for r in leer(R("Hojas", "ATA_index_windows_b2.csv")):
        casos[r["tecnica"]].append(r["ata_id"])
    linux = {r["tecnica"]: r for r in leer(R("Hojas", "cobertura_p1_linux.csv"))}
    ids = {r["tecnica_id"] for r in inv}
    out, estado = [], {}
    # primero las subtecnicas y las tecnicas sin subtecnicas; despues las madres (dependen de sus subtecnicas)
    for r in sorted(inv, key=lambda x: "." not in x["tecnica_id"]):
        t = r["tecnica_id"]
        subs = sorted(x for x in ids if x.startswith(t + "."))
        no_fact = [s for s in subs if estado.get(s) == "no_factible"]
        if casos.get(t):
            est, det = "medida", " ".join(casos[t])
        elif r["factibilidad"] != "factible":
            est, det = "no_factible", r["motivo"]
        elif t in FUERA_WINDOWS:
            est, det = "no_factible", FUERA_WINDOWS[t]
        elif subs and all(casos.get(s) or s in no_fact for s in subs):
            medidas = [s for s in subs if casos.get(s)]
            est, det = ("cubierta_por_subtecnicas", "medidas: " + " ".join(medidas) + (" · no factibles: " + " ".join(no_fact) if no_fact else ""))                 if medidas else ("no_factible", "ninguna subtecnica factible")
        elif subs and any(casos.get(s) for s in subs):
            est, det = "cubierta_parcial", "medidas: " + " ".join(s for s in subs if casos.get(s)) + " · sin medir: " + \
                " ".join(s for s in subs if not casos.get(s))
        elif t in linux and linux[t]["estado"] == "no_factible":
            est, det = "no_factible", "mismo motivo que en Linux: " + linux[t]["motivo_detalle"]
        else:
            est, det = "sin_justificar", ""
        estado[t] = est
        out.append([t, r["nombre"], r["tactica"], r["plataformas"], est, det])
    orden = [x["tecnica_id"] for x in inv]
    return sorted(out, key=lambda f: orden.index(f[0]))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--salida", default=R("_fases", "analisis-final", "datos"))
    a = ap.parse_args(argv)
    o = origen_ataques()
    with open(os.path.join(a.salida, "origen_ataques.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["sistema", "ata", "tecnica", "tactica", "origen", "lo_que_dice_la_ficha", "ficha"])
        w.writerows(o)
    c = cobertura_windows()
    with open(os.path.join(a.salida, "cobertura_p1_windows.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["tecnica", "nombre", "tactica", "plataformas", "estado_en_windows", "detalle"])
        w.writerows(c)
    for so in ("linux", "windows"):
        print(so, collections.Counter(f[4] for f in o if f[0] == so))
    print("cobertura windows", collections.Counter(f[4] for f in c))
    return 0


if __name__ == "__main__":
    sys.exit(main())
