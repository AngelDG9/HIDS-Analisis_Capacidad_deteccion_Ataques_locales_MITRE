#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_contar.py - paso 5 del bloque `recuento-wazuh`: aplica las listas (instruccion A) y los juicios
(instruccion B) al rastro y escribe los auditados `_v3` y el resumen por variante. MISMO codigo para Linux
y Windows. No toca nada anterior.

Uso (desde la raiz del repo):
  python _artefactos/scripts/recuento_contar.py --rastro D:\\...\\extraccion\\rastro.jsonl.gz \\
      --datos _fases/recuento-wazuh/datos --salida Dataset/Ataques/Resultados/Wazuh --resumen _fases/recuento-wazuh/datos
"""

from __future__ import annotations

import argparse
import collections
import csv
import fnmatch
import glob
import gzip
import hashlib
import io
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import recuento_procedencia as P  # noqa: E402
import recuento_regla as R  # noqa: E402

BASE_V2 = {"linux": "Dataset/Ataques/Resultados/Wazuh/linux_v2", "windows": "Dataset/Ataques/Resultados/Wazuh/windows_v2"}
BASE_V2 = {k: os.environ.get("TFG_RECUENTO_BASE_" + k.upper(), v) for k, v in BASE_V2.items()}
SUF = os.environ.get("TFG_RECUENTO_SUFIJO", "v3")   # v3 por defecto; v4 en la repeticion
UMBRALES = (0, 3, 7, 10, 12)
RS_VIRGEN = ("RS1", "RS2")
VARIANTES = ("principal", "alta", "con-interpretes", "con-ficheros-lab", "sin-texto-de-guiones",
             "hojas-linux-originales")
VARIANTES_CON_AUDITADO = {"principal": "Auditado", "alta": "Auditado_alta"}
COLUMNAS = ["ata_id", "iter", "timestamp_utc", "agent_name", "rule_id", "rule_level", "rule_groups", "rs_origen",
            "rule_description", "categoria", "motivo", "atribucion", "revision", "veredicto_humano", "evidencia"]
DE_ATAQUE = ("GUION", "ARBOL", "DELEGADO")


def leer_csv(ruta):
    with open(ruta, "rb") as fh:
        t = fh.read().decode("utf-8-sig", "replace")
    return list(csv.DictReader(l for l in t.splitlines(True) if not l.startswith("#")))


def sha256(ruta):
    with open(ruta, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# ------------------------------------------------------------------ listas y juicios
def leer_lista(ruta, guiones):
    out = collections.defaultdict(set)
    vistos = set()
    for f in leer_csv(ruta):
        g = f["guion"].strip()
        vistos.add(g)
        prog = P.base_nombre(f["programa"])
        if prog and prog != "ninguno":
            out[g].add(prog)
    faltan, sobran = guiones - vistos, vistos - guiones
    if faltan or sobran:
        raise ValueError("%s: guiones sin respuesta %s; desconocidos %s" % (ruta, sorted(faltan), sorted(sobran)))
    return {g: out.get(g, set()) for g in guiones}


def leer_juicios(ruta, ids):
    out = {}
    for f in leer_csv(ruta):
        i, v = f["id"].strip(), f["veredicto"].strip().upper()
        if v not in ("SI", "NO", "DUDA"):
            raise ValueError("%s: veredicto no valido %r en %s" % (ruta, v, i))
        if i in out:
            raise ValueError("%s: id repetido %s" % (ruta, i))
        out[i] = v
    if set(out) != ids:
        raise ValueError("%s: faltan %d y sobran %d candidatos" % (ruta, len(ids - set(out)), len(set(out) - ids)))
    return out


def listas_originales(repo="."):
    """Programas de las hojas `esperado` de Linux, escritas ANTES de atacar (variante de calibracion)."""
    out = {}
    for ruta in glob.glob(os.path.join(repo, "Dataset/Ataques/Comandos/T*/ATA*_esperado*.csv")):
        nombre = os.path.basename(ruta)
        guion = nombre.replace("_esperado_rev.csv", "_ataque_rev.sh").replace("_esperado.csv", "_ataque.sh")
        out[guion] = {P.base_nombre(f["patron"]) for f in leer_csv(ruta)
                      if f["tipo"] == "deteccion" and f["campo"] == "audit_exe"}
    return out


# ------------------------------------------------------------------ decision
def decidir(fila, variante, listas, juicios):
    """(cuenta: bool, motivo: str). La unica funcion que decide, igual para los dos sistemas."""
    so, grupo = fila["plataforma"], fila["grupo"]
    if variante == "sin-texto-de-guiones" and fila["texto_guion"]:
        return False, "variante:sin_texto_de_guiones"
    if grupo == "PROGRAMA":
        if fila["origen"] not in ("ARBOL", "DELEGADO"):
            return False, "R3:programa_no_lanzado_por_el_guion"
        if R.es_interprete(so, fila["programas"]):
            if variante == "con-interpretes":
                return True, "variante:interprete_hijo_del_guion"
            return False, "R3:interprete"
        if variante == "alta":
            lista = listas["alta"].get(fila["guion"], set())
        elif variante == "hojas-linux-originales" and so == "linux":
            lista = listas["originales"].get(fila["guion"], set())
        else:
            lista = listas["principal"].get(fila["guion"], set())
        for n in sorted(fila["programas"]):
            if any(fnmatch.fnmatchcase(n, patron) for patron in lista):
                return True, "programa:%s" % n
        return False, "R3:programa_no_es_de_la_tecnica"
    if grupo == "R4_fichero_lab":
        if variante == "con-ficheros-lab":
            return True, "variante:fichero_del_laboratorio"
        return False, "R4:fichero_del_laboratorio"
    if grupo == "R5_candidato":
        v1, v2 = juicios[0][fila["candidato"]], juicios[1][fila["candidato"]]
        if variante == "alta":
            ok = v1 in ("SI", "DUDA") or v2 in ("SI", "DUDA")
        else:
            ok = v1 == "SI" and v2 == "SI"
        return ok, "juicio:%s/%s" % (v1, v2)
    return False, {"R1_origen": "R1:preparacion_lanzador_o_arranque", "R2_hora": "R2:fuera_de_la_ejecucion",
                   "R5_fondo": "R5:fondo"}[grupo]


def categoria_no_contada(fila, motivo, categoria_v2):
    """Categoria de lo que no cuenta, con las etiquetas que entienden los programas de tablas."""
    if motivo.startswith(("R1:", "R2:", "R5:fondo")):
        return "auto_ruido" if categoria_v2 == "auto_ruido" else "ruido_conocido"
    if fila["origen"] in DE_ATAQUE or motivo.startswith(("juicio:", "R4:")):
        return "artefacto_ataque"
    return "auto_ruido" if categoria_v2 == "auto_ruido" else "ruido_conocido"


def detecta(filas_det, umbral):
    return any(f["rs_origen"] in RS_VIRGEN and int(f["rule_level"]) >= umbral for f in filas_det)


def doble_iteracion(a, b):
    """Criterio de la metrica (C1': mismos rule.id; C2': |n2-n1| <= max(2, 10 % n1)); sin dudosas por construccion."""
    ids_a, ids_b = {f["rule_id"] for f in a}, {f["rule_id"] for f in b}
    if ids_a != ids_b:
        return "review"
    return "iguales" if abs(len(b) - len(a)) <= max(2, 0.10 * len(a)) else "review"


def escribir_csv(ruta, comentario, columnas, filas):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    buf = io.StringIO()
    if comentario:
        buf.write("# " + comentario + "\n")
    w = csv.DictWriter(buf, columnas, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    w.writerows(filas)
    with open(ruta, "wb") as fh:
        fh.write(buf.getvalue().encode("utf-8"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rastro", required=True)
    ap.add_argument("--datos", required=True)
    ap.add_argument("--salida", required=True)
    ap.add_argument("--resumen", required=True)
    a = ap.parse_args(argv)

    with gzip.open(a.rastro, "rt", encoding="utf-8") as fh:
        rastro = [json.loads(l) for l in fh]
    guiones = {f["guion"] for f in rastro}
    ids = {f["candidato"] for f in rastro if f["grupo"] == "R5_candidato"}
    ruta = {k: os.path.join(a.datos, k + ".csv") for k in
            ("listas_evaluador1", "listas_evaluador2", "juicios_evaluador1", "juicios_evaluador2")}
    l1, l2 = leer_lista(ruta["listas_evaluador1"], guiones), leer_lista(ruta["listas_evaluador2"], guiones)
    listas = {"principal": {g: l1[g] & l2[g] for g in guiones}, "alta": {g: l1[g] | l2[g] for g in guiones},
              "originales": listas_originales()}
    juicios = (leer_juicios(ruta["juicios_evaluador1"], ids), leer_juicios(ruta["juicios_evaluador2"], ids))
    huellas = " | ".join("%s_sha256=%s" % (k, sha256(v)) for k, v in sorted(ruta.items()))
    huella_rastro = sha256(a.rastro)

    por_ventana = collections.OrderedDict()
    for f in rastro:
        por_ventana.setdefault((f["plataforma"], f["tag"]), []).append(f)

    rep = {r["ata_id"] for r in leer_csv("Hojas/repeticiones.csv")}
    contadas = collections.defaultdict(dict)  # variante -> (so, tag) -> filas contadas
    registro = []                             # una fila por alerta contada (en cualquier variante)
    for (so, tag), filas in por_ventana.items():
        viejo = leer_csv(os.path.join(BASE_V2[so], "M1b", "Auditado", tag + "-Audited.csv"))
        grupos = collections.defaultdict(list)
        for f in filas:
            grupos[(f["rule_id"], f["ts"][:23])].append(f)
        pares, usados = [], collections.Counter()
        for v in viejo:  # mismas alertas, una a una; dentro de un mismo (regla, instante) son intercambiables
            k = (v["rule_id"], v["timestamp_utc"][:23])
            pares.append((v, grupos[k][usados[k]]))
            usados[k] += 1
        if len(pares) != len(filas):
            raise ValueError("%s: %d filas en el auditado y %d en el rastro" % (tag, len(pares), len(filas)))
        for variante in VARIANTES:
            if variante == "hojas-linux-originales" and so != "linux":
                continue
            nuevas = []
            for v, f in pares:
                cuenta, motivo = decidir(f, variante, listas, juicios)
                n = {c: v[c] for c in COLUMNAS[:9]}
                n["categoria"] = "deteccion" if cuenta else categoria_no_contada(f, motivo, v["categoria"])
                n.update(motivo=("causal:" if cuenta else "causal_no:") + motivo, atribucion="", revision="",
                         veredicto_humano="",
                         evidencia=re.sub(r"\s+", " ", "origen=%s;%s" % (
                             f["origen"], (",".join(f["programas"]) if f["tipo"] == "programa" else f["objeto"])))[:200])
                nuevas.append(n)
                if cuenta and variante in ("principal", "alta"):
                    registro.append(dict(plataforma=so, tag=tag, variante=variante, rule_id=f["rule_id"],
                                         nivel=f["nivel"], origen=f["origen"], grupo=f["grupo"], motivo=motivo,
                                         candidato=f.get("candidato", ""), ts=f["ts"],
                                         programas=",".join(f["programas"]), objeto=f["objeto"][:200]))
            contadas[variante][(so, tag)] = [n for n in nuevas if n["categoria"] == "deteccion"]
            if variante in VARIANTES_CON_AUDITADO:
                destino = os.path.join(a.salida, so + "_" + SUF, VARIANTES_CON_AUDITADO[variante], tag + "-Audited.csv")
                comentario = ("%s-Audited.csv | recuento-wazuh, pertenencia causal v1 | variante=%s | rastro_sha256=%s | "
                              "auditado_v2_sha256=%s | %s" % (tag, variante, huella_rastro, sha256(os.path.join(
                                  BASE_V2[so], "M1b", "Auditado", tag + "-Audited.csv")), huellas))
                escribir_csv(destino, comentario, COLUMNAS, nuevas)

    # resumen por caso, variante y umbral (ventana canonica; C1 = RS1+RS2)
    casos = collections.defaultdict(list)
    for so, tag in por_ventana:
        casos[(so, tag.split("_")[0])].append(tag)
    filas_res, repro = [], []
    for (so, ata), tags in sorted(casos.items()):
        pref = "rev" if ata in rep else "iter"
        canon, otra = "%s_%s1" % (ata, pref), "%s_%s2" % (ata, pref)
        for variante in VARIANTES:
            if (so, canon) not in contadas[variante]:
                continue
            for etiqueta, tag in (("canonica", canon), ("segunda", otra)):
                det = contadas[variante][(so, tag)]
                fila = {"plataforma": so, "ata_id": ata, "variante": variante, "ventana": etiqueta, "tag": tag,
                        "n_alertas": len(det), "rule_ids": " ".join(sorted({d["rule_id"] for d in det}))}
                for u in UMBRALES:
                    fila["N%d" % u] = int(detecta(det, u))
                filas_res.append(fila)
            if variante == "principal":
                repro.append({"plataforma": so, "ata_id": ata, "canonica": canon, "segunda": otra,
                              "doble_iteracion": doble_iteracion(contadas[variante][(so, canon)],
                                                                 contadas[variante][(so, otra)])})
    os.makedirs(a.resumen, exist_ok=True)
    escribir_csv(os.path.join(a.resumen, "casos_por_variante.csv"), "recuento-wazuh | rastro_sha256=%s | %s" % (
        huella_rastro, huellas), ["plataforma", "ata_id", "variante", "ventana", "tag"] +
        ["N%d" % u for u in UMBRALES] + ["n_alertas", "rule_ids"], filas_res)
    escribir_csv(os.path.join(a.resumen, "repeticiones_%s.csv" % SUF), "", list(repro[0]), repro)
    registro.sort(key=lambda r: (r["variante"], r["plataforma"], r["tag"], r["ts"], r["rule_id"], r["objeto"]))
    escribir_csv(os.path.join(a.resumen, "alertas_contadas.csv"), "", list(registro[0]), registro)

    # bitacoras v3: copia de las v2 con las rutas de auditado v3 y la doble iteracion recalculada
    dob = {(x["plataforma"], x["ata_id"]): x["doble_iteracion"] for x in repro}
    for (so, ata) in sorted(casos):
        with open(os.path.join(BASE_V2[so], "Bitacora", ata + ".json"), encoding="utf-8") as fh:
            b = json.load(fh)
        for it in b.get("iteraciones", []):
            nombre = os.path.basename(str(it.get("audited", "")))
            if nombre:
                it["audited"] = "%s/%s_%s/Auditado/%s" % (a.salida.replace("\\", "/"), so, SUF, nombre)
        b["doble_iteracion"] = dob[(so, ata)]
        b["recuento"] = "pertenencia causal v1 (_fases/recuento-wazuh)"
        destino = os.path.join(a.salida, so + "_" + SUF, "Bitacora", ata + ".json")
        os.makedirs(os.path.dirname(destino), exist_ok=True)
        with open(destino, "wb") as fh:
            fh.write((json.dumps(b, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))

    # control: programas de la tecnica vistos tras el arranque y NO atribuidos al guion
    perdidos = collections.Counter()
    for f in rastro:
        if (f["grupo"] == "PROGRAMA" and f["origen"] in ("SISTEMA", "SIN_PROCESO") and f["seg"] is not None
                and f["seg"] >= 0 and not R.es_interprete(f["plataforma"], f["programas"])):
            comunes = set(f["programas"]) & listas["alta"].get(f["guion"], set())
            if comunes:
                perdidos[(f["plataforma"], f["tag"], ",".join(sorted(comunes)), f["orden"][:120])] += 1
    escribir_csv(os.path.join(a.resumen, "control_no_atribuidos.csv"), "",
                 ["plataforma", "tag", "programa", "orden", "alertas"],
                 [dict(zip(["plataforma", "tag", "programa", "orden"], k), alertas=n) for k, n in sorted(perdidos.items())])

    for so in ("linux", "windows"):
        total = len({k for k in casos if k[0] == so})
        print("\n== %s (%d casos, ventana canonica, C1)" % (so, total))
        for variante in VARIANTES:
            fs = [f for f in filas_res if f["plataforma"] == so and f["variante"] == variante and f["ventana"] == "canonica"]
            if fs:
                print("   %-24s " % variante + "  ".join("N%d=%d" % (u, sum(f["N%d" % u] for f in fs)) for u in UMBRALES))
        print("   repeticiones en 'review':", sum(1 for x in repro if x["plataforma"] == so and x["doble_iteracion"] == "review"))
    print("\nprogramas de la tecnica NO atribuidos al guion (filas):", len(perdidos))
    return 0


if __name__ == "__main__":
    sys.exit(main())
