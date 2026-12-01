#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_extraer.py - paso 2 y 3 del bloque `recuento-wazuh`: rastro y grupo de cada alerta de las 236
ventanas, y lista de candidatos para los evaluadores. Solo lee el crudo y el repo; escribe en --out.

Uso (desde la raiz del repo):  python _artefactos/scripts/recuento_extraer.py --out D:\\TFG-VMs\\recuento-wazuh\\extraccion
"""

from __future__ import annotations

import argparse
import collections
import csv
import glob
import gzip
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import recuento_procedencia as P  # noqa: E402
import recuento_regla as R  # noqa: E402

RAW = {"linux": r"D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw", "windows": r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw"}
BASE = {"linux": "Dataset/Ataques/Resultados/Wazuh/linux_v2", "windows": "Dataset/Ataques/Resultados/Wazuh/windows_v2"}
BASE = {k: os.environ.get("TFG_RECUENTO_BASE_" + k.upper(), v) for k, v in BASE.items()}
RAW = {k: os.environ.get("TFG_RECUENTO_RAW_" + k.upper(), v) for k, v in RAW.items()}
MARGEN_FIN = 2.0  # segundos: t1 lo sella el servidor, ~1 s adelantado respecto a la victima


def leer_csv(ruta):
    with open(ruta, "rb") as fh:
        t = fh.read().decode("utf-8-sig", "replace")
    return list(csv.DictReader(l for l in t.splitlines(True) if not l.startswith("#")))


def guion_de(plataforma, tag):
    ata, rep = tag.split("_")
    if plataforma == "windows":
        return "%s_ataque.ps1" % ata
    return "%s_ataque%s.sh" % (ata, "_rev" if rep.startswith("rev") else "")


def ventanas_de(plataforma):
    return sorted(os.path.basename(p)[:-len("-Audited.csv")]
                  for p in glob.glob(os.path.join(BASE[plataforma], "M1b", "Auditado", "*-Audited.csv")))


def tiempos(plataforma, tag):
    """[T0, T1] de la ventana con la que se hizo el auditado v2: `times.log` (Linux) o, en Windows, la
    bitacora (su t0 se corrigio al instante de lanzamiento)."""
    ruta = os.path.join(BASE[plataforma], "Logs", tag, "times.log")
    if os.path.isfile(ruta):
        t = {}
        with open(ruta, encoding="utf-8") as fh:
            for linea in fh:
                k, _, v = linea.strip().partition("=")
                t[k] = v
        return t
    with open(os.path.join(BASE[plataforma], "Bitacora", tag.split("_")[0] + ".json"), encoding="utf-8") as fh:
        b = json.load(fh)
    its = [x for x in b["iteraciones"] if os.path.basename(x.get("detalle", "")) == tag + "-Detalle.csv"]
    if len(its) != 1:
        raise RuntimeError("%s: %d entradas en la bitacora" % (tag, len(its)))
    return {"T0": its[0]["t0"], "T1": its[0]["t1"]}


def extraer_ventana(plataforma, tag):
    t = tiempos(plataforma, tag)
    fin = P.epoch(t["T1"]) + MARGEN_FIN
    lector = P.LECTOR[plataforma](RAW[plataforma], tag, fin)
    if lector.n_raices != 1:
        raise RuntimeError("%s: %d procesos del guion (se exige 1)" % (tag, lector.n_raices))
    todas = list(lector.alertas())
    # universo = exactamente las alertas del auditado v2 (misma regla y mismo instante): se comparan las mismas
    aud = leer_csv(os.path.join(BASE[plataforma], "M1b", "Auditado", tag + "-Audited.csv"))
    pendientes = collections.Counter((x["rule_id"], x["timestamp_utc"][:23]) for x in aud)
    alertas, fuera = [], []
    for a in todas:
        k = (a["rule_id"], a["ts"][:23])
        if pendientes[k] > 0:
            pendientes[k] -= 1
            alertas.append(a)
        else:
            fuera.append(a)
    # las que quedan fuera deben estar fuera de [t0, t1] segun la hora de la alerta
    t0, t1 = P.epoch(t["T0"]), P.epoch(t["T1"])
    dentro_no_auditadas = sum(1 for a in fuera if t0 + 1 <= P.epoch(a["ts"]) <= t1 - 1)
    for a in alertas:
        a["grupo"] = R.grupo_inicial(plataforma, a, lector.inicio, fin)
        a["seg"] = None if a["hora"] is None else round(a["hora"] - lector.inicio, 3)
    return {"tag": tag, "plataforma": plataforma, "guion": guion_de(plataforma, tag), "inicio": lector.inicio, "fin": fin,
            "alertas": alertas, "n_auditado": len(aud), "n_crudo": len(todas),
            "faltan_en_crudo": sum(pendientes.values()), "sobran_en_crudo": len(fuera),
            "dentro_no_auditadas": dentro_no_auditadas, "lineas_cortadas": len(lector.cortadas),
            "huerfanos": len(lector.huerfanos),
            "delegados": sum(1 for a in alertas if a["origen"] == "DELEGADO")}


REGLAS_WAZUH = r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\ruleset_manager\ruleset\rules"


def patrones_de_texto(carpeta=REGLAS_WAZUH):
    """rule_id -> expresion que la regla de Wazuh busca en el texto del guion (copia del servidor usada en v2)."""
    out = {}
    for ruta in sorted(glob.glob(os.path.join(carpeta, "*powershell*.xml"))):
        with open(ruta, encoding="utf-8", errors="replace") as fh:
            texto = fh.read()
        for m in re.finditer(r'<rule id="(\d+)"[^>]*>(.*?)</rule>', texto, re.S):
            f = re.search(r'<field name="win\.(?:eventdata\.scriptBlockText|system\.message)"[^>]*>(.*?)</field>',
                          m.group(2), re.S)
            if f:
                out[m.group(1)] = f.group(1).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return out


def _compacto(s):
    return re.sub(r"[\s\\]+", "", s).lower()


def guion_original(plataforma, guion):
    base = "Dataset/Ataques/Comandos/windows" if plataforma == "windows" else "Dataset/Ataques/Comandos"
    rutas = glob.glob("%s/T*/%s" % (base, guion))
    if len(rutas) != 1:
        return ""
    with open(rutas[0], "rb") as fh:
        return fh.read().decode("utf-8-sig", "replace").replace("\r\n", "\n")


def lineas_que_disparan(patron, bloque, original="", maximo=6):
    """Donde casa la regla. Wazuh guarda el texto sin saltos de linea: si el bloque registrado es el propio
    fichero del ataque, se buscan las lineas en el original (y se marca cuales son solo comentario); si no,
    se da el fragmento que rodea cada coincidencia."""
    if not patron:
        return []
    try:
        rx = re.compile(patron, re.I)
    except re.error:
        return []
    if original and _compacto(bloque)[:200] and _compacto(bloque)[:200] in _compacto(original):
        codigo, comentario = [], []
        for n, linea in enumerate(original.split("\n"), 1):
            if rx.search(linea):
                s = linea.strip()
                if s.startswith("#"):
                    comentario.append("linea %d [solo comentario] %s" % (n, s[:160]))
                else:
                    codigo.append("linea %d: %s" % (n, s[:160]))
        if codigo or comentario:
            return (codigo + comentario)[:maximo]
    trozos = []
    for m in rx.finditer(bloque):
        trozos.append("fragmento: ..." + bloque[max(0, m.start() - 110):m.end() + 110] + "...")
    return trozos[:3]


SEPARACION_MOMENTOS = 10.0  # segundos


def clave_grupo(a):
    """Lo que debe coincidir para que dos alertas compartan juicio: aviso, objeto, QUIEN lo causo y, en los
    sucesos de Windows, el numero de suceso (la limpieza de numeros del objeto no debe confundirlos)."""
    m = re.match(r"\w+/(\d+)(?:\s|$)", a["objeto"])
    return R.clave_fondo(a) + (a["origen"], P.normalizar_objeto(a["orden"])[:300], m.group(1) if m else "")


def marcar_momentos(alertas):
    """Dentro de una ventana, alertas con la misma clave separadas mas de 10 s son sucesos distintos."""
    por_clave = collections.defaultdict(list)
    for a in alertas:
        if a["grupo"] == "R5_candidato":
            por_clave[clave_grupo(a)].append(a)
    for lista in por_clave.values():
        momento, anterior = 0, None
        for a in sorted(lista, key=lambda x: float("-inf") if x["seg"] is None else x["seg"]):
            if anterior is not None and a["seg"] is not None and a["seg"] - anterior > SEPARACION_MOMENTOS:
                momento += 1
            anterior = a["seg"] if a["seg"] is not None else anterior
            a["momento"] = momento
        # ejecuciones distintas (ordenes distintas sin limpiar, p. ej. dos compilaciones) no se juntan:
        # se numeran por orden de aparicion dentro de cada momento, igual en las dos repeticiones
        vistas = collections.defaultdict(list)
        for a in sorted(lista, key=lambda x: float("-inf") if x["seg"] is None else x["seg"]):
            ordenes = vistas[a["momento"]]
            if a["orden"] not in ordenes:
                ordenes.append(a["orden"])
            a["ejecucion"] = ordenes.index(a["orden"])


def id_candidato(plataforma, guion, a):
    k = "|".join((plataforma, guion) + clave_grupo(a) + (str(a["momento"]), str(a["ejecucion"])))
    return "C" + hashlib.sha1(k.encode("utf-8")).hexdigest()[:10]


ORIGEN_LLANO = {"GUION": "el propio proceso del guion", "ARBOL": "un programa lanzado por el guion",
                "DELEGADO": "un proceso lanzado por un servicio que nombra la carpeta del ataque",
                "SIN_PROCESO": "sin proceso conocido", "SISTEMA": "un proceso del sistema"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    ventanas = []
    for plataforma in ("linux", "windows"):
        for tag in ventanas_de(plataforma):
            ventanas.append(extraer_ventana(plataforma, tag))
        print(plataforma, "ventanas:", sum(1 for v in ventanas if v["plataforma"] == plataforma), flush=True)
    R.aplicar_fondo(ventanas)
    for v in ventanas:
        marcar_momentos(v["alertas"])

    with gzip.GzipFile(os.path.join(a.out, "rastro.jsonl.gz"), "wb", mtime=0) as gz:
        for v in ventanas:
            for al in v["alertas"]:
                fila = {k: al[k] for k in ("ts", "rule_id", "nivel", "grupos", "descripcion", "agente", "tipo", "origen",
                                           "orden", "seg", "rutas", "objeto", "texto_guion", "grupo")}
                fila.update(tag=v["tag"], plataforma=v["plataforma"], guion=v["guion"], programas=sorted(al["programas"]))
                if al["grupo"] == "R5_candidato":
                    fila["candidato"] = id_candidato(v["plataforma"], v["guion"], al)
                fila["orden"] = fila["orden"][:600]
                gz.write((json.dumps(fila, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))

    patrones = patrones_de_texto()
    cand = collections.OrderedDict()
    for v in ventanas:
        for al in v["alertas"]:
            if al["grupo"] != "R5_candidato":
                continue
            i = id_candidato(v["plataforma"], v["guion"], al)
            if i not in cand:
                quien = ORIGEN_LLANO[al["origen"]]
                if al["origen"] in ("GUION", "ARBOL", "DELEGADO", "SISTEMA") and al["orden"]:
                    quien += " [%s]" % al["orden"][:220]
                cuando = "sin hora" if al["seg"] is None else "%+.0f s desde el arranque del guion" % al["seg"]
                objeto = al["objeto"].split(" ", 1)[1] if al["texto_guion"] else al["objeto"]
                if al["texto_guion"]:
                    hall = lineas_que_disparan(patrones.get(al["rule_id"]), al["bloque"],
                                               guion_original(v["plataforma"], v["guion"]))
                    if hall:
                        objeto = "TEXTO DE GUION POWERSHELL; lineas que disparan la regla: " + " || ".join(hall)
                    else:
                        objeto = "TEXTO DE GUION POWERSHELL (principio): " + objeto
                cand[i] = {"id": i, "sistema": v["plataforma"], "guion": v["guion"], "aviso": al["descripcion"],
                           "objeto": re.sub(r"\s+", " ", objeto)[:1300], "quien": re.sub(r"\s+", " ", quien),
                           "cuando": cuando}
    with open(os.path.join(a.out, "candidatos.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, ["id", "sistema", "guion", "aviso", "objeto", "quien", "cuando"])
        w.writeheader()
        w.writerows(sorted(cand.values(), key=lambda c: (c["sistema"], c["guion"], c["id"])))

    fondo = collections.defaultdict(lambda: [set(), 0, "", ""])
    for v in ventanas:
        for al in v["alertas"]:
            if al["grupo"] == "R5_fondo":
                k = (v["plataforma"],) + R.clave_fondo(al)
                fondo[k][0].add(v["tag"].split("_")[0])
                fondo[k][1] += 1
                fondo[k][2], fondo[k][3] = al["descripcion"], al["objeto"][:200]
    with open(os.path.join(a.out, "fondo.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["sistema", "rule_id", "objeto_normalizado", "casos", "alertas", "descripcion", "ejemplo"])
        for k, x in sorted(fondo.items(), key=lambda kv: (kv[0][0], -len(kv[1][0]), kv[0])):
            w.writerow([k[0], k[1], k[2][:200], len(x[0]), x[1], x[2], re.sub(r"\s+", " ", x[3])])

    with open(os.path.join(a.out, "control_ventanas.csv"), "w", encoding="utf-8", newline="") as fh:
        cols = ["plataforma", "tag", "n_auditado", "n_crudo", "faltan_en_crudo", "sobran_en_crudo", "dentro_no_auditadas",
            "lineas_cortadas", "huerfanos", "delegados"]
        w = csv.DictWriter(fh, cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(ventanas)
    for plataforma in ("linux", "windows"):
        vs = [v for v in ventanas if v["plataforma"] == plataforma]
        print("\n==", plataforma, "| alertas usadas", sum(len(v["alertas"]) for v in vs),
              "| del auditado no halladas en crudo:", sum(v["faltan_en_crudo"] for v in vs),
              "| en crudo fuera del auditado:", sum(v["sobran_en_crudo"] for v in vs),
              "(de ellas dentro de la ventana: %d)" % sum(v["dentro_no_auditadas"] for v in vs),
              "| lineas cortadas toleradas:", sum(v["lineas_cortadas"] for v in vs),
              "| huerfanos", sum(v["huerfanos"] for v in vs), "| alertas delegadas", sum(v["delegados"] for v in vs))
        print("  por grupo :", dict(collections.Counter(al["grupo"] for v in vs for al in v["alertas"]).most_common()))
        print("  por origen:", dict(collections.Counter(al["origen"] for v in vs for al in v["alertas"]).most_common()))
        cs = [c for c in cand.values() if c["sistema"] == plataforma]
        print("  candidatos distintos (guion, aviso, objeto):", len(cs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
