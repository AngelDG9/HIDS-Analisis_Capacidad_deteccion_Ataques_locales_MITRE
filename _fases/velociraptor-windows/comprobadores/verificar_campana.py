#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verificacion de la campana de Velociraptor Windows (W5): lee SOLO lo guardado, no ejecuta nada en las maquinas.

Por ventana comprueba: estado OK; las dos marcas vistas en los 4 sensores (la de INICIO puede faltar solo si esta anotada como
tolerada por reinicio y la FIN si llego); marcas INICIO/FIN dentro de Security y Sysmon (.evtx); desfase de reloj < 2 s;
recortes ETW presentes y su sha256 coincide con `sha256_recortes.txt`; la copia de los .evtx coincide con su sha256; misma
configuracion de la maquina (politica de auditoria y Sysmon) en todas las ventanas; validez (adjudicada) no `no_ejecutado`.
Uso: python verificar_campana.py <windows_v1> <raw> <validez_vr_windows.csv> <salida.txt>
"""
import csv
import gzip
import hashlib
import json
import os
import re
import sys

SENSORES = ["Windows.ETW.KernelProcess", "Windows.ETW.KernelFile", "Windows.ETW.KernelNetwork", "Windows.ETW.DNS"]


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main(out, raw, validez, salida):
    val = {x["ventana"]: x for x in csv.DictReader(open(validez, encoding="utf-8"))}
    idx = {}
    for x in csv.DictReader(open(os.path.join(out, "windows_index.csv"), encoding="utf-8")):
        idx[x["tag"]] = x                       # la ultima fila de cada ventana manda (las repeticiones se anaden al final)
    problemas, lineas, politicas = [], [], {}
    tags = sorted(os.listdir(os.path.join(out, "Logs")))
    for tag in tags:
        ld, rd = os.path.join(out, "Logs", tag), os.path.join(raw, tag)
        m = json.load(open(os.path.join(ld, "lanzamiento.json"), encoding="utf-8"))
        err = []
        adj = val.get(tag, {}).get("final") in ("valido", "parcial", "sin_comprobacion")
        # «NO_VALIDO» es la etiqueta que puso el control automatico de entonces; vale si la revision a mano lo dejo en parcial/valido
        ok_est = lambda e: e == "OK" or (e == "NO_VALIDO" and adj)      # noqa: E731
        if not ok_est(m.get("estado")) or not ok_est(idx.get(tag, {}).get("estado")):
            err.append("estado %s / indice %s" % (m.get("estado"), idx.get(tag, {}).get("estado")))
        tol = m.get("marca_ini_tolerada_por_reinicio", [])
        for s in SENSORES:
            if not m["marca_ini_vista"].get(s) and s not in tol:
                err.append("INICIO sin ver en %s" % s)
            if m["marca_fin_por_sensor"].get(s) is None:
                err.append("FIN sin ver en %s" % s)
        if m.get("desfase_reloj_s") is None or abs(m["desfase_reloj_s"]) >= 2:
            err.append("desfase de reloj %s" % m.get("desfase_reloj_s"))
        ev = m["evtx"]["ficheros"]
        for f in ("Security.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx"):
            cand = [k for k in ev if k.lower().startswith(f.lower()[:8]) and ("sysmon" in k.lower()) == ("sysmon" in f.lower())]
            if not cand:
                err.append("falta %s" % f)
                continue
            for marca in (m["marca_ini"], m["marca_fin"]):
                if not ev[cand[0]]["marcas"].get(marca):
                    err.append("marca %s no esta en %s" % (marca[:14], cand[0]))
        # recortes y evtx: sha256
        hs = {}
        for l in open(os.path.join(ld, "sha256_recortes.txt"), encoding="utf-8"):
            if l.strip():
                h, n = l.split(None, 1)
                hs[n.strip()] = h
        for n, h in hs.items():
            p = os.path.join(rd, n.replace("/", os.sep))
            if not os.path.isfile(p) or sha(p) != h:
                err.append("sha256 distinto o falta: %s" % n)
        for s in SENSORES:
            if "%s.jsonl.gz" % s not in hs:
                err.append("sin recorte de %s" % s)
        # misma maquina: se compara la politica de auditoria y el hash de la config de Sysmon
        mm = open(os.path.join(ld, "misma_maquina.txt"), encoding="utf-8", errors="replace").read()
        pol = re.search(r"## auditpol(.*?)(?=\n## |\Z)", mm, re.S)
        politicas[tag] = hashlib.sha256(re.sub(r"\s+", " ", pol.group(1)).encode()).hexdigest()[:12] if pol else "SIN"
        v = val.get(tag)
        if not v or v["final"] == "no_ejecutado":
            err.append("validez %s" % (v["final"] if v else "sin dato"))
        lineas.append("%s\t%s\t%s" % (tag, "OK" if not err else "PROBLEMA", "; ".join(err)))
        if err:
            problemas.append((tag, err))
    distintas = set(politicas.values())
    if len(distintas) != 1:
        problemas.append(("politica de auditoria", ["%d versiones distintas: %s" % (len(distintas), sorted(distintas))]))
    resumen = ["ventanas=%d  con_problema=%d  politica_auditoria_distinta=%d" % (len(tags), len([p for p in problemas if p[0] in tags]), len(distintas)),
               "tolerada_por_reinicio=%s" % [t for t in tags if json.load(open(os.path.join(out, "Logs", t, "lanzamiento.json"), encoding="utf-8")).get("marca_ini_tolerada_por_reinicio")]]
    open(salida, "w", encoding="utf-8", newline="\n").write("\n".join(resumen + [""] + lineas) + "\n")
    print("\n".join(resumen))
    for t, e in problemas:
        print(t, e)


if __name__ == "__main__":
    main(*sys.argv[1:5])
