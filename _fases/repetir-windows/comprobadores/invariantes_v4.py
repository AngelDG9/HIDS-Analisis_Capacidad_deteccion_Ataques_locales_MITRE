# Generado desde _fases/recuento-wazuh/comprobadores/invariantes.py (mismas comprobaciones; solo cambian rutas v3->v4).
# Uso (raiz del repo, con TFG_RECUENTO_BASE_* apuntando a la base union): python _fases/repetir-windows/comprobadores/invariantes_v4.py
# -*- coding: utf-8 -*-
"""Comprobaciones fijadas en el plan, sobre los ficheros FINALES (auditados v4 frente a la base union v2+v4, listas y
juicios). Solo lee. Uso (raiz del repo): python invariantes.py"""
import collections
import fnmatch
import re
import sys

sys.path.insert(0, "_artefactos/scripts")
import recuento_contar as C  # noqa: E402  (solo la lectura de CSV)
import recuento_extraer as E  # noqa: E402

D = "_fases/repetir-windows/datos/recuento"
INTERPRETES = {"linux": {"sh", "bash", "dash"}, "windows": {"cmd.exe", "powershell.exe"}}


def listas(n):
    out = collections.defaultdict(set)
    for f in C.leer_csv("%s/listas_evaluador%d.csv" % (D, n)):
        if f["programa"].strip().lower() != "ninguno":
            out[f["guion"]].add(f["programa"].strip().lower())
    return out


l1, l2 = listas(1), listas(2)
fallos = collections.Counter()
revisadas = contadas = 0
CLAVE = ("timestamp_utc", "rule_id", "rule_level", "rs_origen", "agent_name", "rule_groups", "rule_description")
for so in ("linux", "windows"):
    for tag in E.ventanas_de(so):
        v2 = C.leer_csv("%s/M1b/Auditado/%s-Audited.csv" % (E.BASE[so], tag))
        v3 = C.leer_csv("Dataset/Ataques/Resultados/Wazuh/%s_v4/Auditado/%s-Audited.csv" % (so, tag))
        revisadas += len(v3)
        if [tuple(x[k] for k in CLAVE) for x in v2] != [tuple(x[k] for k in CLAVE) for x in v3]:
            fallos["las alertas no son las mismas que en v2, una a una"] += 1
        guion = E.guion_de(so, tag)
        for x in v3:
            if x["categoria"] == "dudosa":
                fallos["queda una dudosa"] += 1
            if x["categoria"] != "deteccion":
                continue
            contadas += 1
            motivo = x["motivo"]
            origen = x["evidencia"].split(";")[0].replace("origen=", "")
            if origen in ("SSH", "LANZADOR", "ARRANQUE"):
                fallos["cuenta algo de la preparacion, el lanzador o el arranque"] += 1
            if motivo.startswith("causal:programa:"):
                p = motivo.split("causal:programa:", 1)[1]
                if origen not in ("ARBOL", "DELEGADO"):
                    fallos["programa contado que no lanzo el guion"] += 1
                if p in INTERPRETES[so]:
                    fallos["cuenta un interprete"] += 1
                if not any(fnmatch.fnmatchcase(p, q) for q in (l1[guion] & l2[guion])):
                    fallos["programa contado que no esta en las dos listas"] += 1
            elif motivo != "causal:juicio:SI/SI":
                fallos["contado sin programa de lista ni SI de los dos: " + motivo] += 1
            if "R4" in motivo:
                fallos["cuenta un fichero del laboratorio en la principal"] += 1
# las cifras de las tablas salen de los mismos auditados que el resumen
res = C.leer_csv(D + "/casos_por_variante.csv")
for so, tabla in (("linux", "Hojas/T2_ataques_v4.csv"), ("windows", "Hojas/T2_ataques_windows_v4.csv")):
    t2 = {(r["ata_id"], r["umbral"]): r["Detection"].upper().startswith("S") for r in C.leer_csv(tabla)
          if r["config"] == "C1"}
    for r in res:
        if r["plataforma"] == so and r["variante"] == "principal" and r["ventana"] == "canonica":
            for u in (0, 3, 7, 10, 12):
                if t2[(r["ata_id"], str(u))] != (r["N%d" % u] == "1"):
                    fallos["la tabla T2 y el resumen no coinciden"] += 1
print("alertas revisadas: %d | contadas (principal, todas las ventanas): %d" % (revisadas, contadas))
print("FALLOS:", dict(fallos) if fallos else "ninguno")
sys.exit(1 if fallos else 0)
