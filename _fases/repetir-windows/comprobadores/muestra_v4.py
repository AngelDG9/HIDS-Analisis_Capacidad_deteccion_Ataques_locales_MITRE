# Generado desde muestra.py: lee del crudo TODAS las alertas contadas de las ventanas nuevas y una muestra de las descartadas.
# -*- coding: utf-8 -*-
"""Muestra al azar (semilla fija) de 20 alertas contadas y 20 descartadas por sistema, leidas del CRUDO.
Solo lee. Uso (raiz del repo): python muestra.py"""
import collections
import gzip
import json
import random
import re
import sys

sys.path.insert(0, "_artefactos/scripts")
import recuento_contar as C  # noqa: E402
import recuento_extraer as E  # noqa: E402
import recuento_procedencia as P  # noqa: E402

rng = random.Random(20261202)
NUEVOS = {"linux": {"ATA049"}, "windows": {"ATA058", "ATA078", "ATA080", "ATA091", "ATA098", "ATA099", "ATA100", "ATA101", "ATA102", "ATA106"}}
for so, ag in (("linux", "001"), ("windows", "002")):
    contadas, resto = [], []
    for tag in E.ventanas_de(so):
        if tag.split("_")[0] not in NUEVOS[so]:
            continue
        for f in C.leer_csv("Dataset/Ataques/Resultados/Wazuh/%s_v4/Auditado/%s-Audited.csv" % (so, tag)):
            (contadas if f["categoria"] == "deteccion" else resto).append((tag, f))
    # en lo descartado se prioriza lo que mas podria ser un error: lo que viene del ataque y lo de R5
    dudosos = [x for x in resto if x[1]["categoria"] == "artefacto_ataque"]
    otros = [x for x in resto if x[1]["categoria"] != "artefacto_ataque"]
    for nombre, grupo in (("CONTADAS (todas las de las ventanas nuevas, variante principal)", contadas),
                          ("DESCARTADAS", rng.sample(dudosos, min(12, len(dudosos))) + rng.sample(otros, 8))):
        print("\n######## %s %s" % (so, nombre))
        cache = {}
        for tag, f in sorted(grupo, key=lambda x: (x[0], x[1]["timestamp_utc"])):
            if tag not in cache:
                fin = P.epoch(E.tiempos(so, tag)["T1"]) + 2
                cache[tag] = list(P.leer_jsonl(P.ficheros_crudo(E.RAW[so], tag, "alerts", ag), fin, []))
            cand = [d for d in cache[tag] if d["rule"]["id"] == f["rule_id"] and d["timestamp"][:23] == f["timestamp_utc"][:23]]
            # varias alertas pueden compartir regla y milisegundo: se enseña la que corresponde a esta fila
            esperado = f["evidencia"].split(";", 1)[1] if ";" in f["evidencia"] else ""

            def casa(x):
                au = (x.get("data") or {}).get("audit") or {}
                if au.get("pid") and au.get("exe"):
                    nombres = {P.base_nombre(au["exe"]), P.base_nombre(P._audit_arg(x.get("full_log", ""), 0) or "")} - {""}
                    return set(esperado.split(",")) == nombres
                return True
            d = next((x for x in cand if casa(x)), cand[0])
            data = d.get("data") or {}
            if data.get("audit", {}).get("pid"):
                a = data["audit"]
                crudo = "pid %s<-%s %s | %s" % (a.get("pid"), a.get("ppid"), (P._audit_orden(d.get("full_log", "")) or a.get("exe", ""))[:90],
                                                (P._audit_cwd(a, d.get("full_log", "")))[-35:])
            elif d.get("syscheck"):
                s = d["syscheck"]
                crudo = "FIM %s %s mtime=%s" % (s.get("event"), s.get("path", "")[-70:], s.get("mtime_after"))
            elif data.get("win"):
                w = data["win"]
                e = w.get("eventdata", {})
                crudo = "%s/%s %s" % (w["system"].get("channel", "").split("-")[-1], w["system"].get("eventID"),
                                      re.sub(r"\s+", " ", e.get("commandLine") or e.get("targetObject") or e.get("targetFilename") or e.get("newProcessName") or e.get("scriptBlockText") or e.get("targetUserName") or "")[:120])
            else:
                crudo = d.get("full_log", "")[:140]
            motivo = f["motivo"].replace("causal_no:", "").replace("causal:", "")
            print("%-13s %-6s %-44s %s\n               %s" % (tag, f["rule_id"], motivo[:44], f["evidencia"].split(";")[0], crudo))
