# Generado desde _fases/recuento-wazuh/comprobadores/preparar_verificacion.py (solo cambia la carpeta de listas y juicios).
# -*- coding: utf-8 -*-
"""Prepara la carpeta de la segunda implementacion independiente. Uso (raiz del repo):
python preparar_verificacion.py <extraccion> <carpeta_destino>"""
import csv
import glob
import gzip
import json
import os
import shutil
import sys

sys.path.insert(0, "_artefactos/scripts")
import recuento_contar as C  # noqa: E402  (solo para leer CSV)
import recuento_extraer as E  # noqa: E402  (solo para los tiempos de ventana)

extraccion, destino = sys.argv[1], sys.argv[2]
datos = "_fases/repetir-windows/datos/recuento"
os.makedirs(os.path.join(destino, "entrada"), exist_ok=True)
os.makedirs(os.path.join(destino, "salida"), exist_ok=True)
ent = os.path.join(destino, "entrada")
shutil.copy("_fases/recuento-wazuh/comprobadores/ESPECIFICACION_segunda_implementacion.md", os.path.join(ent, "ESPECIFICACION.md"))
for n in ("listas_evaluador1.csv", "listas_evaluador2.csv"):
    shutil.copy(os.path.join(datos, n), ent)

universo, ventanas = [], []
for so in ("linux", "windows"):
    for tag in E.ventanas_de(so):
        ventanas.append((so, tag, E.tiempos(so, tag)["T1"]))
        for f in C.leer_csv("%s/M1b/Auditado/%s-Audited.csv" % (E.BASE[so], tag)):
            universo.append((so, tag, f["rule_id"], f["rule_level"], f["timestamp_utc"], f["rs_origen"]))
with open(os.path.join(ent, "universo_alertas.csv"), "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["plataforma", "tag", "rule_id", "nivel", "ts", "rs"])
    w.writerows(universo)
with open(os.path.join(ent, "ventanas.csv"), "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["plataforma", "tag", "t1_utc"])
    w.writerows(ventanas)

j = [{x["id"]: x["veredicto"] for x in C.leer_csv(os.path.join(datos, "juicios_evaluador%d.csv" % n))} for n in (1, 2)]
with gzip.open(os.path.join(extraccion, "rastro.jsonl.gz"), "rt", encoding="utf-8") as fh, \
        open(os.path.join(ent, "juicios_por_alerta.csv"), "w", encoding="utf-8", newline="") as out:
    w = csv.writer(out)
    w.writerow(["plataforma", "tag", "rule_id", "ts", "objeto", "v1", "v2"])
    for linea in fh:
        f = json.loads(linea)
        if f["grupo"] == "R5_candidato":
            w.writerow([f["plataforma"], f["tag"], f["rule_id"], f["ts"], f["objeto"][:300],
                        j[0][f["candidato"]], j[1][f["candidato"]]])

rep = {r["ata_id"] for r in C.leer_csv("Hojas/repeticiones.csv")}
casos = sorted({(so, tag.split("_")[0]) for so, tag, _t in ventanas})
with open(os.path.join(ent, "casos_canonicos.txt"), "w", encoding="utf-8", newline="\n") as fh:
    for so, ata in casos:
        fh.write("%s %s_%s\n" % (so, ata, "rev1" if ata in rep else "iter1"))
print("universo", len(universo), "| ventanas", len(ventanas), "| casos", len(casos))
