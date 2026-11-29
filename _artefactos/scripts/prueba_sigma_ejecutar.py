#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prueba_sigma_ejecutar.py - PRUEBA PROVISIONAL: aplica reglas Sigma con el motor sigma() de Velociraptor, sin servidor,
sobre los eventos preparados por prueba_sigma_preparar.py. Uso: python prueba_sigma_ejecutar.py <dir_analisis> <carpeta_reglas>
"""
import json
import os
import subprocess
import sys
import time

out, reglas = sys.argv[1].replace("\\", "/"), sys.argv[2].replace("\\", "/")
VR = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
CAMPOS = ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "CurrentDirectory", "LogonId")
VQL = """
LET R <= SELECT read_file(filename=OSPath, length=1000000) AS T FROM glob(globs=Reglas)
SELECT _id, _ventana, _en_ataque, _ts, _pid, Image, CommandLine, ParentImage, ParentCommandLine, _Rule.Id AS regla_id, _Rule.Title AS regla, _Rule.Level AS nivel
FROM sigma(rules=R.T, log_sources=sigma_log_sources(`process_creation/linux/*`={SELECT * FROM parse_jsonl(filename=Fichero)}),
  field_mapping=dict(%s))
""" % ", ".join('%s="x=>x.%s"' % (c, c) for c in CAMPOS)

for nombre, entrada in (("ataques", "v1_eventos.jsonl"), ("legitimo", "v1l_eventos.jsonl")):
    salida, err = os.path.join(out, "sigma_%s.jsonl" % nombre), os.path.join(out, "sigma_%s.err" % nombre)
    t = time.time()
    with open(salida, "wb") as fo, open(err, "wb") as fe:
        p = subprocess.run([VR, "query", "--format", "jsonl", "--env", "Reglas=%s/*.yml" % reglas,
                            "--env", "Fichero=%s/%s" % (out, entrada), VQL], stdout=fo, stderr=fe)
    n = sum(1 for _ in open(salida, "rb"))
    errores = [l for l in open(err, encoding="utf-8", errors="replace") if "ERROR" in l or "sigma" in l.lower()]
    print("%s: rc=%d | avisos=%d | %.0f s | lineas de error/sigma en el log: %d" % (nombre, p.returncode, n, time.time() - t, len(errores)), flush=True)
    for l in errores[:8]:
        print("    ", l.strip()[:300])
print("DONE")
