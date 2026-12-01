#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_preparar_ciego.py - copia el CODIGO de cada ataque a una carpeta ciega para los evaluadores.

Bloque `recuento-wazuh`, paso 1. Solo lee el repositorio. No copia hojas `esperado`, fichas, README ni
resultados. Las lineas que son solo comentario se dejan EN BLANCO (se conservan los numeros de linea), igual
en los dos sistemas.

Uso:  python recuento_preparar_ciego.py --repo RAIZ --out CARPETA
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import os
import re
import sys

CODIGO = (".sh", ".ps1", ".pl", ".py", ".c")
ATA = re.compile(r"^(ATA\d{3})_")
# auxiliares sin prefijo ATA que forman parte de un ataque
AUXILIARES = {"cron_job.sh", "lease_script.sh", "udhcpd.conf"}


def sin_comentarios(texto: str, ext: str) -> str:
    out, bloque = [], False
    for i, linea in enumerate(texto.split("\n")):
        s = linea.strip()
        if ext == ".ps1":
            if bloque:
                out.append("")
                if "#>" in s:
                    bloque = False
                continue
            if s.startswith("<#"):
                out.append("")
                bloque = "#>" not in s
                continue
        if ext == ".c":
            if bloque:
                out.append("")
                if "*/" in s:
                    bloque = False
                continue
            if s.startswith("/*"):
                out.append("")
                bloque = "*/" not in s
                continue
            out.append("" if s.startswith("//") else linea)
            continue
        if s.startswith("#") and not (i == 0 and s.startswith("#!")):
            out.append("")
        else:
            out.append(linea)
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    base = os.path.join(a.repo, "Dataset", "Ataques", "Comandos")
    n = 0
    principales = {"linux": [], "windows": []}
    manifiesto = []
    carpetas = sorted(glob.glob(os.path.join(base, "T*"))) + sorted(glob.glob(os.path.join(base, "windows", "T*")))
    for carpeta in carpetas:
        so = "windows" if os.path.basename(os.path.dirname(carpeta)) == "windows" else "linux"
        ficheros = [f for f in sorted(os.listdir(carpeta)) if os.path.isfile(os.path.join(carpeta, f))]
        atas = sorted({ATA.match(f).group(1) for f in ficheros if ATA.match(f)})
        for f in ficheros:
            ext = os.path.splitext(f)[1].lower()
            m = ATA.match(f)
            if not ((m and ext in CODIGO) or f in AUXILIARES):
                continue
            destinos = [m.group(1)] if m else atas
            texto = open(os.path.join(carpeta, f), "rb").read().decode("utf-8-sig", "replace").replace("\r\n", "\n")
            limpio = sin_comentarios(texto, ext)
            for ata in destinos:
                d = os.path.join(a.out, so, ata)
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, f), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(limpio)
                n += 1
                manifiesto.append("%s  %s/%s/%s" % (hashlib.sha256(limpio.encode("utf-8")).hexdigest(), so, ata, f))
            if m and re.search(r"_ataque(_rev)?\.(sh|ps1)$", f):
                principales[so].append(f)
    for so, lst in principales.items():
        with open(os.path.join(a.out, "guiones_%s.txt" % so), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(sorted(lst)) + "\n")
    with open(os.path.join(a.out, "MANIFEST.sha256"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(sorted(manifiesto)) + "\n")
    print("ficheros copiados:", n, "| guiones de ataque: linux", len(principales["linux"]), "windows", len(principales["windows"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
