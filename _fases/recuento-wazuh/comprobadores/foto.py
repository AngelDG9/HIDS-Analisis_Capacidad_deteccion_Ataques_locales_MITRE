# -*- coding: utf-8 -*-
"""Foto de huellas (solo lee) del repositorio y de las carpetas de datos crudos de ataques v2.
Uso, desde la raiz del repo:  python foto.py <salida.tsv>   (3 columnas: grupo, sha256, ruta)."""
import glob
import hashlib
import os
import subprocess
import sys


def ls(*args):
    r = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z", *args], capture_output=True, check=True)
    return [p for p in r.stdout.decode("utf-8").split("\0") if p]


def interesa(p):
    return not (p.startswith(("_recursos/", "Soporte/Ataques/atomic-red-team/", ".pytest_cache/"))
                or "__pycache__" in p or ".pytest_cache" in p)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for trozo in iter(lambda: fh.read(1 << 20), b""):
            h.update(trozo)
    return h.hexdigest()


rutas = [("seguido", p) for p in ls()] + [("sin_seguir", p) for p in ls("--others", "--exclude-standard")]
rutas += [("ignorado", p) for p in ls("--others", "--ignored", "--exclude-standard") if interesa(p)]
for base in (r"D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw", r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw"):
    rutas += [("crudo", p) for p in sorted(glob.glob(os.path.join(base, "*")))]
with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as out:
    n = 0
    for g, p in sorted(set(rutas)):
        if os.path.isfile(p):
            out.write("%s\t%s\t%s\n" % (g, sha(p), p))
            n += 1
print("ficheros en la foto:", n)
