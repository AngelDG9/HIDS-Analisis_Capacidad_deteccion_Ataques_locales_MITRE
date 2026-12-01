# -*- coding: utf-8 -*-
"""Compara dos fotos de huellas de `foto.py` (3 columnas). Solo lee."""
import collections
import sys


def leer(p):
    out = {}
    for linea in open(p, encoding="utf-8"):
        g, h, r = linea.rstrip("\n").split("\t")
        out[r] = (g, h)
    return out


a, b = leer(sys.argv[1]), leer(sys.argv[2])
cambiados = sorted(r for r in set(a) & set(b) if a[r][1] != b[r][1])
borrados, nuevos = sorted(set(a) - set(b)), sorted(set(b) - set(a))
crudo = [r for r, (g, _h) in a.items() if g == "crudo"]
print("antes %d | ahora %d" % (len(a), len(b)))
print("ficheros de datos CRUDOS: %d | cambiados o borrados: %d" % (len(crudo), sum(r in cambiados or r in borrados for r in crudo)))
print("BORRADOS (%d):" % len(borrados), *borrados[:20], sep="\n   ")
print("CAMBIADOS (%d):" % len(cambiados), *cambiados, sep="\n   ")


def grupo(r):
    p = r.split("/")
    if p[0] == "Dataset":
        return "/".join(p[:5])
    return p[0] if len(p) < 3 else "/".join(p[:2])


print("NUEVOS (%d), por carpeta:" % len(nuevos))
for k, n in sorted(collections.Counter(grupo(r) for r in nuevos).items()):
    print("   %4d  %s" % (n, k))
