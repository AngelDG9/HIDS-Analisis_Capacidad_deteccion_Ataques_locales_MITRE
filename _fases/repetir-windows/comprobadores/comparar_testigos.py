# -*- coding: utf-8 -*-
"""Compara, por caso testigo y repeticion, las reglas que saltaron el 20-nov (windows_v2) con las de la
sesion nueva (windows_v4): conjuntos de rule_id, y cuantas alertas hay de cada una.

Uso: python comparar_testigos.py ATA070,ATA061,ATA069
No decide solo: muestra reglas que aparecen/desaparecen y la diferencia de alertas; el criterio de parada
(un testigo cambia su deteccion) se aplica despues con el recuento completo.
"""
import collections
import csv
import os
import sys

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "Dataset", "Ataques",
                    "Resultados", "Wazuh")


def reglas(carpeta, tag):
    p = os.path.join(BASE, carpeta, "CSV", tag + "-Detalle.csv")
    c = collections.Counter()
    with open(p, encoding="utf-8", newline="") as fh:
        fh.readline()                                   # comentario
        for fila in csv.DictReader(fh):
            c[fila["rule_id"]] += 1
    return c


def main():
    casos = sys.argv[1].split(",")
    for ata in casos:
        for it in (1, 2):
            tag = "%s_iter%d" % (ata, it)
            a, b = reglas("windows_v2", tag), reglas("windows_v4", tag)
            solo_a = sorted(set(a) - set(b))
            solo_b = sorted(set(b) - set(a))
            print("%s: alertas v2=%d v4=%d | reglas v2=%d v4=%d | solo en 20-nov: %s | solo en la nueva: %s" % (
                tag, sum(a.values()), sum(b.values()), len(a), len(b), solo_a, solo_b))
            for r in sorted(set(a) & set(b)):
                if a[r] != b[r]:
                    print("    regla %s: %d -> %d" % (r, a[r], b[r]))


if __name__ == "__main__":
    main()
