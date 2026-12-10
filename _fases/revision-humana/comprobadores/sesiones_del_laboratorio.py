# -*- coding: utf-8 -*-
"""¿Alguna deteccion depende de algo que no causo el ataque sino el laboratorio al entrar en la victima? (solo lee)

Sale de la revision humana (caso 15): un aviso contado coincidia con una entrada por SSH del PC del laboratorio.
Aqui se revisan TODOS los avisos juzgados (grupo R5_candidato) que cuentan en el recuento v4 de Wazuh, en las dos lecturas:
  A  describen algo que provoca el mero hecho de abrir una sesion (sesion de usuario de Linux; servicios «por usuario»
     e inicios de sesion de Windows);
  B  son las comprobaciones de configuracion del propio Wazuh (SCA, reglas 19010-19014), que repite al arrancar.
y se recalculan los casos detectados quitando A, B y los dos.
No vale cruzar solo por la hora: el laboratorio entra justo antes de lanzar cada ataque y arrastraria hasta el texto del guion.
Uso (raiz del repo): python _fases/revision-humana/comprobadores/sesiones_del_laboratorio.py
"""
import collections
import csv
import re

LINUX = r"/run/user/|/run/systemd/(sessions|users|seats)|session-\d+\.scope|user@\d|user-\d+\.slice|motd|/var/log/(wtmp|lastlog|btmp)|/run/utmp"
WINDOWS = r"Services\\+[A-Za-z]+_[0-9a-f]{4,8}\\|Security/(4624|4634|4647|4672)|NTUSER|ProfileList"
SCA = ("19010", "19011", "19012", "19013", "19014")


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(l for l in f if not l.startswith("#")))


def de_sesion(r):
    o = r["objeto"]
    if o.startswith("guion") or "TEXTO DE GUION" in o or r["rule_id"] in SCA:
        return False
    return bool(re.search(LINUX if r["plataforma"] == "linux" else WINDOWS, o))


def main():
    al = leer("_fases/repetir-windows/datos/recuento/alertas_contadas.csv")
    canon = {}
    for f in ("Hojas/T2_ataques_v4.csv", "Hojas/T2_ataques_windows_v4.csv"):
        for r in leer(f):
            canon[r["ata_id"]] = r["ventana_canonica"]

    def casos(filas, var):
        s = {(so, n): set() for so in ("linux", "windows") for n in (0, 7, 10)}
        for r in filas:
            ata, v = r["tag"].split("_", 1)
            if r["variante"] != var or canon.get(ata) != v:
                continue
            for n in (0, 7, 10):
                if int(r["nivel"]) >= n:
                    s[(r["plataforma"], n)].add(ata)
        return s

    juzgados = [r for r in al if r["grupo"] == "R5_candidato"]
    a = [r for r in juzgados if de_sesion(r)]
    b = [r for r in juzgados if r["rule_id"] in SCA]
    print("avisos juzgados que cuentan: %d (principal %d, alta %d)" % (len(juzgados), sum(r["variante"] == "principal" for r in juzgados),
                                                                      sum(r["variante"] == "alta" for r in juzgados)))
    for nombre, g in (("A (propios de abrir sesion)", a), ("B (comprobaciones del propio Wazuh)", b)):
        print("\n%s: principal %d, alta %d" % (nombre, sum(r["variante"] == "principal" for r in g), sum(r["variante"] == "alta" for r in g)))
        for (ata, var), n in sorted(collections.Counter((r["tag"].split("_")[0], r["variante"]) for r in g).items()):
            print("   %s %-9s %d" % (ata, var, n))
    for var in ("principal", "alta"):
        antes = casos(al, var)
        print("\n[%s] casos detectados: tal cual -> sin A / sin B / sin A ni B" % var)
        variantes = [casos([r for r in al if id(r) not in {id(x) for x in g}], var) for g in (a, b, a + b)]
        for k in antes:
            pierde = sorted(antes[k] - variantes[2][k])
            print("   %-8s nivel>=%-2d %2d -> %2d / %2d / %2d %s" % (k[0], k[1], len(antes[k]), len(variantes[0][k]), len(variantes[1][k]),
                                                                len(variantes[2][k]), "(pierde " + ", ".join(pierde) + ")" if pierde else ""))


if __name__ == "__main__":
    main()
