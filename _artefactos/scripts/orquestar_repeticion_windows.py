#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""orquestar_repeticion_windows.py - repite ataques Windows con el MISMO procedimiento del 20-nov
(`orquestar_ataques_windows.py`, sin modificarlo) y tres añadidos:

  1. Copia a la victima, ANTES de t0 y solo del caso, el material externo que el guion necesita
     (rclone, PortableGit, sqlite3, Inveigh, DLL del hook, VHD) con comprobacion de huella.
  2. Control de validez tras cada ventana con los criterios de los dos evaluadores ciegos
     (`validez_ataques.py`): si el guion se paro o no logro su efecto, la ventana NO queda `OK`
     (queda `NO_VALIDO`) y la campaña termina con codigo de salida 1.
  3. Guarda, por ventana, los trozos de los registros de los servicios receptores del host
     (web, sink HTTP/TCP, WebDAV) y las comprobaciones de «misma maquina».

Todo lo demas (foto lab-listo-windows-ataques-gui, lanzador por tarea programada, 2 repeticiones,
FIM forzado, todo el registro guardado, extraccion del Detalle con el mismo ruleset) es el codigo
original, reutilizado tal cual. La contrasena de las VMs solo por la variable TFG_MANAGER_PW.
"""
from __future__ import annotations

import json
import os
import re
import sys

import orquestar_ataques_windows as W
from validez_ataques import evaluar_ventana, leer_criterios

L = W.L
MAT = r"D:\TFG-VMs\material-windows"
RECEPTORES = {n: os.path.join(r"D:\TFG-VMs\lab-logs", n) for n in ("sink_http.log", "sink_webdav.log", "web_access.log")}

# caso -> lista de (origen en el host, destino en la victima, fichero a comprobar (relativo al origen) o None)
# Los destinos son los que esperan los guiones (comprobado leyendo su codigo).
_RCLONE = os.path.join(MAT, "ataques", "rclone", "rclone-v1.68.1-windows-amd64", "rclone.exe")
MATERIAL = {
    "ATA058": [(_RCLONE, "C:/lab-attack/_tools/", None)],
    "ATA078": [(os.path.join(MAT, "ataques", "PortableGit"), "C:/tfg-tools/", "bin/git.exe")],
    "ATA080": [(os.path.join(MAT, "ataques", "sqlite", "sqlite3.exe"), "C:/tfg-tools/sqlite3/", None)],
    "ATA091": [(os.path.join(MAT, "b2", "Inveigh.ps1"), "C:/lab-attack/ATA091/", None)],
    "ATA106": [(os.path.join(MAT, "b2", "T1056.004x64.dll"), "C:/lab-attack/ATA106/", None)],
}
for _n in ("ATA098", "ATA099", "ATA100", "ATA101", "ATA102"):
    MATERIAL[_n] = [(os.path.join(MAT, "b2", "vhd", "labdisk100.vhd"), "C:/lab-attack/%s/" % _n, None)]

ACTUAL = {"ata": None, "it": None}
CRITERIOS = []
OPCIONES = {"sin_gate": False}


def _dest_a_ruta_w(d):
    return d.replace("/", "\\").rstrip("\\")


def preparar_material(ata, ldir):
    """Copia el material del caso (antes de t0) y comprueba sha256 en la victima."""
    log = []
    for origen, destino, interno in MATERIAL.get(ata, []):
        dw = _dest_a_ruta_w(destino)
        L.ssh(L.IP_W, 'cmd /c "if not exist %s md %s"' % (dw, dw), timeout=40)
        rc, o, e = L.scp_to(L.IP_W, origen, destino, recursive=os.path.isdir(origen), timeout=900)
        if rc != 0:
            raise RuntimeError("material %s: scp rc=%s %s" % (os.path.basename(origen), rc, e))
        if os.path.isdir(origen):
            fich = os.path.join(origen, interno.replace("/", os.sep))
            en_w = dw + "\\" + os.path.basename(origen) + "\\" + interno.replace("/", "\\")
        else:
            fich, en_w = origen, dw + "\\" + os.path.basename(origen)
        h_host = L.sha256_file(fich)
        rc, o, _ = L.ssh(L.IP_W, 'powershell -NoProfile -Command "(Get-FileHash \'%s\' -Algorithm SHA256).Hash.ToLower()"' % en_w, timeout=120)
        if o.strip() != h_host:
            raise RuntimeError("material %s: sha256 distinto (host %s, victima %s)" % (en_w, h_host, o.strip()))
        log.append("%s -> %s sha256=%s" % (os.path.basename(origen), en_w, h_host))
    if log:
        with open(os.path.join(ldir, "material_copiado.txt"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(log) + "\n")
    return log


COMPROBACIONES_W = [
    ("ossec_conf_sha256", r'(Get-FileHash "C:\Program Files (x86)\ossec-agent\ossec.conf" -Algorithm SHA256).Hash.ToLower()'),
    ("auditpol", 'auditpol /get /category:* | Out-String'),
    ("defender", "(Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AntivirusEnabled,RealTimeProtectionEnabled | Out-String)"),
    ("sysmon", "(Get-Service Sysmon64,Sysmon -ErrorAction SilentlyContinue | Select-Object Name,Status | Out-String)"),
    ("internet", "(Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded"),
    ("sesion", "(quser 2>&1 | Out-String)"),
]
ESPERADOS = {"ossec_conf_sha256": "d360dfc5"}


def comprobar_misma_maquina(ldir):
    res, fallos = [], []
    for nombre, cmd in COMPROBACIONES_W:
        rc, o, _ = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % cmd.replace('"', '\\"'), timeout=120)
        res.append("## %s\n%s" % (nombre, o.strip()))
        esp = ESPERADOS.get(nombre)
        if esp and not o.strip().lower().startswith(esp):
            fallos.append("%s=%s (esperado %s...)" % (nombre, o.strip()[:16], esp))
        if nombre == "internet" and o.strip().lower() == "true":
            fallos.append("la victima TIENE salida a internet")
    with open(os.path.join(ldir, "misma_maquina.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n\n".join(res) + "\n")
    if fallos:
        raise RuntimeError("misma maquina: " + "; ".join(fallos))


_ficheros_orig = W.ficheros


def ficheros_con_material(spec):
    ata = spec["ata"]
    ldir = os.path.join(L.OUT, "Logs", "%s_iter%d" % (ata, ACTUAL["it"]))
    os.makedirs(ldir, exist_ok=True)
    comprobar_misma_maquina(ldir)
    preparar_material(ata, ldir)
    # el material de dentro de la carpeta del caso ya se ha copiado arriba; la lista original sigue igual
    return _ficheros_orig(spec)


def _tamanos():
    return {n: (os.path.getsize(p) if os.path.isfile(p) else 0) for n, p in RECEPTORES.items()}


_ventana_orig = W.ventana


def ventana_con_control(spec, it, timeout_ataque):
    ACTUAL["ata"], ACTUAL["it"] = spec["ata"], it
    antes = _tamanos()
    meta = _ventana_orig(spec, it, timeout_ataque)
    despues = _tamanos()
    ldir = os.path.join(L.OUT, "Logs", meta["tag"])
    rdir = os.path.join(ldir, "receptores")
    os.makedirs(rdir, exist_ok=True)
    for n, p in RECEPTORES.items():
        if os.path.isfile(p) and despues[n] > antes[n]:
            with open(p, "rb") as fh:
                fh.seek(antes[n])
                trozo = fh.read(despues[n] - antes[n])
            with open(os.path.join(rdir, n), "wb") as out:
                out.write(trozo)
    meta["receptores_bytes"] = {n: despues[n] - antes[n] for n in RECEPTORES}
    if meta["estado"] == "OK" and not OPCIONES["sin_gate"]:
        v = evaluar_ventana(ldir, "windows", CRITERIOS)
        meta["validez"] = v["estado"]
        meta["validez_detalle"] = v["por_evaluador"]
        if v["estado"] not in ("valido", "sin_comprobacion"):
            meta["estado"] = "NO_VALIDO"
            L.log("%s NO VALIDO: %s" % (meta["tag"], v["por_evaluador"]))
    json.dump(meta, open(os.path.join(ldir, "lanzamiento.json"), "w", encoding="utf-8", newline="\n"),
              ensure_ascii=False, indent=1)
    return meta


def main():
    import argparse
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--criterios", action="append", default=[])
    ap.add_argument("--sin-gate", action="store_true")
    conocidos, resto = ap.parse_known_args()
    if not conocidos.criterios and not conocidos.sin_gate:
        sys.exit("faltan --criterios (CSV de los evaluadores): sin ellos no hay control de validez")
    CRITERIOS.extend(leer_criterios(c) for c in conocidos.criterios)
    OPCIONES["sin_gate"] = conocidos.sin_gate
    W.ficheros = ficheros_con_material
    W.ventana = ventana_con_control
    sys.argv = [sys.argv[0]] + resto
    W.main()
    # codigo de salida: 1 si alguna ventana de esta campaña quedo NO_VALIDO
    idx = os.path.join(L.OUT, "windows_index.csv")
    if os.path.isfile(idx) and "NO_VALIDO" in open(idx, encoding="utf-8").read():
        L.log("CAMPAÑA: hay ventanas NO_VALIDO")
        sys.exit(1)


if __name__ == "__main__":
    main()
