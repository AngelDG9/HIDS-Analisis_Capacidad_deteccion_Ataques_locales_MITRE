#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_eventos.py - bloque `reglas-externas` (capa C3): convierte lo que guardo cada HIDS al MISMO formato de evento, para aplicar
las mismas reglas con el mismo motor.

Formato comun (el de `parse_evtx` de Velociraptor, con todos los valores de EventData como texto):
  {"System": {"EventID": {"Value": int}, "Channel": str, "Computer": str, "Provider": {"Name": str},
              "TimeCreated": {"SystemTime": epoch}}, "EventData": {campo: texto}, "_fuente": ..., "_ventana": ...}
Fuentes Windows:
  * Velociraptor: los `.evtx` subidos (gz), leidos con `parse_evtx`.
  * Wazuh: los `archives` (`data.win`). Wazuh guarda los valores con las barras invertidas DUPLICADAS y las comillas escapadas
    (`C:\\\\Windows`, `\\"`): se deshace (`\\\\` -> `\\`, `\\"` -> `"`) y la primera letra de cada campo pasa a mayuscula
    (`commandLine` -> `CommandLine`), que es como lo escribe Windows. Declarado.
Solo lee. Sin secretos.
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import subprocess

VR_EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
CANALES_EVTX = ["Security", "System", "Application", "Microsoft-Windows-Sysmon%4Operational", "Microsoft-Windows-PowerShell%4Operational"]


def _texto(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


def evento_comun(eid, canal, equipo, proveedor, t, eventdata, fuente, ventana, pid=None):
    return {"System": {"EventID": {"Value": int(eid)}, "Channel": canal, "Computer": equipo, "Provider": {"Name": proveedor},
                       "TimeCreated": {"SystemTime": float(t)}, "Execution": {"ProcessID": "" if pid is None else str(pid)}},
            "EventData": {k: _texto(v) for k, v in (eventdata or {}).items()}, "_fuente": fuente, "_ventana": ventana}


def a_archivo_wazuh(ev):
    """Linea de `archives` al estilo de Wazuh a partir de un evento comun (para el lector de procedencia del recuento, que
    no se toca). Campos con la primera letra en minuscula, como los escribe Wazuh."""
    s = ev["System"]
    t = s["TimeCreated"]["SystemTime"]
    iso = dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    sistema = {"eventID": str(s["EventID"]["Value"]), "channel": s["Channel"], "computer": s["Computer"],
               "providerName": s["Provider"]["Name"], "systemTime": iso, "processID": s.get("Execution", {}).get("ProcessID", "")}
    datos = {k[:1].lower() + k[1:]: v for k, v in ev["EventData"].items()}
    return {"timestamp": iso[:23] + "+0000", "agent": {"id": "002", "name": "victima-windows"}, "data": {"win": {"system": sistema,
            "eventdata": datos}}, "location": "EventChannel"}


def desescapar_wazuh(s):
    """Funcion pura: deshace el doble escape de Wazuh en los valores de los registros de Windows: barras invertidas duplicadas,
    comillas escapadas y entidades XML (`&gt;` `&lt;` `&quot;` `&apos;` `&amp;`, medido: `&gt;&gt;` en lugar de `>>`)."""
    if not isinstance(s, str):
        return s
    s = s.replace("\\\\", "\\").replace('\\"', '"')
    return s.replace("&gt;", ">").replace("&lt;", "<").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


def campo_windows(k):
    return k[:1].upper() + k[1:]


def iso_a_epoch(s):
    s = s.rstrip("Z")
    if "." in s:
        base, frac = s.split(".", 1)
        s = base + "." + frac[:6]
        fmt = "%Y-%m-%dT%H:%M:%S.%f"
    else:
        fmt = "%Y-%m-%dT%H:%M:%S"
    return dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc).timestamp()


def de_wazuh(d, ventana=""):
    """Evento comun a partir de una linea de `archives` de Wazuh (None si no es un registro de Windows)."""
    w = (d.get("data") or {}).get("win")
    if not w or "system" not in w:
        return None
    s = w["system"]
    try:
        t = iso_a_epoch(s["systemTime"])
        eid = int(s["eventID"])
    except (KeyError, ValueError):
        return None
    ed = {campo_windows(k): desescapar_wazuh(v) for k, v in (w.get("eventdata") or {}).items()}
    return evento_comun(eid, s.get("channel", ""), s.get("computer", ""), s.get("providerName", ""), t, ed, "wazuh", ventana,
                        s.get("processID"))


def cargar_esquema(ruta):
    """{'canal|evento': [campos]} sacado de los .evtx de la MISMA maquina (c3: esquema_campos_evtx.json)."""
    return {k: set(v) for k, v in json.load(open(ruta, encoding="utf-8")).items()}


def restaurar_campos(e, esquema):
    """Funcion pura. Wazuh NO guarda los campos cuyo valor es `-` o vacio (medido el 3-dic: 0 en Wazuh frente a miles en los
    mismos tipos de evento de los .evtx). Se devuelven con valor `-` los campos que ese tipo de evento tiene en Windows."""
    k = "%s|%s" % (e["System"]["Channel"], e["System"]["EventID"]["Value"])
    for c in esquema.get(k, ()):
        if c not in e["EventData"]:
            e["EventData"][c] = "-"
    return e


def wazuh_archives(ruta, t_ini, t_fin, ventana=""):
    """Eventos comunes de un `archives` (jsonl o jsonl.gz) en [t_ini, t_fin] (hora del suceso)."""
    op = gzip.open if ruta.endswith(".gz") else open
    with op(ruta, "rt", encoding="utf-8", errors="replace") as fh:
        for l in fh:
            if '"win"' not in l:
                continue
            try:
                e = de_wazuh(json.loads(l), ventana)
            except ValueError:
                continue
            if e and t_ini <= e["System"]["TimeCreated"]["SystemTime"] <= t_fin:
                yield e


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _iso_etw(s):
    return iso_a_epoch((s or "").replace("‎", "").replace("‏", ""))


def etw_a_sysmon(fila, sensor, guid_de, ventana="", imagen_de=None):
    """Funcion pura. Traduccion DECLARADA del ojo propio de Velociraptor (ETW) al esquema de Sysmon que esperan las reglas:
      KernelFile  CreateNewFile -> Sysmon 11 (fichero creado) · NameDelete -> Sysmon 26 (fichero borrado)
      KernelNetwork ConnectionAttempted -> Sysmon 3 saliente · ConnectionAccepted -> Sysmon 3 entrante
      DNS -> Sysmon 22 (consulta DNS)
    `guid_de(pid, t)` da el ProcessGuid del proceso (del Sysmon 1 de los .evtx de la misma ventana) o ''. None si no aplica.
    Velociraptor deja `ProcInfo` vacio cuando no llega a identificar el proceso (medido en la campana de Windows: 61 % de los
    ficheros creados/borrados y 28 % de las conexiones); el numero de proceso sigue en el evento (`EventData.PID` o
    `_System.ProcessID`) y `imagen_de(pid, t)` -> (programa, usuario) lo completa con el Sysmon 1 de la misma ventana."""
    tipo = fila.get("EventType")
    pi = fila.get("ProcInfo") or {}
    ed = fila.get("EventData") or {}
    if sensor == "Windows.ETW.DNS":
        t = _iso_etw(fila.get("EventTime"))
        eid, datos = 22, {"QueryName": fila.get("Query", ""), "QueryStatus": "0", "QueryResults": fila.get("Answer", "") or "",
                          "Image": (fila.get("Process") or {}).get("Exe", "") if isinstance(fila.get("Process"), dict) else ""}
        pid = ""
    else:
        t = _iso_etw((fila.get("_System") or {}).get("TimeStamp"))
        pid = str(pi.get("Pid") or ed.get("PID") or (fila.get("_System") or {}).get("ProcessID") or "")
        img, usr = pi.get("Exe", ""), pi.get("Username", "")
        if not img and pid and imagen_de:
            img, usr2 = imagen_de(pid, t)
            usr = usr or usr2
        comun = {"Image": img, "User": usr, "ProcessId": pid}
        if sensor == "Windows.ETW.KernelFile" and tipo in ("CreateNewFile", "NameDelete"):
            eid = 11 if tipo == "CreateNewFile" else 26
            datos = dict(comun, TargetFilename=ed.get("FileName", ""))
        elif sensor == "Windows.ETW.KernelNetwork" and tipo in ("ConnectionAttempted", "ConnectionAccepted"):
            sal = tipo == "ConnectionAttempted"
            datos = dict(comun, Protocol="tcp", Initiated="true" if sal else "false",
                         SourceIp=ed.get("saddr", "") if sal else ed.get("daddr", ""), SourcePort=ed.get("sport", "") if sal else ed.get("dport", ""),
                         DestinationIp=ed.get("daddr", "") if sal else ed.get("saddr", ""),
                         DestinationPort=ed.get("dport", "") if sal else ed.get("sport", ""), DestinationIsIpv6="false")
            eid = 3
        else:
            return None
    datos.update(RuleName="-", UtcTime=dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:23],
                 ProcessGuid=guid_de(pid, t) if pid else "")
    e = evento_comun(eid, SYSMON, "", "Microsoft-Windows-Sysmon", t, datos, "velociraptor_etw", ventana, pid)
    e["_ojo"] = "etw"
    return e


def vr_evtx(carpeta_gz, t_ini, t_fin, tmp, ventana=""):
    """Eventos comunes de los .evtx subidos por Velociraptor (gz) en [t_ini, t_fin]."""
    os.makedirs(tmp, exist_ok=True)
    for canal in CANALES_EVTX:
        p = os.path.join(carpeta_gz, canal + ".evtx.gz")
        if not os.path.isfile(p):
            continue
        destino = os.path.join(tmp, canal.replace("%", "_") + ".evtx")
        with gzip.open(p, "rb") as a, open(destino, "wb") as b:
            for blk in iter(lambda: a.read(1 << 20), b""):
                b.write(blk)
        q = ("SELECT System, EventData, UserData FROM parse_evtx(filename='%s') WHERE System.TimeCreated.SystemTime >= %f "
             "AND System.TimeCreated.SystemTime <= %f" % (destino.replace("\\", "/"), t_ini, t_fin))
        r = subprocess.run([VR_EXE, "query", q, "--format", "jsonl"], capture_output=True,
                           env=dict(os.environ, __COMPAT_LAYER="RunAsInvoker"), timeout=3600)
        for l in r.stdout.decode("utf-8", "replace").splitlines():
            if not l.startswith("{"):
                continue
            d = json.loads(l)
            s = d.get("System") or {}
            ed = d.get("EventData")
            if not isinstance(ed, dict):
                ed = {}
            if isinstance(d.get("UserData"), dict):           # algunos eventos traen los datos en UserData (un nivel mas)
                for v in d["UserData"].values():
                    if isinstance(v, dict):
                        ed = dict(ed, **{k: x for k, x in v.items() if not k.endswith("_attributes")})
            yield evento_comun((s.get("EventID") or {}).get("Value", 0), s.get("Channel", ""), s.get("Computer", ""),
                               (s.get("Provider") or {}).get("Name", ""), (s.get("TimeCreated") or {}).get("SystemTime", 0),
                               ed, "velociraptor", ventana, (s.get("Execution") or {}).get("ProcessID"))
        os.remove(destino)
