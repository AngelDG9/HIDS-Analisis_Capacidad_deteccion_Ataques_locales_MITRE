#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prueba_sigma_preparar.py - PRUEBA PROVISIONAL de reglas. Convierte las ejecuciones (sched_process_exec) del crudo EBPF a los
campos que usan las reglas Sigma de creacion de procesos. El proceso padre se RECONSTRUYE: ultimo exec visto con ese PID antes
del evento (si el padre es una subshell sin exec, queda vacio y se cuenta). Solo lee el crudo.
Uso: python prueba_sigma_preparar.py <dir_analisis>
"""
import csv
import datetime as dt
import glob
import gzip
import json
import os
import re
import sys

out = sys.argv[1]
V1 = r"D:\TFG-VMs\ataques-velociraptor-linux-v1\raw\cfgS"
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
INDICE = os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Velociraptor", "linux_v1", "cfgS", "indice.csv")
USUARIOS = {0: "root", 1000: "angel"}


def leer_exec(p):
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"sched_process_exec"' not in line:
                continue
            d = json.loads(line)
            if d["System"]["EventName"] == "sched_process_exec":
                yield d


def orden(ts):
    return ts[:19] + ts[19:].rstrip("Z").ljust(10, "0")


def salidas(lineas):
    """pid -> [(hora, ppid)] sacado de sched_process_exit: dice quien es el padre de una subshell que nunca hizo exec"""
    res = {}
    for line in lineas:
        if '"sched_process_exit"' not in line:
            continue
        d = json.loads(line)
        s = d["System"]
        if s["EventName"] == "sched_process_exit":
            res.setdefault(s["ProcessID"], []).append((orden(s["Timestamp"]), s["ParentProcessID"]))
    for v in res.values():
        v.sort()
    return res


def convertir(filas, sal=None):
    """filas: eventos exec de un mismo arranque; devuelve eventos con campos tipo Sysmon, en orden temporal"""
    sal = sal or {}
    filas = sorted(filas, key=lambda d: orden(d["System"]["Timestamp"]))
    ultimo = {}
    for d in filas:
        s, e = d["System"], d["EventData"]
        argv = e.get("argv") or []
        ev = {"_ts": s["Timestamp"], "_pid": s["ProcessID"], "_ppid": s["ParentProcessID"], "Image": e.get("pathname") or "",
              "CommandLine": " ".join(argv), "CurrentDirectory": e.get("pwd") or "",
              "User": USUARIOS.get(s.get("UserID"), str(s.get("UserID")))}
        # padre: ultimo exec visto con ese PID; si es una subshell sin exec (fork), se sube con su evento de salida
        # (un fork hereda el programa y la linea de comandos de quien lo creo)
        pid, saltos, padre, t = s["ParentProcessID"], 0, None, orden(s["Timestamp"])
        while pid and saltos < 6:
            padre = ultimo.get(pid)
            if padre:
                break
            sig = next((pp for ts, pp in sal.get(pid, []) if ts >= t), None)
            if sig is None or sig == pid:
                break
            pid, saltos = sig, saltos + 1
        ev["_padre_pid"] = pid if padre else None      # PID cuyo exec se tomo como padre (puede ser el abuelo si habia subshell)
        ev["ParentImage"] = padre[0] if padre else ""
        ev["ParentCommandLine"] = padre[1] if padre else ""
        ev["_padre_via_fork"] = bool(padre and saltos)
        # control independiente: prev_comm (nombre del proceso justo antes del exec) debe ser el nombre del padre asignado
        # Dos casos: si el PID ya habia hecho exec (se transforma sin crear proceso), prev_comm es SU nombre anterior;
        # si es un proceso nuevo (fork+exec), prev_comm es el nombre heredado del padre
        propio = ultimo.get(s["ProcessID"])
        if propio and e.get("prev_comm") == propio[2]:
            ev["_control_padre"] = None if not padre else True
            ev["_exec_sin_fork"] = True
        else:
            ev["_control_padre"] = None if not padre else (e.get("prev_comm") == padre[2])
        ev["_prev_comm"], ev["_comm_padre"] = e.get("prev_comm"), (padre[2] if padre else "")
        ultimo[s["ProcessID"]] = (ev["Image"], ev["CommandLine"], s.get("ProcessName"))
        yield ev


def escribir(nombre, eventos):
    n = sin_padre = ctl_ok = ctl_mal = via_fork = 0
    with open(os.path.join(out, nombre), "w", encoding="utf-8", newline="\n") as f:
        for ev in eventos:
            n += 1
            ev["_id"] = "%s-%d" % (nombre[:3], n)
            sin_padre += not ev["ParentImage"]
            via_fork += ev["_padre_via_fork"]
            ctl_ok += ev["_control_padre"] is True
            ctl_mal += ev["_control_padre"] is False
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    print("%s: %d ejecuciones | sin padre reconstruido: %d (%.1f %%)" % (nombre, n, sin_padre, 100.0 * sin_padre / max(n, 1)), flush=True)
    print("    padres hallados subiendo por una subshell: %d | control prev_comm: coincide %d, no coincide %d (%.2f %%)" % (via_fork, ctl_ok, ctl_mal, 100.0 * ctl_mal / max(ctl_ok + ctl_mal, 1)), flush=True)
    return {"ejecuciones": n, "sin_padre": sin_padre, "via_subshell": via_fork, "control_ok": ctl_ok, "control_mal": ctl_mal}


def ataques():
    ventanas = {r["tag"]: (r["t0"], r["t1"]) for r in csv.DictReader(open(INDICE, encoding="utf-8")) if r["estado"] == "OK"}
    dirs = sorted(glob.glob(os.path.join(V1, "ATA*_iter*")))
    assert len(dirs) == len(ventanas) == 110, (len(dirs), len(ventanas))
    for d in dirs:
        tag = os.path.basename(d)
        t0, t1 = ventanas[tag]
        corte = os.path.join(d, "Linux.Events.EBPF.jsonl.gz")
        with gzip.open(corte, "rt", encoding="utf-8", errors="replace") as f:
            sal = salidas(f)
        for ev in convertir(list(leer_exec(corte)), sal):
            ev["_ventana"] = tag
            ev["_en_ataque"] = t0[:19] <= ev["_ts"][:19] <= t1[:19]
            yield ev


BASE_VL = os.path.join("D:" + os.sep, "TFG-VMs", "legitimo-vr-2026-11-25", "crudo_servidor", "monitoring", "Linux.Events.EBPF")
DESDE, HASTA = "2026-11-24T23:15:00", "2026-11-28T00:05:00"   # mismo arranque de la VM: desde el revert del prep hasta la cosecha


def lineas_arranque():
    for dia in ("2026-11-24", "2026-11-25", "2026-11-26", "2026-11-27", "2026-11-28"):
        with open(os.path.join(BASE_VL, dia + ".json"), encoding="utf-8", errors="replace") as f:
            for line in f:
                if DESDE <= line[24:43] <= HASTA:
                    yield line


def legitimo():
    # exec anteriores a t0 (solo para identificar padres) y eventos de salida de todo el arranque
    antes, sal_lineas = [], []
    for line in lineas_arranque():
        if '"sched_process_exit"' in line:
            sal_lineas.append(line)
        elif '"sched_process_exec"' in line and line[24:43] < "2026-11-25T00:00:00":
            d = json.loads(line)
            if d["System"]["EventName"] == "sched_process_exec":
                antes.append(d)
    sal = salidas(sal_lineas)
    del sal_lineas
    print("exec previos a t0 (solo para padres):", len(antes), "| pids con evento de salida:", len(sal), flush=True)
    for ev in convertir(antes + list(leer_exec(os.path.join(out, "ebpf_exec.jsonl.gz"))), sal):
        if ev["_ts"][:19] < "2026-11-25T00:00:00":
            continue
        ev["_ventana"] = "V1L"
        ev["_en_ataque"] = False
        yield ev


res = {"ataques": escribir("v1_eventos.jsonl", ataques()), "legitimo": escribir("v1l_eventos.jsonl", legitimo())}
json.dump(res, open(os.path.join(out, "B_eventos.json"), "w"), indent=1)
print("DONE")
