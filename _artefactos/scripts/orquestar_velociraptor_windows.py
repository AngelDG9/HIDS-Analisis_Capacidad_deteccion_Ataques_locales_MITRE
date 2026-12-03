#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""orquestar_velociraptor_windows.py - campana de Velociraptor en Windows (bloque `velociraptor-windows`, plan D7/D8/D9).

Una ventana = un ataque x una repeticion, desde la foto limpia `lab-listo-vr-windows` (Windows SIN Wazuh y con el cliente de
Velociraptor). Mismo lanzador y mismo material que la campana de Wazuh (`orquestar_ataques_windows.py` /
`orquestar_repeticion_windows.py`, que se reutilizan sin modificar) y el esqueleto de marcas/recorte/huellas de
`orquestar_velociraptor_linux.py`. Lo NUEVO respecto a ambos:
  * CONTROL DE VALIDEZ durante la campana: si el guion se para o no logra su efecto (criterios de los dos evaluadores
    ciegos, `validez_ataques.py`) la ventana queda `NO_VALIDO` y la campana termina con codigo 1.
  * Marcas INICIO (>= 90 s antes de t0) y FIN (>= t1 + 125 s) visibles a los sensores y dentro de los `.evtx` subidos; si no
    llegan, la ventana FALLA (no se cuenta vacia).
  * Ojo principal = los MISMOS registros que leia Wazuh, subidos tal cual (`.evtx`, accessor ntfs); segundo ojo = sensores ETW.
  * Comprobaciones de «misma maquina» en cada ventana y limite de desfase del reloj (2 s).
Guarda por ventana: evidencias del guion, `misma_maquina.txt`, trozos de los registros de los receptores, recortes ETW (gz) con
sha256, `.evtx` completos (gz) y, al final (`--fase post`), copia integra del datastore con MANIFEST.
La contrasena de las VMs NO hace falta aqui (la victima Windows usa clave SSH).
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import orquestar_ataques_linux as L                      # noqa: E402
import orquestar_ataques_windows as W                    # noqa: E402
import orquestar_repeticion_windows as RW                # noqa: E402
import orquestar_velociraptor_linux as VR                # noqa: E402
import extraer_ventana_velociraptor as EX                # noqa: E402
import arrancar_servicios_host as SH                     # noqa: E402
import vr_windows_comun as V                             # noqa: E402
from validez_ataques import evaluar_ventana, leer_criterios   # noqa: E402

OUT = RAW = None
CRITERIOS = []
SETTLE_S = L.SETTLE_S
DESFASE_MAX_S = 2.0
LINUX_ARTS = ["Linux.Events.EBPF", "Linux.Events.ProcessExecutions", "Linux.Events.TrackProcesses", "Linux.Events.Journal",
              "Linux.Events.DNS", "Linux.Events.HTTPConnections", "Linux.Events.SSHLogin", "Linux.Events.SSHBruteforce"]
OTROS_WIN = ["Windows.Events.ProcessCreation", "Windows.Events.TrackProcesses", "Windows.ETW.FileCreation"]


def log(m):
    L.log(m)


def fijar_tabla(sensores):
    """Deja en la tabla del servidor SOLO los sensores pedidos (de los conocidos) y comprueba que quedo."""
    quiero = set(sensores)
    for a in sorted((set(V.ETW_ARTIFACTS) | set(LINUX_ARTS) | set(OTROS_WIN)) - quiero):
        VR.vr_query("SELECT rm_client_monitoring(artifact='%s') AS r FROM scope()" % a)
    for a in sorted(quiero):
        VR.vr_query("SELECT add_client_monitoring(artifact='%s') AS r FROM scope()" % a)
    t = set(VR.tabla_actual())
    if (t & (set(V.ETW_ARTIFACTS) | set(LINUX_ARTS) | set(OTROS_WIN))) != quiero:
        raise RuntimeError("la tabla de monitorizacion no quedo como se pidio: %s" % sorted(t))
    return sorted(t)


def esperar_cliente(t_ref, seg=300):
    """El cliente de Velociraptor de la victima se ha conectado DESPUES de t_ref (epoch)."""
    t = time.time()
    while time.time() - t < seg:
        rc, o, _ = VR.vr_query("SELECT last_seen_at FROM clients(client_id='%s')" % V.CLIENTE_W, 60)
        try:
            if json.loads(o)[0]["last_seen_at"] / 1e6 > t_ref:
                return round(time.time() - t_ref)
        except (ValueError, IndexError, KeyError):
            pass
        time.sleep(5)
    raise RuntimeError("el cliente de Velociraptor no se conecta tras arrancar la victima")


def iniciar_servicios():
    """Receptores del host (web 8080, sink 9090/9091, WebDAV 9092) SIN tocar el cortafuegos; devuelve los procesos lanzados."""
    procs = []
    for nombre, puertos, argv in SH.SERVICIOS:
        if all(SH.puerto_abierto(SH.BIND, p) for p in puertos):
            continue
        procs.append(SH._lanzar(nombre, argv))
        for _ in range(100):
            if all(SH.puerto_abierto(SH.BIND, p) for p in puertos):
                break
            time.sleep(0.1)
    return procs


def subir_evtx(ldir, rdir, marcas):
    """Sube los .evtx con Generic.Collectors.File (ntfs) y comprueba que traen TODAS las marcas en Security y Sysmon."""
    spec = "Glob\n" + "\n".join("Windows/System32/winevt/Logs/%s.evtx" % x for x in V.EVTX)
    rc, o, e = VR.vr_query("SELECT collect_client(client_id='%s', artifacts='Generic.Collectors.File', env=dict(Root='C:', "
                           "Accessor='ntfs', collectionSpec=\"%s\")) AS f FROM scope()" % (V.CLIENTE_W, spec))
    m = re.search(r"F\.[A-Z0-9]+", o)
    if not m:
        raise RuntimeError("no se pudo lanzar la subida de .evtx: %s" % (e or o)[-200:])
    fid = m.group(0)
    estado = None
    for _ in range(120):
        rc, o2, _ = VR.vr_query("SELECT state FROM flows(client_id='%s', flow_id='%s')" % (V.CLIENTE_W, fid), 60)
        if "FINISHED" in o2 or "ERROR" in o2:
            estado = "FINISHED" if "FINISHED" in o2 else "ERROR"
            break
        time.sleep(5)
    if estado != "FINISHED":
        raise RuntimeError("la subida de .evtx no termino bien (%s)" % estado)
    up = os.path.join(VR.SRV, "datastore", "clients", V.CLIENTE_W, "collections", fid, "uploads")
    os.makedirs(rdir, exist_ok=True)
    res = {"flow_id": fid, "ficheros": {}}
    for d, _, fs in os.walk(up):
        for f in fs:
            if f.endswith((".idx", ".chunk")):
                continue
            b = EX._flujos(open(os.path.join(d, f), "rb").read())
            nombre = f.replace("%254", "%4")
            res["ficheros"][nombre] = {"bytes": len(b), "marcas": V.marcas_en_evtx(b, marcas)}
            with open(os.path.join(rdir, nombre + ".gz"), "wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
                gz.write(b)
    faltan = [x for x in V.EVTX if x + ".evtx" not in res["ficheros"]]
    if faltan:
        raise RuntimeError("faltan .evtx en la subida: %s" % faltan)
    for canal in ("Security", "Microsoft-Windows-Sysmon%4Operational"):
        for mk in marcas:
            if res["ficheros"][canal + ".evtx"]["marcas"][mk] == 0:
                raise RuntimeError("la marca %s no esta dentro de %s.evtx" % (mk, canal))
    return res


def ventana(spec, it, args):
    ata = spec["ata"]
    tag = "%s_iter%d" % (ata, it)
    ldir = os.path.join(OUT, "Logs", tag)
    rdir = os.path.join(RAW, tag)
    os.makedirs(ldir, exist_ok=True)
    os.makedirs(rdir, exist_ok=True)
    tn = "TFG-Attack-%s" % ata
    meta = {"tag": tag, "ata": ata, "variante": "base", "iter": it, "hids": "velociraptor-0.77.3", "snapshot": V.SNAP_VR_W,
            "so": "windows", "sensores": args.sensores.split(","), "inicio_utc": L.now_utc(),
            "script_sha256": L.sha256_file(spec["script"])}
    t_ini = time.time()
    RW.ACTUAL["ata"], RW.ACTUAL["it"] = ata, it
    try:
        ahora = dt.datetime.now(dt.timezone.utc)
        if ahora.hour == 23 and ahora.minute >= 40:                       # no cruzar la medianoche UTC (una ventana dura ~15 min)
            esp = (dt.datetime.combine(ahora.date() + dt.timedelta(days=1), dt.time(0, 3), tzinfo=dt.timezone.utc) - ahora).total_seconds()
            log("espero %.0f s para no cruzar la medianoche" % esp)
            time.sleep(esp)
        meta["tabla"] = fijar_tabla(args.sensores.split(","))
        t_reset = time.time()
        W.vm_reset()
        if not L.esperar_ssh(L.IP_W, 360):
            raise RuntimeError("la victima no responde por SSH")
        meta["cliente_visto_tras_s"] = esperar_cliente(t_reset - 5, 300)
        V.misma_maquina(ldir)
        meta["desfase_reloj_s"] = round(V.desfase_reloj(), 3)
        if abs(meta["desfase_reloj_s"]) > DESFASE_MAX_S:
            raise RuntimeError("desfase de reloj %.2f s > %.1f s" % (meta["desfase_reloj_s"], DESFASE_MAX_S))
        log("%s RAM libre tras arrancar la VM: %d MB" % (tag, W.ram_libre_mb()))
        marca_ini = "TFGMARKINI%s%d" % (tag.replace("_", ""), int(time.time()))
        meta["marca_ini"] = marca_ini
        V.instalar_script_marca(os.path.join(ldir, "tfg_marca.ps1"))
        # Los sensores entregan al servidor en tandas de 2-5 min: no se espera a VER la marca antes de atacar. Se EMITE dos veces,
        # con t0 al menos SETTLE_S (90 s) despues de la primera, y al final se exige haberla visto en todos los sensores (su hora
        # de evento demuestra que estaban vivos antes del ataque). Si no llega, la ventana FALLA.
        t_ini_marca = time.time()
        desde_ini = V.tamanos_hoy(VR.SRV, args.sensores.split(","))
        meta["marca_ini_desde_bytes"] = desde_ini
        V.emitir_marca(marca_ini)
        meta["marca_ini_emitida"] = [round(t_ini_marca, 1)]
        time.sleep(25)
        V.emitir_marca(marca_ini)
        meta["marca_ini_emitida"].append(round(time.time(), 1))
        log("%s marca INICIO emitida; asentamiento hasta completar %d s" % (tag, SETTLE_S))
        time.sleep(max(0, SETTLE_S - (time.time() - t_ini_marca)))
        # --- preparacion (antes de t0): material, copia del caso, huella, tarea
        destino = "%s\\%s" % (W.RAIZ_W, ata)
        L.ssh(L.IP_W, 'cmd /c "if not exist %s md %s"' % (destino, destino), timeout=40)
        RW.preparar_material(ata, ldir)
        for f in W.ficheros(spec):
            rc, o, e = L.scp_to(L.IP_W, f, "C:/lab-attack/%s/" % ata, recursive=os.path.isdir(f))
            if rc != 0:
                raise RuntimeError("scp %s: %s" % (os.path.basename(f), e))
        rc, o, _ = L.ssh(L.IP_W, 'powershell -NoProfile -Command "(Get-FileHash %s\\%s -Algorithm SHA256).Hash.ToLower()"' % (destino, spec["nombre"]), timeout=60)
        meta["sha256_en_victima"] = o.strip()
        if meta["sha256_en_victima"] != meta["script_sha256"]:
            raise RuntimeError("sha256 del ataque distinto entre repo y victima")
        open(os.path.join(ldir, "sha256_artefacto.txt"), "w", encoding="utf-8", newline="\n").write("%s  %s\n" % (meta["script_sha256"], spec["nombre"]))
        rc, o, e = L.ssh(L.IP_W, 'schtasks /create /tn %s /tr "C:\\lab-attack\\%s\\run.cmd" /sc once /st 23:59 /ru angel /it /rl highest /f' % (tn, ata), timeout=60)
        meta["tarea_create_rc"] = rc
        if rc != 0:
            raise RuntimeError("schtasks /create rc=%s %s %s" % (rc, o.strip(), e.strip()))
        tam0 = RW._tamanos()
        # --- VENTANA
        if ata == "ATA067":
            meta["boot_antes"] = W.boot_time_w()
        t_lanz = dt.datetime.now(dt.timezone.utc)
        rc, o, e = L.ssh(L.IP_W, "schtasks /run /tn %s" % tn, timeout=60)
        meta["tarea_run_rc"] = rc
        if rc != 0:
            raise RuntimeError("schtasks /run rc=%s %s %s" % (rc, o.strip(), e.strip()))
        if ata == "ATA067":                                                   # la VM se reinicia a mitad de ventana
            t_rb = time.time()
            for _ in range(150):
                b = W.boot_time_w()
                if b and b != meta["boot_antes"]:
                    meta["boot_despues"] = b
                    break
                time.sleep(6)
            else:
                raise RuntimeError("la victima no reinicia en 900 s")
            meta["cliente_tras_reinicio_s"] = esperar_cliente(t_rb, 600)
            meta["tarea_estado_final"] = "reinicio"
            time.sleep(20)
        else:
            time.sleep(15)
            fin = time.time() + args.timeout
            est = ""
            while time.time() < fin:
                est = W.tarea_estado(tn)
                if est and est.lower() not in ("running", "en ejecuci\u00f3n", "en ejecucion", "?"):
                    break
                time.sleep(10)
            meta["tarea_estado_final"] = est
            time.sleep(30)
        t1 = dt.datetime.now(dt.timezone.utc)
        # --- evidencias y t0 (misma regla que Wazuh: times.log del guion si existe; si no, el instante del lanzamiento)
        ev_local = os.path.join(ldir, "evidencias")
        os.makedirs(ev_local, exist_ok=True)
        L.run([L.SCP, "-q", "-r", "-i", L.KEY_WIN, "-o", "BatchMode=yes", "angel@%s:C:/lab-attack/%s/evidencias/." % (L.IP_W, ata), ev_local], timeout=300)
        t0 = t_lanz.strftime("%Y-%m-%dT%H:%M:%SZ")
        meta["t0_fuente"] = "reloj del PC al lanzar"
        tl = os.path.join(ev_local, "times.log")
        if os.path.isfile(tl):
            mm = re.search(r"t0=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", open(tl, encoding="utf-8", errors="replace").read())
            if mm:
                t0, meta["t0_fuente"] = mm.group(1), "times.log del ataque"
        t1s = t1.strftime("%Y-%m-%dT%H:%M:%SZ")
        meta["t0"], meta["t1"] = t0, t1s
        open(os.path.join(ldir, "times.log.orquestador"), "w", encoding="utf-8", newline="\n").write("T0=%s\nT1=%s\nLANZADO=%s\n" % (t0, t1s, t_lanz.strftime("%Y-%m-%dT%H:%M:%SZ")))
        L.ssh(L.IP_W, "schtasks /delete /tn %s /f" % tn, timeout=40)
        # --- receptores del host
        tam1 = RW._tamanos()
        rrd = os.path.join(ldir, "receptores")
        os.makedirs(rrd, exist_ok=True)
        for n, p in RW.RECEPTORES.items():
            if os.path.isfile(p) and tam1[n] > tam0[n]:
                with open(p, "rb") as fh:
                    fh.seek(tam0[n])
                    open(os.path.join(rrd, n), "wb").write(fh.read(tam1[n] - tam0[n]))
        meta["receptores_bytes"] = {n: tam1[n] - tam0[n] for n in RW.RECEPTORES}
        # --- marca FIN (>= t1 + 125 s)
        espera = 125 - (dt.datetime.now(dt.timezone.utc) - t1).total_seconds()
        if espera > 0:
            time.sleep(espera)
        marca_fin = "TFGMARKFIN%s%d" % (tag.replace("_", ""), int(time.time()))
        meta["marca_fin"] = marca_fin
        meta["marca_fin_seg"], meta["marca_fin_por_sensor"] = V.esperar_marca(VR.SRV, marca_fin, args.sensores.split(","), 600)
        hasta_fin = V.tamanos_hoy(VR.SRV, args.sensores.split(","))      # fin del trozo de cada sensor (la marca FIN ya llego)
        meta["marca_fin_hasta_bytes"] = hasta_fin
        # la marca de INICIO (emitida antes de t0) tiene que haber llegado ya a todos los sensores
        ini_vista = V.marca_vista(VR.SRV, marca_ini, args.sensores.split(","), desde_ini, ventana_s=150)
        meta["marca_ini_vista"] = ini_vista
        faltan = [s for s, ok in ini_vista.items() if not ok]
        if faltan:
            # Solo para ataques que REINICIAN la maquina: lo que un sensor tenia en memoria sin entregar al reiniciar se pierde.
            # Se acepta unicamente si la marca FIN SI llego a ese sensor (sigue vivo) y se deja escrito en el resultado.
            toleradas = [x for x in args.tolerar_ini_por_reinicio.split(",") if x]
            if faltan and all(s in toleradas and meta["marca_fin_por_sensor"].get(s) is not None for s in faltan):
                meta["marca_ini_tolerada_por_reinicio"] = faltan
                log("%s AVISO: marca de INICIO no entregada por %s (reinicio); tolerado, FIN si llego" % (tag, faltan))
            else:
                raise RuntimeError("la marca de INICIO no llego a todos los sensores: %s" % ini_vista)
        # --- ojo principal: .evtx completos, con las dos marcas dentro
        for intento_evtx in (1, 2, 3):            # Windows escribe los .evtx con un pequeno retraso: si falta una marca, se espera y se repite
            try:
                meta["evtx"] = subir_evtx(ldir, os.path.join(rdir, "evtx"), [marca_ini, marca_fin])
                meta["evtx_intentos"] = intento_evtx
                break
            except RuntimeError as ex:
                if intento_evtx == 3 or "no esta dentro de" not in str(ex):
                    raise
                log("%s .evtx sin la marca (intento %d): %s; espero 30 s" % (tag, intento_evtx, ex))
                time.sleep(30)
        # --- segundo ojo: recortes ETW [t0-60, t1+120]
        a0 = EX._iso(t0) - dt.timedelta(seconds=60)
        a1 = EX._iso(t1s) + dt.timedelta(seconds=120)
        meta["recorte"] = {"desde": a0.strftime("%Y-%m-%dT%H:%M:%SZ"), "hasta": a1.strftime("%Y-%m-%dT%H:%M:%SZ")}
        hashes = []
        for art in args.sensores.split(","):
            lineas, sin_hora, recepcion, leidos = V.recortar_trozo_windows(VR.SRV, art, desde_ini[art], hasta_fin[art], a0, a1)
            p = os.path.join(rdir, art + ".jsonl.gz")
            EX.escribir_gz(p, lineas)
            meta["recorte"][art] = {"filas": len(lineas), "sin_hora": sin_hora, "hora_de_recepcion": recepcion, "bytes_leidos": leidos}
            hashes.append("%s  %s" % (EX.sha256_file(p), os.path.basename(p)))
        for f in sorted(glob.glob(os.path.join(rdir, "evtx", "*.gz"))):
            hashes.append("%s  evtx/%s" % (EX.sha256_file(f), os.path.basename(f)))
        open(os.path.join(ldir, "sha256_recortes.txt"), "w", encoding="utf-8", newline="\n").write("\n".join(hashes) + "\n")
        meta["estado"] = "OK"
        # --- control de validez (la campana FALLA si el guion se paro o no logro su efecto)
        v = evaluar_ventana(ldir, "windows", CRITERIOS)
        meta["validez"], meta["validez_detalle"] = v["estado"], v["por_evaluador"]
        if v["estado"] not in ("valido", "sin_comprobacion", "parcial"):
            meta["estado"] = "NO_VALIDO"
            log("%s NO VALIDO: %s" % (tag, v["por_evaluador"]))
    except Exception as ex:                                                   # noqa: BLE001
        meta["estado"] = "FALLO"
        meta["error"] = str(ex)[:300]
        log("%s FALLO: %s" % (tag, ex))
    finally:
        meta["fin_utc"] = L.now_utc()
        meta["segundos"] = round(time.time() - t_ini)
        with open(os.path.join(ldir, "lanzamiento.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=1)
    return meta


def fase_run(args):
    specs = W.cargar_especificaciones()
    if args.only:
        sel = set(args.only.split(","))
        specs = [s for s in specs if s["ata"] in sel]
    hechos = L.indice_ok() if not args.force else set()
    procs = iniciar_servicios()
    try:
        for s in specs:
            for it in [int(x) for x in args.iters.split(",")]:
                tag = "%s_iter%d" % (s["ata"], it)
                if tag in hechos:
                    log("%s ya OK: salto" % tag)
                    continue
                log("=== %s ===" % tag)
                for intento in (1, 2):
                    meta = ventana(s, it, args)
                    if meta["estado"] != "FALLO":
                        break
                    log("%s reintento tras FALLO" % tag)
                L.indice_escribir(meta)
                log("%s -> %s (t0=%s t1=%s %ss)" % (tag, meta["estado"], meta.get("t0"), meta.get("t1"), meta.get("segundos")))
    finally:
        for p in procs:
            p.terminate()


def fase_post(args):
    """Copia INTEGRA del datastore del cliente Windows (monitoring, monitoring_logs, collections) y logs del servidor, con sha256."""
    dest = args.crudo
    os.makedirs(dest, exist_ok=True)
    base = os.path.join(VR.SRV, "datastore", "clients", V.CLIENTE_W)
    for sub in ("monitoring", "monitoring_logs", "collections"):
        d = os.path.join(dest, sub)
        if os.path.isdir(d):
            shutil.rmtree(d)
        if os.path.isdir(os.path.join(base, sub)):
            shutil.copytree(os.path.join(base, sub), d)
    for f in ("server.log", "server.log.err"):
        if os.path.isfile(os.path.join(VR.SRV, f)):
            shutil.copy2(os.path.join(VR.SRV, f), os.path.join(dest, f))
    lin = ["fichero\tbytes\tsha256"]
    for f in sorted(glob.glob(os.path.join(dest, "**", "*"), recursive=True)):
        if os.path.isfile(f) and not f.endswith("MANIFEST.tsv"):
            lin.append("%s\t%d\t%s" % (os.path.relpath(f, dest).replace("\\", "/"), os.path.getsize(f), EX.sha256_file(f)))
    open(os.path.join(dest, "MANIFEST.tsv"), "w", encoding="utf-8", newline="\n").write("\n".join(lin) + "\n")
    log("POST: copia cruda OK (%d ficheros) en %s" % (len(lin) - 1, dest))


def main():
    global OUT, RAW
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fase", choices=("run", "post", "todo"), default="todo")
    ap.add_argument("--out", required=True)
    ap.add_argument("--raw", required=True)
    ap.add_argument("--crudo", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--iters", default="1,2")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--tolerar-ini-por-reinicio", default="",
                    help="sensores (separados por comas) cuya marca de INICIO puede faltar porque el ataque reinicia la maquina; solo se "
                         "acepta si la marca FIN si llego a ese sensor, y queda anotado en lanzamiento.json")
    ap.add_argument("--sensores", default=",".join(V.SENSORES_CAMPANA),
                    help="sensores ETW activos. Por defecto SIN registro ETW: 3,4 GB en 1,5 h (la documentacion de Velociraptor lo llama "
                         "experimental) y el registro ya queda en Sysmon (12/13/14) dentro de los .evtx")
    ap.add_argument("--criterios", action="append", default=[])
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    if not a.criterios:
        sys.exit("faltan --criterios (CSV de los evaluadores): sin ellos no hay control de validez")
    CRITERIOS.extend(leer_criterios(c) for c in a.criterios)
    OUT, RAW = a.out, a.raw
    L.OUT, L.RAW = a.out, a.raw
    W.SNAP = V.SNAP_VR_W
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(RAW, exist_ok=True)
    L._LOG_FH = open(a.log, "a", encoding="utf-8", newline="\n")
    log("ORQUESTADOR VR-WINDOWS fase=%s out=%s sensores=%s" % (a.fase, OUT, a.sensores))
    if a.fase in ("run", "todo"):
        fase_run(a)
    if a.fase in ("post", "todo"):
        fase_post(a)
    log("ORQUESTADOR VR-WINDOWS fin")
    idx = os.path.join(OUT, "windows_index.csv")
    if os.path.isfile(idx) and "NO_VALIDO" in open(idx, encoding="utf-8").read():
        log("CAMPANA: hay ventanas NO_VALIDO")
        sys.exit(1)


if __name__ == "__main__":
    main()
