#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""legit_vr_windows.py - piezas de Velociraptor para la ventana de 72 h de actividad normal en Windows (bloque
`velociraptor-windows-legit`). Lo llama `windows_legit_host_control_vr.ps1` (copia declarada del controlador de Wazuh) y se
puede usar a mano. No necesita contrasenas (servidor en el PC; victima por clave SSH).

  tabla fijar|check        deja/comprueba en el servidor la tabla de sensores de la campana (4 ETW + Generic.Client.Stats)
  servidor                 servidor vivo y ultima conexion del cliente (lee SOLO el PC: valido dentro de la ventana)
  sellar --fase antes|despues   huellas de lo que no debe cambiar (V7); `despues` compara con `antes`
  cierre --t0 --t1 --out   tras t1: marca FIN en los 4 sensores -> subida de los .evtx por Velociraptor -> copia integra del
                           cliente en el servidor -> acciones de GHOSTS (una fila por accion, con su salida) -> registros del PC
                           -> MANIFEST -> crudo.done. Cada fase deja su resultado en `<out>\\crudo_vr\\fases.json`.
Sin secretos.
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import orquestar_ataques_linux as L                 # noqa: E402
import orquestar_velociraptor_linux as VR            # noqa: E402
import vr_windows_comun as V                         # noqa: E402

REPO = L.REPO
DIR = os.path.join(REPO, "Soporte", "Laboratorio", "velociraptor", "windows", "legit")
CONFIG = os.path.join(DIR, "legit_vr_windows_config.json")
EVID = os.path.join(DIR, "evidencia")
SENSORES = list(V.SENSORES_CAMPANA)
TABLA_ESPERADA = sorted(SENSORES + ["Generic.Client.Stats"])
PSQL = r"D:\TFG-VMs\material-ghosts\pgsql\bin\psql.exe"
LAB_LOGS = r"D:\TFG-VMs\lab-logs"
CLIENTE_CFG_PC = r"D:\TFG-VMs\velociraptor-server\client.config.yaml"
SELLADOS = [  # programas y recetas que actuan dentro de la ventana (V7)
    os.path.join(DIR, "windows_legit_host_control_vr.ps1"), os.path.join(DIR, "deploy_windows_vr.ps1"),
    os.path.join(DIR, "watch_loop_vr.ps1"), os.path.abspath(__file__),
    os.path.join(DIR, "recetas", "w1.json"), os.path.join(DIR, "recetas", "w2.json"), os.path.join(DIR, "recetas", "w3.json"),
    os.path.join(DIR, "recetas", "bloques_windows.env"), os.path.join(DIR, "recetas", "calendario_windows.json"),
    os.path.join(REPO, "Soporte", "Laboratorio", "windows", "campana", "campana_windows.csv"),
]


def log(m):
    print("[%s] %s" % (dt.datetime.now(dt.timezone.utc).strftime("%H:%M:%SZ"), m), flush=True)


def cliente():
    return json.load(open(CONFIG, encoding="utf-8"))["cliente"]


def sha_fich(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sha_tabla(t):
    return hashlib.sha256(json.dumps(sorted(t)).encode()).hexdigest()


# ------------------------------------------------------------------ tabla y servidor
def tabla(accion):
    if accion == "fijar":
        import orquestar_velociraptor_windows as OW
        OW.fijar_tabla(SENSORES)
    t = sorted(VR.tabla_actual())
    ok = t == TABLA_ESPERADA
    print("TABLA=%s" % ",".join(t))
    print("TABLA_SHA=%s" % sha_tabla(t))
    print("RESULT=%s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def servidor(max_edad_s=600):
    V.CLIENTE_W = cliente()                 # los ficheros diarios de ESTE cliente (no el de la campana de ataques)
    rc, o, e = VR.vr_query("SELECT last_seen_at FROM clients(client_id='%s')" % cliente(), 60)
    try:
        edad = time.time() - json.loads(o)[0]["last_seen_at"] / 1e6
    except (ValueError, IndexError, KeyError):
        print("SERVIDOR=FALLO detalle=%s" % (e or o)[-160:].replace("\n", " "))
        return 1
    tam = V.tamanos_hoy(VR.SRV, SENSORES)
    ant_p = os.path.join(EVID, "etw_tamanos_ultimo.json")
    ant = json.load(open(ant_p)) if os.path.isfile(ant_p) else {}
    json.dump(tam, open(ant_p, "w"))
    crec = " ".join("%s:+%d" % (s.split(".")[-1], tam[s] - ant.get(s, 0)) for s in SENSORES)
    ok = edad <= max_edad_s
    print("SERVIDOR=OK CLIENTE_EDAD_S=%d ETW_CRECE=[%s] RESULT=%s" % (edad, crec, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


# ------------------------------------------------------------------ sellos (V7)
def ps(cmd, t=180):
    rc, o, e = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % cmd.replace('"', '\\"'), timeout=t)
    return (o + e).strip()


def sellar(fase):
    d = {"utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "ficheros_pc": {os.path.relpath(p, REPO).replace("\\", "/"): sha_fich(p) for p in SELLADOS if os.path.isfile(p)},
         "faltan_pc": [os.path.relpath(p, REPO) for p in SELLADOS if not os.path.isfile(p)],
         "client_config_pc": sha_fich(CLIENTE_CFG_PC),
         "tabla_sha": sha_tabla(VR.tabla_actual()),
         "victima": {
             "sysmon_config": ps("(& 'C:\\Windows\\Sysmon64.exe' -c 2>&1 | Select-String -Pattern 'Config hash' | Out-String).Trim()"),
             "cliente_vr_config": ps("(Get-FileHash 'C:\\Program Files\\Velociraptor\\client.config.yaml' -Algorithm SHA256).Hash.ToLower()"),
             "cliente_vr_exe": ps("(Get-FileHash 'C:\\Program Files\\Velociraptor\\Velociraptor.exe' -Algorithm SHA256).Hash.ToLower()"),
             "auditpol_sha": ps("$t = (auditpol /get /category:* | Out-String) -replace '\\s+',' '; $b = [Text.Encoding]::UTF8.GetBytes($t); "
                                "([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-','').ToLower()"),
         }}
    p = os.path.join(EVID, "sello_%s.json" % fase)
    json.dump(d, open(p, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    log("sello %s: %s" % (fase, p))
    if fase == "despues":
        pa = os.path.join(EVID, "sello_antes.json")
        if not os.path.isfile(pa):
            print("V7_DIFERENCIAS=sin_sello_antes")
            return 1
        a = json.load(open(pa, encoding="utf-8"))
        dif = [k for k in ("ficheros_pc", "client_config_pc", "tabla_sha", "victima") if a.get(k) != d.get(k)]
        print("V7_DIFERENCIAS=%s" % (",".join(dif) or "ninguna"))
        return 1 if dif else 0
    return 0


# ------------------------------------------------------------------ cierre
def _f_marca(a, out):
    V.CLIENTE_W = cliente()
    V.instalar_script_marca(os.path.join(out, "tmp", "tfg_marca.ps1"))
    marca = "TFGMARKFINLEGIT%d" % int(time.time())
    seg, por = V.esperar_marca(VR.SRV, marca, SENSORES, 1200)
    L.ssh(L.IP_W, "del /f /q C:\\Windows\\Temp\\tfg_marca.ps1", timeout=30)
    return {"marca_fin": marca, "segundos": seg, "por_sensor": por}


def _f_evtx(a, out, marca):
    import orquestar_velociraptor_windows as OW
    V.CLIENTE_W = cliente()
    OW.V.CLIENTE_W = V.CLIENTE_W
    for intento in (1, 2, 3):
        try:
            r = OW.subir_evtx(out, os.path.join(out, "evtx_vr"), [marca])
            r["intentos"] = intento
            return r
        except RuntimeError as ex:
            if intento == 3 or "no esta dentro de" not in str(ex):
                raise
            time.sleep(30)


def _f_datastore(a, out):
    base = os.path.join(VR.SRV, "datastore", "clients", cliente())
    dest = os.path.join(out, "datastore_cliente")
    n = 0
    for sub in ("monitoring", "monitoring_logs", "collections"):
        o = os.path.join(base, sub)
        if os.path.isdir(o):
            d = os.path.join(dest, sub)
            if os.path.isdir(d):
                shutil.rmtree(d)
            shutil.copytree(o, d)
            n += sum(len(fs) for _, _, fs in os.walk(d))
    for f in glob.glob(os.path.join(VR.SRV, "server.log*")):
        shutil.copy2(f, os.path.join(dest, os.path.basename(f)))
    return {"ficheros": n}


def _psql(sql, timeout=600):
    p = subprocess.run([PSQL, "-h", "127.0.0.1", "-p", "5432", "-U", "ghosts", "-d", "ghosts", "-c", sql], capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")


def _f_acciones(a, out):
    d = os.path.join(out, "acciones")
    os.makedirs(d, exist_ok=True)
    t0s, t1s = a.t0.rstrip("Z").replace("T", " "), a.t1.rstrip("Z").replace("T", " ")
    rc, b, e = _psql("copy (select * from history_timeline where createdutc >= '%s' and createdutc < '%s' order by createdutc) "
                     "to stdout with csv header" % (t0s, t1s))
    open(os.path.join(d, "ghosts_acciones_por_accion.csv"), "wb").write(b)
    import csv
    import io
    csv.field_size_limit(10 ** 9)
    filas = list(csv.DictReader(io.StringIO(b.decode("utf-8", "replace"), newline="")))
    if rc != 0 or not filas:
        raise RuntimeError("ledger de acciones vacio o psql fallo (rc=%s %s): arranca PostgreSQL de GHOSTS y repite" % (rc, e[:120]))
    desde = (dt.datetime.strptime(a.t0, "%Y-%m-%dT%H:%M:%SZ") - dt.timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    rc2, b2, _ = _psql("copy (select * from history_timeline where createdutc >= '%s' order by createdutc) to stdout with csv header" % desde)
    with open(os.path.join(d, "history_timeline_desde_t0-1dia.csv.gz"), "wb") as fh, gzip.GzipFile(filename="", fileobj=fh, mode="wb", mtime=0) as g:
        g.write(b2)
    return {"acciones": len(filas), "con_salida": sum(1 for f in filas if (f.get("result") or "").strip())}


def _f_pc(a, out):
    d = os.path.join(out, "registros_pc")
    os.makedirs(d, exist_ok=True)
    for f in ("web_access.log", "sink_http.log", "sink_webdav.log"):
        p = os.path.join(LAB_LOGS, f)
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(d, f))
    for p in glob.glob(os.path.join(EVID, "*")):
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(d, "evidencia_" + os.path.basename(p)))
    return {"ficheros": len(os.listdir(d))}


def _manifest(out):
    lin = ["fichero\tbytes\tsha256"]
    for raiz, _, fs in os.walk(out):
        for f in sorted(fs):
            p = os.path.join(raiz, f)
            if f in ("MANIFEST.tsv", "crudo.done") or os.path.basename(raiz) == "tmp":
                continue
            lin.append("%s\t%d\t%s" % (os.path.relpath(p, out).replace("\\", "/"), os.path.getsize(p), sha_fich(p)))
    open(os.path.join(out, "MANIFEST.tsv"), "w", encoding="utf-8", newline="\n").write("\n".join(lin) + "\n")
    return len(lin) - 1


def cierre(a):
    out = os.path.join(a.out, "crudo_vr")
    os.makedirs(out, exist_ok=True)
    if dt.datetime.now(dt.timezone.utc) < dt.datetime.strptime(a.t1, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc):
        sys.exit("cierre ANTES de t1: no se emite ninguna marca dentro de la ventana")
    fp = os.path.join(out, "fases.json")
    fases = json.load(open(fp)) if os.path.isfile(fp) else {}

    def paso(nombre, fn):
        if nombre in fases and not a.rehacer:
            log("%s ya hecho" % nombre)
            return fases[nombre]
        log("%s ..." % nombre)
        fases[nombre] = fn()
        json.dump(fases, open(fp, "w"), indent=1, ensure_ascii=False)
        log("%s OK %s" % (nombre, str(fases[nombre])[:200]))
        return fases[nombre]

    m = paso("marca_fin", lambda: _f_marca(a, out))
    paso("evtx_vr", lambda: _f_evtx(a, out, m["marca_fin"]))
    paso("datastore", lambda: _f_datastore(a, out))
    paso("acciones", lambda: _f_acciones(a, out))
    paso("registros_pc", lambda: _f_pc(a, out))
    n = _manifest(out)
    open(os.path.join(out, "crudo.done"), "w", encoding="utf-8", newline="\n").write(
        "crudo_utc=%s\nt0=%s\nt1=%s\nficheros=%d\nmanifest_sha256=%s\n" % (
            dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), a.t0, a.t1, n, sha_fich(os.path.join(out, "MANIFEST.tsv"))))
    log("cierre OK: %d ficheros en %s" % (n, out))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="orden", required=True)
    t = sp.add_parser("tabla")
    t.add_argument("accion", choices=("fijar", "check"))
    s = sp.add_parser("servidor")
    s.add_argument("--max-edad-s", type=int, default=600)
    se = sp.add_parser("sellar")
    se.add_argument("--fase", choices=("antes", "despues"), required=True)
    c = sp.add_parser("cierre")
    c.add_argument("--t0", required=True)
    c.add_argument("--t1", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--rehacer", action="store_true")
    a = ap.parse_args(argv)
    os.makedirs(EVID, exist_ok=True)
    if a.orden == "tabla":
        return tabla(a.accion)
    if a.orden == "servidor":
        return servidor(a.max_edad_s)
    if a.orden == "sellar":
        return sellar(a.fase)
    return cierre(a)


if __name__ == "__main__":
    sys.exit(main())
