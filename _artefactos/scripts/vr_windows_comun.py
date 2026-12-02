# -*- coding: utf-8 -*-
"""vr_windows_comun.py - piezas comunes de la campana de Velociraptor en Windows (bloque `velociraptor-windows`).

* `misma_maquina`: las mismas comprobaciones que `orquestar_repeticion_windows.py` hace en Wazuh (politica de auditoria,
  Defender, Sysmon, internet, sesion) mas la huella de la configuracion de Sysmon, el cliente de Velociraptor y la AUSENCIA de
  Wazuh. Compara la politica de auditoria con una referencia guardada de las ventanas de Wazuh.
* Horas de los eventos ETW (cada sensor guarda la hora en un campo distinto) y recorte de ventanas.
* Marcas INICIO/FIN (visibles en todos los sensores) y comprobacion de los `.evtx` (los mismos registros que leia Wazuh).
Sin secretos.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import time

import orquestar_ataques_linux as L
import extraer_ventana_velociraptor as EX

REF_AUDITPOL = os.path.join(L.REPO, "Dataset", "Ataques", "Resultados", "Wazuh", "windows_v4", "Logs", "ATA061_iter1",
                            "misma_maquina.txt")
SYSMON_HASH = "055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162"
CLIENTE_W = "C.e606222c2d842462"          # cliente de la victima Windows (inscrito en W0, foto lab-listo-vr-windows)
SNAP_VR_W = "lab-listo-vr-windows"
EVTX = ["Security", "System", "Application", "Microsoft-Windows-Sysmon%4Operational",
        "Microsoft-Windows-PowerShell%4Operational"]
ETW_ARTIFACTS = ["Windows.ETW.KernelProcess", "Windows.ETW.KernelFile", "Windows.ETW.KernelNetwork", "Windows.ETW.DNS",
                 "Windows.ETW.Registry"]                       # los conocidos (para dejar la tabla limpia)
SENSORES_CAMPANA = [a for a in ETW_ARTIFACTS if a != "Windows.ETW.Registry"]

COMPROBACIONES = [
    ("auditpol", "auditpol /get /category:* | Out-String"),
    ("defender", "(Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AntivirusEnabled,RealTimeProtectionEnabled | Out-String)"),
    ("sysmon", "(Get-Service Sysmon64,Sysmon -ErrorAction SilentlyContinue | Select-Object Name,Status | Out-String)"),
    ("sysmon_config", "(& 'C:\\Windows\\Sysmon64.exe' -c 2>&1 | Select-String -Pattern 'Config hash' | Out-String)"),
    ("internet", "(Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded"),
    ("sesion", "(quser 2>&1 | Out-String)"),
    ("cliente_vr", "(Get-Service Velociraptor | Select-Object Name,Status,StartType | Out-String); (Get-Item 'C:\\Program Files\\Velociraptor\\Velociraptor.exe').VersionInfo.FileVersion"),
    ("sin_wazuh", "'servicios=' + @(Get-Service | Where-Object { $_.Name -match 'wazuh|ossec' }).Count + ' procesos=' + @(Get-Process | Where-Object { $_.Name -match 'wazuh|ossec' }).Count + ' carpeta=' + (Test-Path 'C:\\Program Files (x86)\\ossec-agent')"),
]


# ------------------------------------------------------------------ misma maquina
def _seccion(texto, nombre):
    m = re.search(r"^## %s\n(.*?)(?=^## |\Z)" % re.escape(nombre), texto.replace("\r", ""), re.S | re.M)
    return m.group(1).strip() if m else ""


def evaluar_misma_maquina(texto, ref):
    """Lista de fallos (vacia si todo coincide). Funcion pura (probada sin maquinas)."""
    fallos = []
    if _seccion(texto, "auditpol") != _seccion(ref, "auditpol"):
        fallos.append("la politica de auditoria difiere de la de las ventanas de Wazuh")
    if SYSMON_HASH not in _seccion(texto, "sysmon_config").upper():
        fallos.append("la configuracion de Sysmon no es la esperada")
    if _seccion(texto, "internet").lower() == "true":
        fallos.append("la victima TIENE salida a internet")
    if "Running" not in _seccion(texto, "sysmon") or "Running" not in _seccion(texto, "cliente_vr"):
        fallos.append("Sysmon o el cliente de Velociraptor no estan en marcha")
    if _seccion(texto, "sin_wazuh") != "servicios=0 procesos=0 carpeta=False":
        fallos.append("queda algo de Wazuh en la maquina")
    return fallos


def misma_maquina(ldir):
    """Escribe `misma_maquina.txt` en ldir y lanza RuntimeError si algo no coincide. Devuelve el texto."""
    res = []
    for nombre, cmd in COMPROBACIONES:
        rc, o, _ = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % cmd.replace('"', '\\"'), timeout=120)
        res.append("## %s\n%s" % (nombre, o.strip()))
    texto = "\n\n".join(res) + "\n"
    os.makedirs(ldir, exist_ok=True)
    with open(os.path.join(ldir, "misma_maquina.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(texto)
    fallos = evaluar_misma_maquina(texto, open(REF_AUDITPOL, encoding="utf-8", errors="replace").read())
    if fallos:
        raise RuntimeError("misma maquina: " + "; ".join(fallos))
    return texto


def desfase_reloj():
    """Segundos (victima - PC), medido a mitad de la ida y vuelta de SSH."""
    t0 = time.time()
    rc, o, _ = L.ssh(L.IP_W, 'powershell -NoProfile -Command "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()"', timeout=30)
    t1 = time.time()
    return int(o.strip()) / 1000.0 - (t0 + t1) / 2.0


# ------------------------------------------------------------------ horas ETW y recorte
def _limpia(s):
    return s.replace("\u200e", "").replace("\u200f", "")


def hora_evento_windows(row):
    """Hora (UTC) de un evento ETW de Velociraptor. Cada sensor la guarda en un sitio: EventData.CreateTime (inicio de proceso),
    _System.TimeStamp (ficheros, red), Timestamp (registro, ProcessCreation), EventTime (DNS). Si no hay, la de recepcion (`_ts`)."""
    cands = []
    ed = row.get("EventData")
    if isinstance(ed, dict):
        cands.append(ed.get("CreateTime"))
    sy = row.get("_System")
    if isinstance(sy, dict):
        cands.append(sy.get("TimeStamp"))
    for k in ("Timestamp", "EventTime"):
        cands.append(row.get(k))
    for v in cands:
        if isinstance(v, str):
            try:
                d = EX._iso(_limpia(v))
                if d.year > 2000:
                    return d, "evento"
            except ValueError:
                pass
    v = row.get("_ts")
    if isinstance(v, (int, float)):
        return dt.datetime.fromtimestamp(v, tz=dt.timezone.utc), "recepcion"
    return None, "ninguna"


def recortar_windows(filas, t0, t1):
    """(lineas dentro de [t0, t1], sin_hora, con_hora_de_recepcion). Nada se descarta en silencio."""
    dentro, sin_hora, recepcion = [], 0, 0
    for linea, row in filas:
        h, origen = hora_evento_windows(row)
        if h is None:
            sin_hora += 1
            continue
        if origen == "recepcion":
            # sin hora de evento (p. ej. las cargas de librerias de KernelProcess, que llevan la informacion enriquecida de los
            # procesos): el trozo ya esta acotado entre la marca de INICIO y la de FIN, asi que se CONSERVAN todas y se cuentan
            recepcion += 1
            dentro.append(linea)
            continue
        if t0 <= h <= t1:
            dentro.append(linea)
    return dentro, sin_hora, recepcion


def filas_de_bytes(b):
    """Lista de (linea_bytes, dict) de un trozo de fichero de monitorizacion; las lineas que no son JSON se ignoran."""
    res = []
    for linea in b.split(b"\n"):
        linea = linea.strip()
        if not linea.startswith(b"{"):
            continue
        try:
            res.append((linea, json.loads(linea)))
        except ValueError:
            continue
    return res


def recortar_trozo_windows(srv, artifact, desde, hasta, t0, t1):
    """Recorta [t0, t1] leyendo SOLO los bytes del fichero de hoy entre `desde` (tamano al emitir la marca de INICIO) y `hasta`
    (tamano cuando llego la marca de FIN). Todo evento de la ventana (>= t0-60 s) se entrego despues de la marca de INICIO y antes
    de la de FIN, asi que no hace falta leer el dia entero (que llega a varios GB)."""
    p = _fichero_hoy(srv, artifact)
    if not os.path.isfile(p) or hasta <= desde:
        return [], 0, 0, 0
    with open(p, "rb") as fh:
        fh.seek(desde)
        trozo = fh.read(hasta - desde)
    dentro, sin_hora, recepcion = recortar_windows(filas_de_bytes(trozo), t0, t1)
    return dentro, sin_hora, recepcion, len(trozo)


# ------------------------------------------------------------------ marcas
# Velociraptor entrega los datos al servidor EN TANDAS (cada 2-3 min, y cada sensor a su ritmo; medido en W1): la ventana solo
# puede cortarse cuando la marca se ve en TODOS los sensores activos. La marca deja huella en cada uno:
#   procesos, ficheros y registro (linea de comandos con la marca), DNS (consulta `<marca>.tfg.invalid`) y red (conexion
#   ESTABLECIDA al receptor del host, puerto 9090, que debe estar en marcha: el sensor de red de Velociraptor no registra las
#   conexiones rechazadas; la marca de red se reconoce por la HORA del evento, no por un texto).
PS_MARCA = "\r\n".join([
    "param($m)",
    'cmd /c "echo $m" | Out-Null',
    'try { Resolve-DnsName "$m.tfg.invalid" -ErrorAction Stop | Out-Null } catch { }',
    "try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('192.168.65.1', 9090); $c.Close() } catch { }",
    "Start-Sleep -Seconds 2",
    "",
])
PUERTO_MARCA_RED = 9090
RUTA_MARCA_W = "C:/Windows/Temp/tfg_marca.ps1"
SENSORES_TEXTO = ("Windows.ETW.KernelProcess", "Windows.ETW.KernelFile", "Windows.ETW.Registry")


def monitoring_dir(srv):
    return os.path.join(srv, "datastore", "clients", CLIENTE_W, "monitoring")


def epoch_de_marca(marca):
    """Instante (epoch, s) en que se creo la marca: son sus 10 ultimos digitos."""
    return int(re.search(r"(\d{10})$", marca).group(1))


def _fichero_hoy(srv, artifact):
    return os.path.join(monitoring_dir(srv), artifact, dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d") + ".json")


def tamanos_hoy(srv, sensores):
    """Tamano actual del fichero de hoy de cada sensor (0 si no existe): sirve para buscar una marca SOLO desde ese punto."""
    return {s: (os.path.getsize(_fichero_hoy(srv, s)) if os.path.isfile(_fichero_hoy(srv, s)) else 0) for s in sensores}


def cola_hoy(srv, artifact, mb=24, desde=None):
    """Bytes del fichero de hoy: desde el desplazamiento `desde` si se da; si no, los ultimos `mb` MB."""
    p = _fichero_hoy(srv, artifact)
    if not os.path.isfile(p):
        return b""
    with open(p, "rb") as fh:
        if desde is not None:
            fh.seek(desde)
            return fh.read()
        fh.seek(0, 2)
        n = fh.tell()
        fh.seek(max(0, n - mb * 1024 * 1024))
        return fh.read()


def instalar_script_marca(tmp_local):
    os.makedirs(os.path.dirname(tmp_local), exist_ok=True)
    with open(tmp_local, "w", encoding="ascii", newline="") as fh:
        fh.write(PS_MARCA)
    rc, o, e = L.scp_to(L.IP_W, tmp_local, RUTA_MARCA_W, timeout=60)
    if rc != 0:
        raise RuntimeError("no se pudo copiar el script de marcas: %s" % e)


def emitir_marca(marca):
    cmd = "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\Temp\\tfg_marca.ps1 %s" % marca
    return L.ssh(L.IP_W, cmd, timeout=60)


def _vivo(cola, minimo, ventana_s=None):
    """¿Hay filas CON HORA DE EVENTO a partir de `minimo` (y hasta minimo+ventana_s si se da)? Se miran las primeras filas del trozo
    (marca de INICIO: justo despues de emitirla) o las ultimas (marca de FIN: lo mas reciente entregado)."""
    # Velociraptor entrega por tandas: las primeras filas despues de un punto son eventos ANTIGUOS entregados tarde, asi que se recorre
    # todo el trozo. Para no leer cientos de miles de filas se leen todas las de inicio de proceso y 1 de cada 25 de las demas;
    # las `ImageLoad` no traen hora de evento y se saltan.
    for i, linea in enumerate(cola.split(b"\n")):
        if not linea.startswith(b"{") or b'"EventType":"ImageLoad"' in linea:
            continue
        if i % 25 and b'"ProcessStart"' not in linea:
            continue
        try:
            h, origen = hora_evento_windows(json.loads(linea))
        except ValueError:
            continue
        if origen != "evento":
            continue
        t = h.timestamp()
        if t >= minimo and (ventana_s is None or t <= minimo + ventana_s):
            return True
    return False


def vista_en_sensor(cola, sensor, marca, ventana_s=None):
    """Funcion pura: ¿llego la marca al servidor por ese sensor?
    - DNS: la consulta `<marca>.tfg.invalid`. Red: una conexion al receptor del host posterior a la marca (ambos son fiables).
    - Procesos, ficheros y registro: el sensor ENTREGA filas con hora de evento justo despues de emitir la marca. No se exige el
      TEXTO de la marca: medido en W1, Velociraptor deja sin nombre ni linea de comandos muchos procesos recien creados
      (la marca sale en el sensor de procesos solo ~1 de cada 16 veces). El texto exacto se exige en los `.evtx` subidos."""
    if sensor in SENSORES_TEXTO:
        return _vivo(cola, epoch_de_marca(marca), ventana_s)
    if sensor == "Windows.ETW.DNS":
        return marca.lower().encode() in cola.lower()
    if sensor == "Windows.ETW.KernelNetwork":
        minimo = epoch_de_marca(marca)
        clave = ('"dport":"%d"' % PUERTO_MARCA_RED).encode()
        for linea in cola.splitlines():
            if clave in linea and b"ConnectionAttempted" in linea:
                try:
                    h, origen = hora_evento_windows(json.loads(linea))
                except ValueError:
                    continue
                if origen == "evento" and h.timestamp() >= minimo:
                    return True
        return False
    return True            # sensor sin forma de llevar la marca: no se exige


def marca_vista(srv, marca, sensores, desde=None, ventana_s=None):
    """{sensor: ¿visto?}. `desde` = {sensor: desplazamiento} para buscar solo lo escrito despues de emitir la marca."""
    return {s: vista_en_sensor(cola_hoy(srv, s, desde=None if desde is None else desde.get(s, 0)), s, marca, ventana_s)
            for s in sensores}


def esperar_marca(srv, marca, sensores, seg=480):
    """Emite la marca cada ~24 s y espera a verla en TODOS los sensores. Devuelve (segundos, segundos por sensor)."""
    t = time.time()
    k = 0
    visto = {}
    desde = tamanos_hoy(srv, sensores)
    while time.time() - t < seg:
        if k % 6 == 0:
            emitir_marca(marca)
        k += 1
        time.sleep(4)
        for s, v in marca_vista(srv, marca, sensores, desde).items():
            if v and s not in visto:
                visto[s] = round(time.time() - t)
        if len(visto) == len(sensores):
            return round(time.time() - t), visto
    raise RuntimeError("la marca %s no llego a todos los sensores en %d s (vista en: %s)" % (marca, seg, sorted(visto)))


def marcas_en_evtx(b, marcas):
    """Cuantas veces aparece cada marca (UTF-16) en el contenido de un .evtx."""
    return {m: b.count(m.encode("utf-16-le")) for m in marcas}
