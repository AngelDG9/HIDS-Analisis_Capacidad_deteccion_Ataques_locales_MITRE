#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_procedencia.py - de donde viene cada alerta de una ventana de ataque (Wazuh, Linux y Windows).

Bloque `recuento-wazuh` (plan `_fases/recuento-wazuh/plan.md`). SOLO LECTURA del crudo.

Para cada alerta devuelve el mismo registro en las dos plataformas:
  tipo    : 'programa' (el suceso es la ejecucion de un programa) | 'fichero' (fichero/registro creado,
            cambiado o borrado) | 'otro'
  origen  : ARRANQUE (arranque del guion) | GUION (el proceso del guion, sin crear programa) |
            ARBOL (un descendiente del guion) | DELEGADO (lo ejecuta otro servicio y nombra la carpeta del
            ataque) | LANZADOR | SSH (nuestra conexion: preparacion, ordenes) | SISTEMA | SIN_PROCESO
  programas : nombres del ejecutable (ruta e invocacion)
  hora    : hora DEL SUCESO (epoch UTC, reloj de la victima) o None
  rutas   : rutas de fichero afectadas (para la regla R4)
  objeto  : texto del objeto afectado (para el fondo R5 y para los evaluadores)
Solo cambia COMO se lee cada plataforma; las reglas se aplican en `recuento_regla.py`, igual para las dos.
"""

from __future__ import annotations

import calendar
import collections
import datetime as dt
import glob
import gzip
import hashlib
import json
import os
import re

SHELLS = {"linux": {"sh", "bash", "dash"}, "windows": {"cmd.exe", "powershell.exe"}}


class CrudoIlegible(Exception):
    pass


def leer_jsonl(rutas, fin_ventana=None, cortadas=None):
    """Lee TODAS las lineas (`strict=False` admite caracteres de control). Solo se tolera, y se anota, una
    linea cortada si es la ULTIMA de su fichero y su marca de tiempo es POSTERIOR al final de la ventana
    (el servidor la estaba escribiendo al extraer). Cualquier otra cosa ilegible hace fallar."""
    for ruta in rutas:
        with gzip.open(ruta, "rb") as fh:
            lineas = fh.read().split(b"\n")
        while lineas and not lineas[-1].strip():
            lineas.pop()
        for n, bruta in enumerate(lineas, 1):
            if not bruta.strip():
                continue
            linea = bruta.decode("utf-8", "replace")
            try:
                yield json.loads(linea, strict=False)
            except ValueError as exc:
                m = re.search(r'"timestamp":"([^"]+)"', linea)
                t = epoch(m.group(1)) if m else None
                if n == len(lineas) and fin_ventana is not None and t is not None and t > fin_ventana:
                    if cortadas is not None:
                        cortadas.append("%s:%d (+%.0f s del final)" % (ruta, n, t - fin_ventana))
                    continue
                raise CrudoIlegible("%s:%d %s" % (ruta, n, exc))


def ficheros_crudo(raw, tag, tipo, agente):
    return sorted(glob.glob(os.path.join(raw, "%s_%s_%s*.jsonl.gz" % (tag, tipo, agente))))


def epoch(texto):
    """'2026-11-20T04:48:55[.fff...]' o con espacio, en UTC -> epoch."""
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(\.\d+)?", texto or "")
    if not m:
        return None
    base = calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0))
    return base + (float(m.group(7)) if m.group(7) else 0.0)


def base_nombre(ruta):
    return re.split(r"[\\/]", (ruta or "").strip().strip('"'))[-1].lower()


def normalizar_objeto(texto):
    s = (texto or "").lower()
    s = re.sub(r"\\{2,}", r"\\", s)
    s = re.sub(r"ata\d{3}", "ataN", s)
    s = re.sub(r"__psscriptpolicytest_[\w.]+", "__psscriptpolicytest_*", s)
    s = re.sub(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", "{guid}", s)
    s = re.sub(r"s-1-5-21-[\d-]+", "sid", s)
    s = re.sub(r"0x[0-9a-f]+", "0x*", s)
    # partes aleatorias que el sistema pone en nombres de objetos (si no, el ruido repetido no se reconoce)
    s = re.sub(r"\.#[\w.-]*?[0-9a-f]{8,}", ".#*", s)                                # temporales de systemd
    s = re.sub(r"(?<=[a-z])_[0-9a-f]{5,6}(?=$|[\\ /\]\"'])", "_*", s)               # servicios por usuario de Windows
    # temporales de compilacion de .NET: carpeta y fichero de 8 caracteres al azar bajo Temp (con o sin cifras)
    s = re.sub(r"(\\temp\\)[a-z0-9]{8}\\[a-z0-9]{8}(?=\.)", r"\1*\\*", s)
    s = re.sub(r"(?<=/run/systemd/sessions/)\d+|(?<=/run/systemd/users/)\d+|(?<=session-)\d+|(?<=session )\d+", "N", s)
    s = re.sub(r"[0-9a-f]{16,}", "*", s)
    s = re.sub(r"\d{3,}", "N", s)
    return s


def alerta(d, **kw):
    r = d.get("rule", {})
    reg = {"ts": d.get("timestamp", ""), "rule_id": str(r.get("id", "")), "nivel": int(r.get("level", 0)),
           "grupos": ",".join(r.get("groups", [])), "descripcion": r.get("description", ""),
           "agente": (d.get("agent") or {}).get("name", ""), "tipo": "otro", "origen": "SIN_PROCESO",
           "programas": set(), "orden": "", "hora": None, "rutas": [], "objeto": "", "texto_guion": False, "bloque": ""}
    reg.update(kw)
    return reg


# --------------------------------------------------------------------------- Linux
def _audit_msg(full_log):
    m = re.search(r"msg=audit\((\d+\.\d+):(\d+)\)", full_log or "")
    return (float(m.group(1)), int(m.group(2))) if m else (None, 0)


def _audit_arg(full_log, n):
    m = re.search(r'\ba%d=(?:"([^"]*)"|([0-9A-F]+))(?=\s|$)' % n, (full_log or "").split("type=EXECVE", 1)[-1]) \
        if "type=EXECVE" in (full_log or "") else None
    if not m:
        return None
    if m.group(1) is not None:
        return m.group(1)
    try:
        return bytes.fromhex(m.group(2)).decode("utf-8", "replace")
    except ValueError:
        return m.group(2)


def _audit_cwd(a, full_log):
    """Carpeta de trabajo del suceso: la del decodificador o, si falta, la de la linea original (type=CWD)."""
    if a.get("cwd"):
        return a["cwd"]
    m = re.search(r'type=CWD msg=audit\([^)]*\):\s+cwd=(?:"([^"]*)"|([0-9A-F]{4,}))', full_log or "")
    if not m:
        return ""
    return m.group(1) if m.group(1) is not None else bytes.fromhex(m.group(2)).decode("utf-8", "replace")


def _audit_orden(full_log):
    args = []
    for i in range(0, 64):
        v = _audit_arg(full_log, i)
        if v is None:
            break
        args.append(v)
    return " ".join(args)


def _audit_rutas(full_log, cwd):
    """Rutas objetivo de un suceso de fichero (todas las entradas PATH que no son la carpeta padre)."""
    rutas = []
    for trozo in (full_log or "").split("type=PATH")[1:]:
        tipo = re.search(r"nametype=(\w+)", trozo)
        nombre = re.search(r'\bname=(?:"([^"]*)"|([0-9A-F]{4,})|\(null\))', trozo)
        if not nombre or (tipo and tipo.group(1) == "PARENT"):
            continue
        v = nombre.group(1)
        if v is None and nombre.group(2):
            v = bytes.fromhex(nombre.group(2)).decode("utf-8", "replace")
        if v is None:
            continue
        if not v.startswith("/"):
            v = (cwd or "").rstrip("/") + "/" + v
        rutas.append(os.path.normpath(v).replace("\\", "/"))
    return rutas


class Linux:
    plataforma = "linux"
    agente = "001"

    def __init__(self, raw, tag, fin):
        self.tag, self.ata = tag, tag.split("_")[0]
        self.cortadas = []
        self.alertas_crudas = list(leer_jsonl(ficheros_crudo(raw, tag, "alerts", self.agente), fin, self.cortadas))
        eventos = []
        for d in leer_jsonl(ficheros_crudo(raw, tag, "archives", self.agente), fin, self.cortadas):
            a = (d.get("data") or {}).get("audit") or {}
            if a:
                t, serie = _audit_msg(d.get("full_log", ""))
                if t is not None:
                    a = dict(a, cwd=_audit_cwd(a, d.get("full_log", "")))
                    eventos.append((t, serie, a, d.get("full_log", "")))
        eventos.sort(key=lambda e: (e[0], e[1]))
        self.sesiones_ssh = {a.get("session") for _t, _s, a, _f in eventos
                             if base_nombre(a.get("exe")) in ("sshd",) and a.get("session") not in (None, "4294967295")}
        raices = []
        for t, _s, a, fl in eventos:
            if a.get("syscall") == "59" and a.get("ppid") == "1" and a.get("auid") == "4294967295":
                orden = _audit_orden(fl)
                if re.search(r"(^|[ /])%s_ataque(_rev)?\.sh(\s|$)" % self.ata, orden):
                    raices.append((t, a.get("pid"), orden))
        self.raices = sorted({(p, o) for _t, p, o in raices})
        self.n_raices = len({p for _t, p, _o in raices})
        self.inicio = min((t for t, _p, _o in raices), default=None)
        self.fin = fin
        raiz = {p for _t, p, _o in raices}
        vistos = {a.get("pid") for _t, _s, a, _f in eventos}
        self.clase = {p: "RAIZ" for p in raiz}
        self.huerfanos = set()
        carpeta = "/lab-attack/%s" % self.ata
        for t, _s, a, fl in eventos:
            pid, ppid = a.get("pid"), a.get("ppid")
            if pid is None or pid in raiz and t >= self.inicio:
                continue
            if self.inicio is None:
                break
            en_ssh = a.get("session") in self.sesiones_ssh
            actual = self.clase.get(pid)
            nuevo = None
            padre = self.clase.get(ppid)
            if en_ssh:
                nuevo = "SSH"
            elif padre in ("RAIZ", "ARBOL") and t >= self.inicio:
                nuevo = "ARBOL"
            elif padre == "DELEGADO":
                nuevo = "DELEGADO"
            elif padre == "SSH":
                nuevo = "SSH"
            elif self.inicio <= t <= fin and a.get("syscall") == "59" and carpeta in (_audit_orden(fl) + " "):
                nuevo = "DELEGADO"
            elif (self.inicio <= t <= fin and a.get("auid") == "4294967295" and ppid not in vistos
                  and carpeta in (a.get("cwd", "") + "/")):
                nuevo = "ARBOL"
                self.huerfanos.add(pid)
            if nuevo and (actual in (None, "SISTEMA") or (nuevo == "SSH")):
                self.clase[pid] = nuevo
            elif actual is None:
                self.clase[pid] = "SISTEMA"

    def _origen_pid(self, pid):
        return self.clase.get(pid)

    def alertas(self):
        for d in self.alertas_crudas:
            data = d.get("data") or {}
            a = data.get("audit") or {}
            fl = d.get("full_log", "")
            s = d.get("syscheck")
            if a.get("pid"):
                a = dict(a, cwd=_audit_cwd(a, fl))
                t, _ = _audit_msg(fl)
                es_exec = a.get("syscall") in ("59", "322") or "type=EXECVE" in fl
                clase = self._origen_pid(a.get("pid")) or self._origen_pid(a.get("ppid"))
                if a.get("session") in self.sesiones_ssh:
                    clase = "SSH"
                exe = base_nombre(a.get("exe"))
                a0 = base_nombre(_audit_arg(fl, 0) or "")
                if clase == "RAIZ":
                    if es_exec and exe in ("systemd-executor", "bash", "systemd"):
                        origen = "ARRANQUE"
                    elif es_exec:
                        origen = "ARBOL"
                    else:
                        origen = "GUION"
                else:
                    origen = clase or "SISTEMA"
                rutas = [] if es_exec else _audit_rutas(fl, a.get("cwd"))
                nombres = {x for x in (exe, a0) if x} if es_exec else {exe}
                yield alerta(d, tipo="programa" if es_exec else ("fichero" if rutas else "otro"), origen=origen,
                             programas=nombres, orden=_audit_orden(fl) if es_exec else exe, hora=t, rutas=rutas,
                             objeto=" ".join(rutas) if rutas else (exe + " " + a.get("cwd", "")))
            elif s:
                yield alerta(d, tipo="fichero", hora=epoch(s.get("mtime_after")), rutas=[s.get("path", "")],
                             objeto=s.get("path", ""))
            else:
                pd = d.get("predecoder") or {}
                prog = pd.get("program_name", "")
                hora, pid = None, None
                m = re.match(r"(\w{3})\s+(\d+)\s+(\d\d:\d\d:\d\d)", pd.get("timestamp", ""))
                if m:
                    mes = {"Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}[m.group(1)]
                    hora = epoch("2026-%02d-%02dT%s" % (mes, int(m.group(2)), m.group(3)))
                m2 = re.match(r"\w{3}\s+\d+\s+[\d:]+\s+\S+\s+[^:\[]+\[(\d+)\]:", fl)
                if m2:
                    pid = m2.group(1)
                m3 = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ", fl)
                if m3 and hora is None:  # dpkg.log (hora local de la victima)
                    hora = epoch(m3.group(1))
                    alerta_t = epoch(d.get("timestamp", ""))
                    if hora is not None and alerta_t is not None and abs(hora - 3600 - alerta_t) < abs(hora - alerta_t):
                        hora -= 3600
                origen = "SIN_PROCESO"
                clase = self._origen_pid(pid) if pid else None
                if clase in ("SSH", "ARBOL", "DELEGADO"):
                    origen = clase
                elif clase == "RAIZ":
                    origen = "GUION"
                cuerpo = re.sub(r"^\w{3}\s+\d+\s+[\d:]+\s+\S+\s+", "", fl)
                cuerpo = re.sub(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ", "", cuerpo)
                cuerpo = re.sub(r"\[\d+\]", "", cuerpo)
                if (d.get("decoder") or {}).get("name") in ("sca", "ossec", "rootcheck") or not cuerpo:
                    cuerpo = d.get("rule", {}).get("description", "")
                yield alerta(d, origen=origen, hora=hora, orden=prog, objeto=cuerpo[:600])


# --------------------------------------------------------------------------- Windows
def _wn(s):
    return re.sub(r"\\{2,}", r"\\", s or "").lower()


class Windows:
    plataforma = "windows"
    agente = "002"

    def __init__(self, raw, tag, fin):
        self.tag, self.ata = tag, tag.split("_")[0]
        self.cortadas = []
        self.alertas_crudas = list(leer_jsonl(ficheros_crudo(raw, tag, "alerts", self.agente), fin, self.cortadas))
        eventos = list(leer_jsonl(ficheros_crudo(raw, tag, "archives", self.agente), fin, self.cortadas))
        eventos += self.alertas_crudas
        self.procs = {}
        pendientes = {}
        for d in eventos:
            s, e = self._partes(d)
            if s.get("eventID") == "1" and "Sysmon" in s.get("channel", ""):
                g = e.get("processGuid")
                if g and g not in self.procs:
                    self.procs[g] = {"g": g, "pg": e.get("parentProcessGuid"), "pid": int(e.get("processId", 0)),
                                     "ppid": int(e.get("parentProcessId", 0)), "img": _wn(e.get("image")),
                                     "cmd": _wn(e.get("commandLine")), "pimg": _wn(e.get("parentImage")),
                                     "t": epoch(e.get("utcTime"))}
            elif s.get("eventID") == "4688":
                k = (e.get("newProcessId"), e.get("newProcessName"), s.get("systemTime"))
                pendientes[k] = (s, e)
        self.por_pid = collections.defaultdict(list)
        for p in self.procs.values():
            self.por_pid[p["pid"]].append(p)
        self.de_4688 = {}
        for k, (s, e) in sorted(pendientes.items(), key=lambda kv: kv[0][2] or ""):
            pid, t, img = int(e.get("newProcessId", "0x0"), 16), epoch(s.get("systemTime")), _wn(e.get("newProcessName"))
            c = [p for p in self.por_pid.get(pid, []) if base_nombre(p["img"]) == base_nombre(img) and abs(p["t"] - t) < 3]
            if c:
                self.de_4688[k] = min(c, key=lambda p: abs(p["t"] - t))["g"]
            else:  # sin Sysmon 1: se crea el proceso a partir del 4688
                padre = self._por_numero(int(e.get("processId", "0x0"), 16), t)
                g = "4688:%s:%s" % (pid, s.get("systemTime"))
                self.procs[g] = {"g": g, "pg": padre["g"] if padre else None, "pid": pid, "ppid": 0, "img": img,
                                 "cmd": _wn(e.get("commandLine")), "pimg": _wn(e.get("parentProcessName")), "t": t}
                self.por_pid[pid].append(self.procs[g])
                self.de_4688[k] = g
        marca = ("lab-attack\\%s\\run.cmd" % self.ata).lower()
        self.W = {g for g, p in self.procs.items()
                  if p["img"].endswith("cmd.exe") and marca in p["cmd"] and p["pimg"].endswith("svchost.exe")}
        guion = ("%s_ataque" % self.ata).lower()
        self.S = {g for g, p in self.procs.items() if p["pg"] in self.W and guion in p["cmd"]}
        self.n_raices = len(self.S)
        self.inicio = min((self.procs[g]["t"] for g in self.S), default=None)
        self.fin = fin
        self.huerfanos = set()
        self._clase = {}

    @staticmethod
    def _partes(d):
        w = (d.get("data") or {}).get("win") or {}
        return w.get("system") or {}, w.get("eventdata") or {}

    def _por_numero(self, pid, t):
        c = [p for p in self.por_pid.get(pid, []) if p["t"] is not None and t is not None and p["t"] <= t + 2]
        return max(c, key=lambda p: p["t"]) if c else None

    def clase(self, g):
        if g in self._clase:
            return self._clase[g]
        carpeta = ("lab-attack\\%s" % self.ata).lower()
        cadena, visto, p = [], set(), self.procs.get(g)
        while p and p["g"] not in visto:
            visto.add(p["g"])
            cadena.append(p)
            p = self.procs.get(p["pg"])
        res = "SISTEMA"
        gs = [x["g"] for x in cadena]
        if g in self.W:
            res = "LANZADOR"
        elif g in self.S:
            res = "RAIZ"
        elif any(x in self.S for x in gs):
            res = "ARBOL"
        elif any(x in self.W for x in gs):
            res = "LANZADOR"
        elif any(x["img"].endswith("sshd.exe") or x["pimg"].endswith("sshd.exe") for x in cadena):
            res = "SSH"
        else:
            for x in cadena:
                if (self.inicio is not None and x["t"] is not None and self.inicio <= x["t"] <= self.fin
                        and carpeta in x["cmd"] and "run.cmd" not in x["cmd"]):
                    res = "DELEGADO"
                    break
        self._clase[g] = res
        return res

    def alertas(self):
        for d in self.alertas_crudas:
            s, e = self._partes(d)
            sc = d.get("syscheck")
            eid, canal = s.get("eventID"), s.get("channel", "")
            if sc:
                yield alerta(d, tipo="fichero", hora=epoch(sc.get("mtime_after")), rutas=[sc.get("path", "")],
                             objeto="%s %s" % (sc.get("path", ""), sc.get("value_name", "")))
                continue
            if not s:
                yield alerta(d, objeto=d.get("rule", {}).get("description", ""))
                continue
            hora = epoch(e.get("utcTime")) if "Sysmon" in canal else None
            hora = hora if hora is not None else epoch(s.get("systemTime"))
            if (eid == "1" and "Sysmon" in canal) or (eid == "4688" and "Security" in canal):
                if eid == "1":
                    g = e.get("processGuid")
                    img = _wn(e.get("image"))
                else:
                    g = self.de_4688.get((e.get("newProcessId"), e.get("newProcessName"), s.get("systemTime")))
                    img = _wn(e.get("newProcessName"))
                c = self.clase(g) if g in self.procs else "SISTEMA"
                origen = {"RAIZ": "ARRANQUE"}.get(c, c)
                nombres = {base_nombre(img)}
                yield alerta(d, tipo="programa", origen=origen, programas=nombres, hora=hora,
                             orden=_wn(e.get("commandLine")), objeto=img)
                continue
            proc = None
            if "Sysmon" in canal:
                g = e.get("processGuid") or e.get("sourceProcessGuid") or e.get("sourceProcessGUID")
                proc = self.procs.get(g)
            elif "PowerShell" in canal and s.get("processID"):
                proc = self._por_numero(int(s["processID"]), hora)
            elif str(e.get("processId", "")).startswith("0x"):
                proc = self._por_numero(int(e["processId"], 16), hora)
            origen = "SIN_PROCESO"
            if proc:
                c = self.clase(proc["g"])
                origen = {"RAIZ": "GUION", "SISTEMA": "SISTEMA"}.get(c, c)
            tipo, rutas, texto_guion = "otro", [], False
            if "Sysmon" in canal and eid in ("11", "23", "26", "15", "2"):
                tipo, rutas = "fichero", [e.get("targetFilename", "")]
                objeto = e.get("targetFilename", "")
            elif "PowerShell" in canal and e.get("scriptBlockText"):
                texto_guion = True
                bloque = normalizar_objeto(e.get("scriptBlockText", ""))
                objeto = "guion:%s %s" % (hashlib.sha1(bloque.encode("utf-8")).hexdigest()[:12],
                                          e.get("scriptBlockText", "")[:400])
            else:
                claves = ("targetObject", "targetFilename", "destinationIp", "destinationPort", "serviceName", "param1",
                          "param2", "targetUserName", "memberSid", "taskName", "objectName", "imagePath",
                          "privilegeList", "contextInfo")
                partes = ["%s=%s" % (k, e[k]) for k in claves if e.get(k)]
                objeto = "%s/%s %s" % (canal.split("-")[-1], eid, " ".join(partes)) if partes else \
                    "%s/%s %s" % (canal.split("-")[-1], eid, d.get("rule", {}).get("description", ""))
            yield alerta(d, tipo=tipo, origen=origen, hora=hora, rutas=rutas, objeto=objeto[:600],
                         programas={base_nombre(proc["img"])} if proc else set(),
                         orden=proc["cmd"] if proc else "", texto_guion=texto_guion,
                         bloque=e.get("scriptBlockText", "") if texto_guion else "")


LECTOR = {"linux": Linux, "windows": Windows}
