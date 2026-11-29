#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""comprobar_v1l_acciones.py - pasos A2, A3 y A4 de la comprobacion de V1-L.
A2 cada accion del libro de GHOSTS -> un `bash -c <comando exacto>` en EBPF y en auditd, sin reutilizar eventos (+ controles negativos).
A3 programas que lanza cada accion (arbol de procesos) en cada fuente.
A4 perdidas: cada execve correcto de auditd frente a las ejecuciones de EBPF y al reves.
Solo lee. Uso: python comprobar_v1l_acciones.py <cosecha> <dir_analisis>
"""
import bisect
import collections
import csv
import datetime as dt
import gzip
import json
import os
import re
import sys
import tarfile

cosecha, out = sys.argv[1], sys.argv[2]
UTC = dt.timezone.utc
T0 = dt.datetime(2026, 11, 25, tzinfo=UTC).timestamp()
T1 = dt.datetime(2026, 11, 28, tzinfo=UTC).timestamp()
ANTES, DESPUES = 5.0, 30.0          # margen de emparejamiento respecto a la hora del libro (que va al segundo)


def epoch(s):
    base, _, frac = s.rstrip("Z").partition(".")
    t = dt.datetime.strptime(base.replace(" ", "T"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC).timestamp()
    return t + (float("0." + frac) if frac else 0.0)


# ---------------------------------------------------------------- EBPF
ebpf = []
with gzip.open(os.path.join(out, "ebpf_exec.jsonl.gz"), "rt", encoding="utf-8", errors="replace") as f:
    for line in f:
        d = json.loads(line)
        s, e = d["System"], d["EventData"]
        ebpf.append({"t": epoch(s["Timestamp"]), "pid": s["ProcessID"], "ppid": s["ParentProcessID"], "path": e.get("pathname") or "",
                     "argv": e.get("argv") or [], "comm": s.get("ProcessName"), "uid": s.get("UserID")})
ebpf.sort(key=lambda r: r["t"])

# ---------------------------------------------------------------- auditd
rx_id = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")
rx_kv = re.compile(r'(\w+(?:\[\d+\])?)=("[^"]*"|\S+)')
HEXRX = re.compile(r"^(?:[0-9A-F]{2})+$")


def valor(v):
    if v.startswith('"'):
        return v[1:-1]
    if HEXRX.match(v):
        return bytes.fromhex(v).decode("utf-8", "replace")
    return v


ev = collections.defaultdict(dict)
lineas = 0
with tarfile.open(os.path.join(cosecha, "evidencia", "root_audit.tar.gz"), "r:gz") as t:
    for m in t.getmembers():
        if not re.search(r"var/log/audit/audit\.log(\.\d+)?$", m.name):
            continue
        for raw in t.extractfile(m):
            if not (raw.startswith(b"type=SYSCALL ") or raw.startswith(b"type=EXECVE ")):
                continue
            line = raw.decode("utf-8", "replace").rstrip("\n").split("\x1d")[0]
            mm = rx_id.search(line)
            if not mm:
                continue
            ts = float(mm.group(1))
            if ts < T0 or ts > T1:
                continue
            lineas += 1
            k = (ts, int(mm.group(2)))
            if line.startswith("type=SYSCALL"):
                kv = dict(rx_kv.findall(line[mm.end():]))
                if kv.get("syscall") in ("59", "322"):
                    ev[k]["sys"] = kv
            else:
                ev[k].setdefault("exe", []).extend(rx_kv.findall(line[mm.end():]))

auditd, fallidos, sin_args = [], 0, 0
for (ts, serie), d in ev.items():
    kv = d.get("sys")
    if not kv:
        continue
    if kv.get("success") != "yes":
        fallidos += 1
        continue
    campos = dict(d.get("exe", []))
    argv = []
    for i in range(int(campos.get("argc", "0") or 0)):
        if "a%d" % i in campos:
            argv.append(valor(campos["a%d" % i]))
        else:                                   # argumento largo partido en aN[0], aN[1]...
            trozos, j = [], 0
            while "a%d[%d]" % (i, j) in campos:
                trozos.append(campos["a%d[%d]" % (i, j)])
                j += 1
            entero = "".join(trozos)
            argv.append(valor(entero) if trozos else "")
    if not argv:
        sin_args += 1
    auditd.append({"t": ts, "pid": int(kv["pid"]), "ppid": int(kv["ppid"]), "path": valor(kv.get("exe", "")), "argv": argv,
                   "comm": valor(kv.get("comm", "")), "uid": int(kv.get("uid", -1))})
auditd.sort(key=lambda r: r["t"])
print("execve en [t0,t1]: EBPF %d | auditd correctos %d (fallidos %d, sin argumentos %d, lineas leidas %d)" % (len(ebpf), len(auditd), fallidos, sin_args, lineas), flush=True)

# ---------------------------------------------------------------- libro de acciones
csv.field_size_limit(10 ** 9)
with open(os.path.join(cosecha, "acciones", "ghosts_acciones_por_accion.csv"), encoding="utf-8", errors="replace", newline="") as f:
    libro = [r for r in csv.DictReader(f)]
for r in libro:
    r["t"] = epoch(r["createdutc"])
libro.sort(key=lambda r: (r["t"], int(r["id"])))


def es_shell_c(r):
    a = r["argv"]
    return len(a) == 3 and os.path.basename(a[0]) == "bash" and a[1] == "-c"


def emparejar(fuente, acciones, desfase=0.0, cambiar=None):
    idx = collections.defaultdict(list)
    for i, r in enumerate(fuente):
        if es_shell_c(r):
            idx[r["argv"][2].strip()].append(i)
    usados, res = set(), []
    for a in acciones:
        cmd = (a["command"] if cambiar is None else cambiar(a["command"])).strip()
        t = a["t"] + desfase
        cand = [i for i in idx.get(cmd, []) if i not in usados and -ANTES <= fuente[i]["t"] - t <= DESPUES]
        if cand:
            i = min(cand, key=lambda i: abs(fuente[i]["t"] - t))
            usados.add(i)
            res.append(i)
        else:
            res.append(None)
    return res, idx


informe = {"libro_acciones": len(libro), "ebpf_exec": len(ebpf), "auditd_execve_ok": len(auditd), "auditd_execve_fallidos": fallidos}
parejas = {}
for nombre, fuente in (("ebpf", ebpf), ("auditd", auditd)):
    res, idx = emparejar(fuente, libro)
    parejas[nombre] = res
    hechos = [i for i in res if i is not None]
    offs = sorted(fuente[i]["t"] - a["t"] for a, i in zip(libro, res) if i is not None)
    padres = collections.Counter((dt.datetime.fromtimestamp(fuente[i]["t"], UTC).strftime("%m-%d"), fuente[i]["ppid"]) for i in hechos)
    pids_padre = {p for _, p in padres}
    sobrantes = [i for i, r in enumerate(fuente) if es_shell_c(r) and r["ppid"] in pids_padre and i not in set(hechos)]
    neg_hora, _ = emparejar(fuente, libro, desfase=3600 + 7 * 60)
    neg_texto, _ = emparejar(fuente, libro, cambiar=lambda c: c + " && true")
    informe[nombre] = {
        "emparejadas": len(hechos), "sin_pareja": [(a["createdutc"], a["command"][:160]) for a, i in zip(libro, res) if i is None],
        "desfase_s": {"min": round(offs[0], 3), "mediana": round(offs[len(offs) // 2], 3), "max": round(offs[-1], 3)} if offs else None,
        "procesos_padre_por_dia": {"%s pid %d" % k: v for k, v in sorted(padres.items())},
        "bash_c_del_simulador_sin_accion_en_el_libro": [(dt.datetime.fromtimestamp(fuente[i]["t"], UTC).isoformat(), fuente[i]["argv"][2][:160]) for i in sobrantes][:10],
        "n_sobrantes": len(sobrantes),
        "control_negativo_hora_desplazada_67min": sum(1 for i in neg_hora if i is not None),
        "control_negativo_comando_alterado": sum(1 for i in neg_texto if i is not None),
    }
    print(nombre, "emparejadas %d/%d" % (len(hechos), len(libro)), flush=True)


# ---------------------------------------------------------------- A3: programas de cada accion
def arbol(fuente):
    por_padre = collections.defaultdict(list)
    por_pid = collections.defaultdict(list)
    for i, r in enumerate(fuente):
        por_padre[r["ppid"]].append(i)
        por_pid[r["pid"]].append(i)
    return por_padre, por_pid


def descendientes(fuente, por_padre, por_pid, raiz, ventana=120.0):
    t_ini = fuente[raiz]["t"]
    vistos, cola = {raiz}, [raiz]
    while cola:
        i = cola.pop()
        p = fuente[i]["pid"]
        for j in por_padre.get(p, []) + por_pid.get(p, []):
            if j not in vistos and 0 <= fuente[j]["t"] - t_ini <= ventana and fuente[j]["t"] >= fuente[i]["t"]:
                vistos.add(j)
                cola.append(j)
    vistos.discard(raiz)
    return vistos


ar = {"ebpf": (ebpf,) + arbol(ebpf), "auditd": (auditd,) + arbol(auditd)}
filas, iguales, distintas = [], 0, []
for k, a in enumerate(libro):
    conj = {}
    for nombre in ("ebpf", "auditd"):
        fuente, pp, pi = ar[nombre]
        i = parejas[nombre][k]
        conj[nombre] = None if i is None else sorted((fuente[j]["pid"], os.path.basename(fuente[j]["argv"][0]) if fuente[j]["argv"] else "?") for j in descendientes(fuente, pp, pi, i))
    ie, ia = parejas["ebpf"][k], parejas["auditd"][k]
    mismo = conj["ebpf"] == conj["auditd"] and ie is not None and ia is not None and ebpf[ie]["pid"] == auditd[ia]["pid"]
    iguales += mismo
    if not mismo:
        distintas.append({"hora": a["createdutc"], "comando": a["command"][:200], "ebpf": conj["ebpf"], "auditd": conj["auditd"]})
    filas.append([a["createdutc"], int(ie is not None), int(ia is not None), len(conj["ebpf"] or []), len(conj["auditd"] or []), int(mismo),
                  " ".join(sorted({n for _, n in (conj["ebpf"] or [])})), a["command"]])
with open(os.path.join(out, "A3_acciones.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["hora_libro_utc", "en_ebpf", "en_auditd", "hijos_ebpf", "hijos_auditd", "mismo_arbol", "programas", "comando"])
    w.writerows(filas)
sin_hijos = [r for r in filas if r[3] == 0 and r[4] == 0]
informe["A3"] = {"acciones_con_el_mismo_arbol_en_las_dos_fuentes": iguales, "distintas": len(distintas), "ejemplos_distintas": distintas[:12],
                 "programas_capturados_total_ebpf": sum(r[3] for r in filas), "programas_capturados_total_auditd": sum(r[4] for r in filas),
                 "acciones_sin_programas_hijos_en_ninguna": len(sin_hijos), "ejemplos_sin_hijos": [r[7][:200] for r in sin_hijos[:12]]}


# ---------------------------------------------------------------- A4: perdidas
def cruzar(a, b, tol=0.5):
    """cada evento de `a` busca su pareja en `b`: mismo pid, mismos argumentos si los dos los tienen, |dt|<=tol; sin reutilizar"""
    idx = collections.defaultdict(list)
    for j, r in enumerate(b):
        idx[r["pid"]].append((r["t"], j))
    usados, sin = set(), []
    for r in a:
        l = idx.get(r["pid"], [])
        p = bisect.bisect_left(l, (r["t"] - tol, -1))
        mejor = None
        while p < len(l) and l[p][0] <= r["t"] + tol:
            j = l[p][1]
            if j not in usados:
                d = (0 if b[j]["argv"] == r["argv"] else 1, abs(l[p][0] - r["t"]))
                if mejor is None or d < mejor[0]:
                    mejor = (d, j)
            p += 1
        if mejor is None:
            sin.append(r)
        else:
            usados.add(mejor[1])
    return sin


def resumen(sin, total):
    horas = collections.Counter(dt.datetime.fromtimestamp(r["t"], UTC).strftime("%d %Hh") for r in sin)
    return {"total": total, "sin_pareja": len(sin), "porcentaje": round(100.0 * len(sin) / max(total, 1), 4),
            "programas_mas_frecuentes": collections.Counter(os.path.basename(r["path"]) for r in sin).most_common(12),
            "horas_con_mas": horas.most_common(6),
            "ejemplos": [(dt.datetime.fromtimestamp(r["t"], UTC).isoformat(), r["pid"], r["path"], r["argv"][:6]) for r in sin[:8]]}


sin_en_ebpf = cruzar(auditd, ebpf)
sin_en_auditd = cruzar(ebpf, auditd)
informe["A4_auditd_sin_pareja_en_ebpf"] = resumen(sin_en_ebpf, len(auditd))
informe["A4_ebpf_sin_pareja_en_auditd"] = resumen(sin_en_auditd, len(ebpf))
# comprobacion de robustez: con margen de 10 s y sin exigir los mismos argumentos, siguen sin aparecer?
informe["A4_sin_pareja_en_ebpf_con_margen_10s"] = len(cruzar(auditd, ebpf, tol=10.0))
informe["A4_sin_pareja_en_auditd_con_margen_10s"] = len(cruzar(ebpf, auditd, tol=10.0))
with open(os.path.join(out, "A4_perdidas_en_ebpf.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["hora_utc", "pid", "ppid", "programa", "argv"])
    w.writerows([[dt.datetime.fromtimestamp(r["t"], UTC).isoformat(), r["pid"], r["ppid"], r["path"], " ".join(r["argv"])[:200]] for r in sin_en_ebpf])
json.dump(informe, open(os.path.join(out, "A2_A4_resultado.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print(json.dumps(informe, indent=1, ensure_ascii=False))
print("DONE")
