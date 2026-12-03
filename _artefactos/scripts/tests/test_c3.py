# -*- coding: utf-8 -*-
"""Pruebas sin maquinas de la capa C3 (reglas externas): conversion de lo guardado por Wazuh y Velociraptor al mismo evento."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import c3_eventos as E                 # noqa: E402


def test_desescapar_wazuh():
    assert E.desescapar_wazuh("C:\\\\Windows\\\\cmd.exe") == "C:\\Windows\\cmd.exe"
    assert E.desescapar_wazuh('echo \\"hola\\"') == 'echo "hola"'
    assert E.desescapar_wazuh("a &gt;&gt; b &amp;&amp; c &lt;d&gt;") == "a >> b && c <d>"
    assert E.desescapar_wazuh("&amp;gt;") == "&gt;"          # &amp; se deshace al final: no se desescapa dos veces
    assert E.desescapar_wazuh(5) == 5


def test_de_wazuh_y_vuelta():
    d = {"data": {"win": {"system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "PC",
                                     "providerName": "Microsoft-Windows-Sysmon", "systemTime": "2026-11-20T18:35:40.3064182Z",
                                     "processID": "2700"},
                          "eventdata": {"image": "C:\\\\x\\\\a.exe", "commandLine": "a.exe &gt; b"}}}}
    e = E.de_wazuh(d, "ATA001_iter1")
    assert e["System"]["EventID"]["Value"] == 1 and e["EventData"]["Image"] == "C:\\x\\a.exe"
    assert e["EventData"]["CommandLine"] == "a.exe > b"
    assert abs(e["System"]["TimeCreated"]["SystemTime"] - 1795199740.306418) < 1e-3
    w = E.a_archivo_wazuh(e)
    assert w["data"]["win"]["system"]["eventID"] == "1" and w["data"]["win"]["eventdata"]["image"] == "C:\\x\\a.exe"
    assert E.de_wazuh({"data": {"audit": {}}}) is None


def test_linux_registros_y_proceso():
    import c3_linux as L
    orden = "cd /x && ls"
    texto = ('type=SYSCALL msg=audit(10.5:7): arch=c000003e syscall=59 success=yes ppid=1 pid=20 auid=4294967295 uid=0 ses=4294967295 '
             'comm="bash" exe="/usr/bin/bash" key="k1"\x1dARCH=x86_64 SYSCALL=execve UID="root" '
             'type=EXECVE msg=audit(10.5:7): argc=3 a0="bash" a1="-c" a2=%s '
             'type=CWD msg=audit(10.5:7): cwd="/home/angel" '
             'type=PATH msg=audit(10.5:7): item=0 name=2F746D702F6E7565766F nametype=CREATE' % orden.encode().hex().upper())
    regs = L.registros(texto)
    assert [r[0] for r in regs] == ["SYSCALL", "EXECVE", "CWD", "PATH"]
    assert regs[0][3]["SYSCALL"] == "execve" and regs[0][3]["a0"] if "a0" in regs[0][3] else True
    padres = {"1": ("/sbin/init", "init")}
    evs = L.eventos_de_suceso(regs, padres, "ATA001_iter1", 0)
    pc = [e for e in evs if e["_categoria"] == "process_creation"][0]
    assert pc["Image"] == "/usr/bin/bash" and pc["CommandLine"] == "bash -c " + orden and pc["ParentImage"] == "/sbin/init"
    assert pc["CurrentDirectory"] == "/home/angel" and pc["User"] == "root"
    fe = [e for e in evs if e["_categoria"] == "file_event"][0]
    assert fe["TargetFilename"] == "/tmp/nuevo"
    au = [e for e in evs if e["_categoria"] == "auditd" and e["type"] == "EXECVE"][0]
    assert au["a2"] == orden and au["key"] == "k1"
    assert padres["20"] == ("/usr/bin/bash", "bash -c " + orden)
