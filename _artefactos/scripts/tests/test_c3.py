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


def test_origen_de_avisos_en_lo_normal():
    import c3_legitimo as LG
    keep = ("/usr/bin/bash", "/bin/bash /home/angel/ghosts-client/tfg_keepalive.sh 74 2026")
    cli = ("/home/angel/ghosts-client/ghosts.client.linux", "ghosts.client.linux")
    # lo que lanza el vigilante es instrumentacion aunque nombre la carpeta del cliente
    assert LG.clase_de_cadena([("/usr/bin/pgrep", "pgrep -f (^|/)ghosts[.]client[.]linux"), keep]) == "instrumentacion"
    assert LG.clase_de_cadena([("/usr/bin/stat", "stat -c %s /home/angel/ghosts-client/client.out"), keep]) == "instrumentacion"
    # lo que lanza el simulador es receta, aunque al simulador lo arrancara el vigilante
    assert LG.clase_de_cadena([("/usr/bin/mkdir", "mkdir -p x"), ("/usr/bin/bash", "bash -c cd /home/angel && mkdir"), cli, keep]) == "receta"
    assert LG.clase_de_cadena([(r"C:\Windows\System32\cmd.exe", "cmd /c dir"), (r"C:\Users\angel\ghosts-client\ghosts.exe", "")]) == "receta"
    assert LG.clase_de_cadena([(r"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe", "")]) == "hids"
    assert LG.clase_de_cadena([(r"C:\Windows\System32\svchost.exe", "svchost -k netsvcs")]) == "sistema"


def test_arbol_linux_por_pid_y_tiempo():
    import c3_legitimo as LG
    ev = [{"_categoria": "process_creation", "_t": 10, "ProcessId": "50", "ParentProcessId": "1", "Image": "/usr/bin/bash",
           "CommandLine": "/bin/bash /home/angel/ghosts-client/tfg_keepalive.sh 74 2026"},
          {"_categoria": "process_creation", "_t": 500, "ProcessId": "50", "ParentProcessId": "1",
           "Image": "/home/angel/ghosts-client/ghosts.client.linux", "CommandLine": "ghosts.client.linux"}]
    a = LG.ArbolLinux(ev)
    hijo_antes = {"ProcessId": "60", "_t": 100, "Image": "/usr/bin/date", "CommandLine": "date -u +%s"}
    a.p["60"] = [(100.0, "50", "/usr/bin/date", "date -u +%s")]
    assert a.origen(hijo_antes) == "instrumentacion"          # el PID 50 era el vigilante en t=100
    hijo_despues = {"ProcessId": "61", "_t": 600, "Image": "/usr/bin/mkdir", "CommandLine": "mkdir x"}
    a.p["61"] = [(600.0, "50", "/usr/bin/mkdir", "mkdir x")]
    assert a.origen(hijo_despues) == "receta"                 # y el simulador en t=600 (PID reutilizado)
    sub = {"ProcessId": "70", "_t": 700, "Image": "/usr/bin/curl", "CommandLine": "curl -s --max-time 5 http://192.168.65.1:5000/api/machines?q="}
    a.p["70"] = [(700.0, "69", "/usr/bin/curl", sub["CommandLine"])]
    assert a.origen(sub) == "instrumentacion"                # orden escrita tal cual en tfg_keepalive.sh
    raro = {"ProcessId": "80", "_t": 800, "Image": "/usr/bin/xyz", "CommandLine": "xyz --algo-que-no-esta-en-ningun-sitio"}
    a.p["80"] = [(800.0, "79", "/usr/bin/xyz", raro["CommandLine"])]
    assert a.origen(raro) == "sin_arbol"


def test_etw_a_sysmon():
    fila = {"EventType": "CreateNewFile", "_System": {"TimeStamp": "2026-12-02T13:13:24.2286253Z"},
            "ProcInfo": {"Pid": "1444", "Exe": r"C:\x\a.exe", "Username": "u"}, "EventData": {"FileName": r"C:\t\f.txt"}}
    e = E.etw_a_sysmon(fila, "Windows.ETW.KernelFile", lambda pid, t: "G-" + pid, "ATA001_iter1")
    assert e["System"]["EventID"]["Value"] == 11 and e["System"]["Channel"] == E.SYSMON
    assert e["EventData"]["TargetFilename"] == r"C:\t\f.txt" and e["EventData"]["ProcessGuid"] == "G-1444" and e["_ojo"] == "etw"
    red = {"EventType": "ConnectionAttempted", "_System": {"TimeStamp": "2026-12-02T13:13:24Z"}, "ProcInfo": {"Pid": "7", "Exe": "c.exe"},
           "EventData": {"saddr": "10.0.0.2", "sport": "5000", "daddr": "10.0.0.1", "dport": "9090"}}
    r = E.etw_a_sysmon(red, "Windows.ETW.KernelNetwork", lambda pid, t: "", "x")
    assert r["System"]["EventID"]["Value"] == 3 and r["EventData"]["DestinationPort"] == "9090" and r["EventData"]["Initiated"] == "true"
    dns = {"EventTime": "2026-12-02T13:13:32.4338824Z", "Query": "x.tfg.invalid", "Answer": "", "Process": None}
    assert E.etw_a_sysmon(dns, "Windows.ETW.DNS", lambda p, t: "", "x")["EventData"]["QueryName"] == "x.tfg.invalid"
    assert E.etw_a_sysmon({"EventType": "FileOpen", "_System": {"TimeStamp": "2026-12-02T13:13:24Z"}}, "Windows.ETW.KernelFile", lambda p, t: "") is None


def test_juntar_sucesos_partidos_por_wazuh():
    import c3_linux as L
    a = L.registros('type=SYSCALL msg=audit(10.5:7): syscall=59 pid=2 ppid=1 exe="/usr/bin/dd"')
    b = L.registros('type=EXECVE msg=audit(10.5:7): argc=2 a0="dd" a1="conv=notrunc"')
    c = L.registros('type=SYSCALL msg=audit(11.0:8): syscall=2 pid=3 ppid=1 exe="/usr/bin/cat"')
    j = L.juntar_por_serie([(10.5, 7, 5, b), (10.5, 7, 4, a), (11.0, 8, 6, c)])
    assert len(j) == 2 and j[0][2] == 4 and sorted(r[0] for r in j[0][3]) == ["EXECVE", "SYSCALL"]
    ev = L.eventos_de_suceso(j[0][3], {}, "x", j[0][2])
    assert [e["CommandLine"] for e in ev if e["_categoria"] == "process_creation"] == ["dd conv=notrunc"]


def test_ebpf_a_eventos():
    import c3_linux as L
    padres = {}
    ex = {"System": {"EventName": "sched_process_exec", "Timestamp": "2026-11-25T10:00:00Z", "ProcessID": 20, "ParentProcessID": 1,
                     "UserID": 0}, "EventData": {"cmdpath": "/usr/bin/crontab", "argv": ["crontab", "-"], "pwd": "/root"}}
    evs, texto = L.ebpf_a_eventos(ex, padres, "x", 1)
    assert evs[0]["_categoria"] == "process_creation" and evs[0]["CommandLine"] == "crontab -" and "syscall=59" in texto
    fo = {"System": {"EventName": "security_file_open", "Timestamp": "2026-11-25T10:00:01Z", "ProcessID": 20, "ParentProcessID": 1},
          "EventData": {"pathname": "/var/spool/cron/crontabs/tmp.X", "flags": L.O_CREAT}}
    evs, _ = L.ebpf_a_eventos(fo, padres, "x", 2)
    assert evs[0]["_categoria"] == "file_event" and evs[0]["Image"] == "/usr/bin/crontab"
    assert L.ebpf_a_eventos(dict(fo, EventData={"pathname": "/etc/passwd", "flags": 0}), padres, "x", 3) == ([], None)   # abrir sin crear
    red = {"System": {"EventName": "security_socket_connect", "Timestamp": "2026-11-25T10:00:02Z", "ProcessID": 20, "ParentProcessID": 1},
           "EventData": {"remote_addr": {"sa_family": "AF_INET", "sin_addr": "10.0.0.1", "sin_port": 4444}}}
    evs, _ = L.ebpf_a_eventos(red, padres, "x", 4)
    assert evs[0]["_categoria"] == "network_connection" and evs[0]["DestinationPort"] == "4444"


def test_etw_sin_procinfo_toma_el_pid_del_evento():
    red = {"EventType": "ConnectionAttempted", "_System": {"TimeStamp": "2026-12-02T14:06:48Z", "ProcessID": 7112}, "ProcInfo": None,
           "EventData": {"PID": "7112", "saddr": "127.0.0.1", "sport": "49677", "daddr": "127.0.0.1", "dport": "9094"}}
    r = E.etw_a_sysmon(red, "Windows.ETW.KernelNetwork", lambda p, t: "G-" + p, "x",
                       lambda p, t: (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "u") if p == "7112" else ("", ""))
    assert r["EventData"]["ProcessId"] == "7112" and r["EventData"]["ProcessGuid"] == "G-7112"
    assert r["EventData"]["Image"].endswith("powershell.exe") and r["EventData"]["User"] == "u"
