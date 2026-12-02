# -*- coding: utf-8 -*-
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import visibilidad_comun as VC  # noqa: E402


def S(tipo, patron):
    return {"tipo": tipo, "patron": patron, "lab": False}


def test_clave_guion():
    assert VC.clave_guion("ATA049_ataque.sh") == "ATA049"
    assert VC.clave_guion("ATA024_ataque_rev.sh") == "ATA024_rev"
    assert VC.clave_guion("ATA070_ataque.ps1") == "ATA070"


def test_normalizaciones():
    assert VC.norm_path("C:\\Lab-Attack\\\\ATA1\\x.TXT") == "c:/lab-attack/ata1/x.txt"
    assert VC.norm_key("HKEY_LOCAL_MACHINE\\SOFTWARE\\X") == "hklm\\software\\x"
    assert VC.norm_key("\\REGISTRY\\MACHINE\\SYSTEM\\Y") == "hklm\\system\\y"
    assert VC.nombre_exe("C:\\Windows\\System32\\Robocopy.EXE") == "robocopy"


def test_sucesos_de_eventos_windows():
    ev = VC.sucesos_de_evento_windows("Security", 4688, {"newProcessName": "C:\\x\\Rclone.exe", "commandLine": "rclone copy a b",
                                                         "parentProcessName": "C:\\Windows\\System32\\powershell.exe"}, 10.0)
    assert ev == [dict(t=10.0, k="proc", name="rclone", cmd="rclone copy a b", parent="powershell")]
    ev = VC.sucesos_de_evento_windows("Microsoft-Windows-Sysmon/Operational", "3", {"DestinationIp": "192.168.65.1", "DestinationPort": "9090"}, 5.0)
    assert ev[0]["k"] == "net" and ev[0]["port"] == "9090"
    ev = VC.sucesos_de_evento_windows("Microsoft-Windows-PowerShell/Operational", 4104, {"ScriptBlockText": "Write-Output FOO"}, 1.0)
    assert ev[0]["k"] == "script" and "foo" in ev[0]["text"].lower()


def test_huellas_por_tipo():
    su = [dict(t=100.0, k="proc", name="robocopy", cmd="robocopy C:\\a C:\\b /E", parent="powershell"),
          dict(t=101.0, k="file", path="c:/lab-attack/ata070/staging/f1.txt"),
          dict(t=102.0, k="reg", key="hklm\\software\\tfg\\clave"),
          dict(t=103.0, k="net", ip="192.168.65.1", port="9090"),
          dict(t=104.0, k="script", text="Invoke-Something TFG-TEXTO-UNICO-1"),
          dict(t=50.0, k="proc", name="rclone", cmd="", parent="")]
    v = lambda s: VC.huella_vista(s, su, 90.0, 120.0)[0]
    assert v(S("proceso", "robocopy.exe")) and not v(S("proceso", "rclone"))               # rclone es anterior a la ventana
    assert v(S("linea_de_comandos", r"robocopy .* /E"))
    assert v(S("fichero", "C:\\lab-attack\\ATA070\\staging\\*")) and not v(S("fichero", "c:/otro/*"))
    assert v(S("registro", "HKLM\\SOFTWARE\\TFG\\*")) and not v(S("registro", "HKLM\\SOFTWARE\\OTRO"))
    assert v(S("red", "192.168.65.1:9090")) and v(S("red", "tcp:9090")) and not v(S("red", "192.168.65.1:9091"))
    assert v(S("red", "192.168.65.1:9090 tcp")) and v(S("red", "9090")) and not v(S("red", "10.0.0.1:9090"))
    assert v(S("texto_de_guion", "tfg-texto-unico-1")) and not v(S("texto_de_guion", "no-esta-este-texto"))


def test_inicio_del_guion():
    su = [dict(t=10.0, k="proc", name="powershell", cmd="powershell -File C:\\x\\ATA070_ataque.ps1"),
          dict(t=5.0, k="proc", name="cmd", cmd="cmd /c run.cmd")]
    assert VC.inicio_guion(su, "ATA070") == 10.0
    assert VC.inicio_guion(su, "ATA999") is None
