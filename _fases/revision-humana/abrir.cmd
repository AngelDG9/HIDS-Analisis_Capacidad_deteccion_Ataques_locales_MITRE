@echo off
rem Abre la web local de revision (si ya esta en marcha, solo abre el navegador)
cd /d "%~dp0web"
start "" pythonw servidor.py --abrir
