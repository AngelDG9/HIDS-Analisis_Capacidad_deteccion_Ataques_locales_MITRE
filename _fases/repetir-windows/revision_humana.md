# Revisión humana de una muestra de juicios

> Formulario original, sin rellenar. La revisión se hizo el 10-dic en una web local; resultado en el repositorio, `_fases/revision-humana/resultado.md`: en los 24 casos en que los dos evaluadores coincidían, 22 de acuerdo y 2 «no lo sé» (19 de 23 antes de leer ayuda).

Los dos evaluadores automáticos decidieron, sin ver resultados, si **lo que cuenta cada aviso lo causó el ataque** (SI) o no (NO). Son 30 casos al azar (12 con SI de los dos, 12 con NO de los dos y 6 con desacuerdo) para que una persona marque si está de acuerdo.

Cómo leerlo: *Quién* = el programa que, según el registro, lo provocó. *Qué* = el objeto del aviso (fichero, registro, texto…).

### 1. Linux · ATA038_rev
- **Aviso:** Audit: Deleted: 23.
- **Qué:** /23
- **Quién:** un proceso del sistema [udevadm] · **Cuándo:** +83 s desde el arranque del guion
- **Evaluadores:** A = SI (Proceso de arranque posterior, consecuencia directa del reinicio ordenado) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 2. Linux · ATA024
- **Aviso:** Audit: Created: /etc/shadow+.
- **Qué:** /etc/shadow+
- **Quién:** un programa lanzado por el guion [userdel] · **Cuándo:** +0 s desde el arranque del guion
- **Evaluadores:** A = SI (Cambio hecho por userdel -r al eliminar la cuenta; también en preparación) · B = SI (userdel -r elimina la cuenta y toca este fichero; tambien en preparacion.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 3. Linux · ATA038_rev
- **Aviso:** Audit: Deleted: /run/systemd/inhibit/1.
- **Qué:** /run/systemd/inhibit/1
- **Quién:** un proceso del sistema [systemd-logind] · **Cuándo:** +60 s desde el arranque del guion
- **Evaluadores:** A = SI (Parada de servicios y limpieza propias del apagado ordenado) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 4. Linux · ATA038
- **Aviso:** Audit: Deleted: /var/tmp/systemd-private-e0546a645dfd4e15ab8cb1d15ffa5dba-systemd-logind.service-xCxTca.
- **Qué:** /var/tmp/systemd-private-e0546a645dfd4e15ab8cb1d15ffa5dba-systemd-logind.service-xCxTca
- **Quién:** un proceso del sistema [systemd] · **Cuándo:** +60 s desde el arranque del guion
- **Evaluadores:** A = SI (Parada de servicios y limpieza propias del apagado ordenado) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 5. Linux · ATA038_rev
- **Aviso:** Audit: Deleted: /var/log//.
- **Qué:** /var/log/dmesg.1.gz /var/log/dmesg.2.gz
- **Quién:** un proceso del sistema [mv] · **Cuándo:** +80 s desde el arranque del guion
- **Evaluadores:** A = SI (Proceso de arranque posterior, consecuencia directa del reinicio ordenado) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 6. Linux · ATA021
- **Aviso:** Crontab entry changed.
- **Qué:** crontab: (angel) REPLACE (angel)
- **Quién:** un programa lanzado por el guion [crontab] · **Cuándo:** -0 s desde el arranque del guion
- **Evaluadores:** A = SI (crontab - instala la entrada programada (temporal renombrado o REPLACE)) · B = SI (Instalacion de la entrada con crontab -, que escribe temporal y reemplaza crontab.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 7. Linux · ATA038_rev
- **Aviso:** Audit: Watch - Write access: /var/log/.
- **Qué:** mv /
- **Quién:** un proceso del sistema [mv] · **Cuándo:** +80 s desde el arranque del guion
- **Evaluadores:** A = SI (Proceso de arranque posterior, consecuencia directa del reinicio ordenado) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 8. Linux · ATA024_rev
- **Aviso:** Integrity checksum changed.
- **Qué:** /etc/shadow
- **Quién:** sin proceso conocido · **Cuándo:** -0 s desde el arranque del guion
- **Evaluadores:** A = SI (passwd cambia shadow en t0; también en preparación (useradd, línea 57)) · B = SI (El cambio de contrasena reescribe /etc/shadow; tambien en preparacion (useradd).)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 9. Linux · ATA024
- **Aviso:** Audit: Created: /etc/shadow.3390.
- **Qué:** /etc/shadow.3390
- **Quién:** un programa lanzado por el guion [passwd] · **Cuándo:** +0 s desde el arranque del guion
- **Evaluadores:** A = SI (Cambio de passwd -l al bloquear la cuenta; passwd -S no escribe) · B = SI (passwd -l reescribe shadow con bloqueo, temporales y copia; tambien en preparacion.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 10. Linux · ATA038
- **Aviso:** Audit: Deleted: /tmp/aurules.ms0OgPz6.
- **Qué:** /tmp/aurules.ms0OgPz6
- **Quién:** un proceso del sistema [rm] · **Cuándo:** +83 s desde el arranque del guion
- **Evaluadores:** A = SI (Proceso de arranque posterior, consecuencia directa del reinicio ordenado) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 11. Linux · ATA024
- **Aviso:** Audit: Watch - Write access: /etc/.pwd.lock.
- **Qué:** /etc/.pwd.lock
- **Quién:** un programa lanzado por el guion [passwd] · **Cuándo:** +0 s desde el arranque del guion
- **Evaluadores:** A = SI (Cambio de passwd -l al bloquear la cuenta; passwd -S no escribe; también en preparación) · B = SI (passwd -l reescribe shadow con bloqueo, temporales y copia; tambien en preparacion.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 12. Linux · ATA038_rev
- **Aviso:** Wazuh agent stopped.
- **Qué:** Wazuh agent stopped.
- **Quién:** sin proceso conocido · **Cuándo:** sin hora
- **Evaluadores:** A = SI (El agente se detiene y arranca por el reinicio ordenado) · B = SI (Parada o arranque del agente provocados por el reinicio que ordena shutdown.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 13. Linux · ATA037
- **Aviso:** Successful sudo to ROOT executed.
- **Qué:** sudo: angel : PWD=/home/angel/lab-attack/ATA037 ; USER=root ; COMMAND=/usr/sbin/losetup --find --show /home/angel/lab-attack/ATA037/disk.img
- **Quién:** un proceso lanzado por un servicio que nombra la carpeta del ataque [sudo] · **Cuándo:** -0 s desde el arranque del guion
- **Evaluadores:** A = NO (Andamiaje del disco simulado (loop, mount, chown, umount) o comprobación; no sobrescribe contenido) · B = NO (Registro de sudo usado para lanzar la orden; usar permisos para lanzar cuenta NO.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 14. Linux · ATA037
- **Aviso:** Audit: Deleted: 31.
- **Qué:** /31
- **Quién:** un proceso del sistema [udevadm] · **Cuándo:** +0 s desde el arranque del guion
- **Evaluadores:** A = NO (udev reacciona al loop de andamiaje y comprobación, no a la sobrescritura) · B = NO (udev reacciona a losetup/mount de montaje y comprobacion; el borrado dd no lo provoca.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 15. Windows · ATA083
- **Aviso:** Powershell script searching filesystem
- **Qué:** TEXTO DE GUION POWERSHELL; lineas que disparan la regla: linea 24: $files = Get-ChildItem $mailbox -File
- **Quién:** el propio proceso del guion [powershell -noprofile -executionpolicy bypass -file \"c:\lab-attack\ata083\ata083_ataque.ps1\"] · **Cuándo:** +0 s desde el arranque del guion
- **Evaluadores:** A = NO (Recuento de correos creados, posterior a t1: comprobación) · B = NO (Cuenta los correos ya generados, despues de t1: evidencias.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 16. Linux · ATA041
- **Aviso:** Audit: Deleted: var/run/.
- **Qué:** /var/ossec/var/run/wazuh-agentd.state.temp /var/ossec/var/run/wazuh-agentd.state
- **Quién:** un proceso del sistema [wazuh-agentd] · **Cuándo:** +22 s desde el arranque del guion
- **Evaluadores:** A = NO (El agente Wazuh actualiza su fichero de estado; ajeno al guion) · B = NO (El agente Wazuh rota su fichero de estado; actividad normal ajena al ataque.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 17. Linux · ATA024
- **Aviso:** New user added to the system.
- **Qué:** useradd: new user: name=tfg-victim01, UID=1001, GID=1001, home=/home/tfg-victim01, shell=/bin/bash, from=none
- **Quién:** un programa lanzado por el guion [useradd] · **Cuándo:** -0 s desde el arranque del guion
- **Evaluadores:** A = NO (Alta de la cuenta desechable con useradd: preparación de la víctima) · B = NO (Lo produce useradd, que crea la cuenta desechable: preparacion, no retirada de acceso.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 18. Linux · ATA037
- **Aviso:** Audit: Deleted: /dev/disk/by-diskseq/13.
- **Qué:** /dev/disk/by-diskseq/13
- **Quién:** un proceso del sistema [udevadm] · **Cuándo:** +0 s desde el arranque del guion
- **Evaluadores:** A = NO (udev reacciona al loop de andamiaje y comprobación, no a la sobrescritura) · B = NO (udev reacciona a losetup/mount de montaje y comprobacion; el borrado dd no lo provoca.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 19. Linux · ATA014_rev
- **Aviso:** Audit: Deleted: /var/lib/upower/.
- **Qué:** /var/lib/upower/history-charge-generic_id.dat.39VRY3 /var/lib/upower/history-charge-generic_id.dat /var/lib/upower/history-charge-generic_id.dat
- **Quién:** un proceso del sistema [upowerd] · **Cuándo:** +10 s desde el arranque del guion
- **Evaluadores:** A = NO (Demonios del sistema (udev, upower, fwupd, runtime-dir); el guion solo envía o copia datos) · B = NO (Actividad de servicios del sistema, ajena a la recoleccion con grep y cp.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 20. Linux · ATA037
- **Aviso:** Successful sudo to ROOT executed.
- **Qué:** sudo: angel : PWD=/home/angel/lab-attack/ATA037 ; USER=root ; COMMAND=/usr/bin/chown 1000:1000 /home/angel/lab-attack/ATA037/mnt
- **Quién:** un programa lanzado por el guion [sudo] · **Cuándo:** -0 s desde el arranque del guion
- **Evaluadores:** A = NO (Andamiaje del disco simulado (loop, mount, chown, umount) o comprobación; no sobrescribe contenido) · B = NO (Registro de sudo usado para lanzar la orden; usar permisos para lanzar cuenta NO.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 21. Windows · ATA102
- **Aviso:** Registry Value Entry Added to the System
- **Qué:** HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\VSS\Diag\VolSnap Volume{992cc553-0000-0000-0000-010000000000}Dismount (Leave)
- **Quién:** sin proceso conocido · **Cuándo:** sin hora
- **Evaluadores:** A = NO (VSS registra el montaje del VHD que simula el USB: andamiaje) · B = NO (Conectar o expulsar el VHD que simula el medio: preparacion y limpieza, no la copia.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 22. Linux · ATA027
- **Aviso:** Audit: Deleted: /dev/disk/by-uuid/.
- **Qué:** /dev/disk/by-uuid/.#b0db9970-cc23-4eaf-b7fa-d6799897484208f89a1affa8532f /dev/disk/by-uuid/b0db9970-cc23-4eaf-b7fa-d67998974842
- **Quién:** un proceso del sistema [udevadm] · **Cuándo:** +1 s desde el arranque del guion
- **Evaluadores:** A = NO (udev reacciona al loop de andamiaje y comprobación, no a la sobrescritura) · B = NO (udev reacciona a losetup/mount de preparacion y comprobacion; wipefs y dd actuan sobre fichero.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 23. Linux · ATA021
- **Aviso:** Audit: Deleted: /tmp/tmp.FW4QRjrrkD.
- **Qué:** /tmp/tmp.FW4QRjrrkD
- **Quién:** un proceso del sistema [rm] · **Cuándo:** +11 s desde el arranque del guion
- **Evaluadores:** A = NO (rm del sistema sobre /tmp/tmp.*; ni el guion ni cron_job.sh crean temporales) · B = NO (Temporal /tmp borrado por rm ajeno; ni guion ni cron_job.sh crean temporales.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 24. Linux · ATA037_rev
- **Aviso:** Successful sudo to ROOT executed.
- **Qué:** sudo: angel : PWD=/home/angel/lab-attack/ATA037 ; USER=root ; COMMAND=/usr/bin/chown 1000:1000 /home/angel/lab-attack/ATA037/mnt
- **Quién:** un programa lanzado por el guion [sudo] · **Cuándo:** -0 s desde el arranque del guion
- **Evaluadores:** A = NO (Andamiaje del disco simulado (loop, mount, chown, umount) o comprobación; no sobrescribe contenido) · B = NO (Registro de sudo usado para lanzar la orden; usar permisos para lanzar cuenta NO.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 25. Windows · ATA065
- **Aviso:** Registry Key Integrity Checksum Changed
- **Qué:** HKEY_LOCAL_MACHINE\Security\SAM\Domains\Builtin 
- **Quién:** sin proceso conocido · **Cuándo:** +1 s desde el arranque del guion
- **Evaluadores:** A = DUDA (SAM cambia al crear (preparación) y al borrar (técnica) en el mismo segundo) · B = SI (Remove-LocalUser actualiza el dominio Builtin al retirar la cuenta borrada.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 26. Windows · ATA067
- **Aviso:** Evidence of new service creation found in registry under HKLM\\System\\CurrentControlSet\\Services\\DevicesFlowUserSvc_5c24c\\ImagePath binary is: C:\\Windows\\
- **Qué:** Sysmon/Operational/13 targetObject=HKLM\\System\\CurrentControlSet\\Services\\DevicesFlowUserSvc_5c24c\\ImagePath
- **Quién:** un proceso del sistema [c:\windows\system32\services.exe] · **Cuándo:** +71 s desde el arranque del guion
- **Evaluadores:** A = NO (Servicios por usuario creados al iniciar sesión; apertura de sesión) · B = SI (Servicios por usuario creados al iniciar sesion tras el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 27. Linux · ATA038_rev
- **Aviso:** Audit: Deleted: /var/lib/snapd/.
- **Qué:** /var/lib/snapd/state.json.YPDNfSDjHRSs~ /var/lib/snapd/state.json /var/lib/snapd/state.json
- **Quién:** un proceso del sistema [snapd] · **Cuándo:** +114 s desde el arranque del guion
- **Evaluadores:** A = DUDA (Actividad tardía tras arrancar (snapd, timedated, udev); quizá habitual sin reinicio) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 28. Linux · ATA038
- **Aviso:** Audit: Deleted: /tmp/systemd-private-3830165b988544408f962dafb7c5a615-systemd-timedated.service-02cY8g.
- **Qué:** /tmp/systemd-private-3830165b988544408f962dafb7c5a615-systemd-timedated.service-02cY8g
- **Quién:** un proceso del sistema [systemd] · **Cuándo:** +105 s desde el arranque del guion
- **Evaluadores:** A = DUDA (Actividad tardía tras arrancar (snapd, timedated, udev); quizá habitual sin reinicio) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 29. Linux · ATA038_rev
- **Aviso:** Audit: Deleted: b8:0.
- **Qué:** /b8:0
- **Quién:** un proceso del sistema [udevadm] · **Cuándo:** +93 s desde el arranque del guion
- **Evaluadores:** A = DUDA (Actividad tardía tras arrancar (timedated, udev); quizá habitual sin reinicio) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

### 30. Linux · ATA038
- **Aviso:** Audit: Deleted: /run/user/1000/systemd/units/.
- **Qué:** /run/user/1000/systemd/units/.#invocation:gpg-agent-ssh.socket387178e9247a2527 /run/user/1000/systemd/units/invocation:gpg-agent-ssh.socket
- **Quién:** un proceso del sistema [systemd] · **Cuándo:** +79 s desde el arranque del guion
- **Evaluadores:** A = NO (Unidades del gestor de usuario: apertura de sesión, ocurre al reconectar) · B = SI (Parte de la secuencia de apagado y arranque causada por el reinicio ordenado.)
- **Tu veredicto:** ☐ de acuerdo ☐ no estoy de acuerdo → ______

