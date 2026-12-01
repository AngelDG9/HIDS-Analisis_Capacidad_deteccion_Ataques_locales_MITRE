# Correcciones a cifras y datos anteriores (halladas al revisar la limpieza, 2026-12-01)

No se ha modificado ninguna tabla. Al cerrar la limpieza tampoco se tocó ningún informe antiguo; **después, ese mismo día y a petición del usuario, se corrigieron en el mapa del 29-nov las frases erróneas**, marcadas como «corregido el 1-dic». Lo encontró un revisor independiente y se ha **comprobado de nuevo en los datos originales**.

## 1. Wazuh Linux a nivel 7+: el «2 de 55» no se sostiene
Afecta a la cifra publicada y a lo que dice el apartado 3 de `_fases/velociraptor-windows/mapa.md` («en nivel alto siguen los 2 de 55, avisos de cambios reales»): **esa frase era errónea**; se dio por buena sin mirar el aviso original. El **53 de 55** a niveles 0 y 3 no cambia con esto.

Datos: auditado `linux_v2/M1b/Auditado`, ventana canónica `rev1` de cada caso, y alertas originales en `D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw\`.

### ATA038 (apagado o reinicio) — no es una detección del ataque
- Solo cuenta **un** aviso de nivel 7+: `19011` (nivel 9), *«CIS Ubuntu… Ensure sshd MACs are configured: Status changed from passed to failed»*.
- Es la **revisión de seguridad** que el agente repite al volver a arrancar (llega 89 s después de lanzar). La ficha de la primera versión ya trataba `19010/19011` como artefacto (`linux/ATA038_meta.md`, línea 186).

### ATA024 (cambio de contraseña de una cuenta) — casi todo es de la preparación
El ataque es **solo** `passwd` sobre una cuenta de prueba. La cuenta se **crea antes** de empezar (`prestage.out`). Inicio de la ventana: 04:48:55.

| Avisos contados (14) | Cuántos | De dónde salen |
|---|---:|---|
| `5901`, `5902` (grupo y usuario nuevos) | 2 | Del `useradd` de preparación (su registro marca 04:48:54). Wazuh los sella a las 04:48:55 y por eso entran |
| `550` sobre `passwd`, `subuid`, `group`, `gshadow`, `subgid` | 5 | Fecha de modificación 04:48:54: la preparación |
| `550` sobre las copias terminadas en `-` | 6 | Cambios del 22-09 o anteriores |
| `550` sobre `/etc/shadow` | 1 | Última modificación 04:48:55, el momento del ataque. Pero la preparación también cambia ese fichero, así que **el aviso habría saltado igualmente**: dudoso |

**Conclusión:** con lo contado hoy, a nivel 7+ quedaría **como mucho 1 de 55, y dudoso**. La cifra definitiva saldrá del recuento con una regla escrita. Avisos de nivel 7+ **no contados** en esas ventanas: 7 dudosos en ATA029/051/052/053 (el cierre de Wazuh los atribuye a instalaciones de la preparación; no se han revisado uno a uno) y 1 de ruido en ATA038.

Repetir la comprobación (solo lee): `comprobadores/linux_n7.py` y `comprobadores/linux_n7_crudo.py`, desde la raíz del repositorio.

## 2. Mapa del 29-nov, apartado 6: tipos de evento que no leía Wazuh en Windows
Dice que se quitaban **5** tipos del registro Security. La configuración del agente recogida en la ventana del 17-nov (`cosecha\invitado\agente\ossec.conf`, líneas 45–48) quita **13**: 5145, 5156, 5447, 4656, 4658, 4663, 4660, 4670, 4690, 4703, 4907, 5152 y 5157. Ese fichero tiene la misma huella (`d360dfc5…5b52`) que el que se leyó dentro de la máquina el 29-nov. **Importa para Velociraptor Windows:** el ojo equivalente debe partir de esta lista.
