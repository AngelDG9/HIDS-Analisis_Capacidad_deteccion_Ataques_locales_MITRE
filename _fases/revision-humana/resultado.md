# Revisión humana de los 30 juicios: resultado

Revisor: Angel Donet Granado, con una web local y apoyo de IA para entender cada aviso. No vio los veredictos de los evaluadores hasta terminar. En cada caso podía abrir la recomendación de otra IA (a ciegas respecto a los evaluadores); se anota si la abrió **antes** de decidir.

| Medida | Valor |
|---|---:|
| Juicios revisados | 30 |
| **Primera respuesta, sin ayuda:** coincide con los evaluadores cuando los dos opinaban igual | **19 de 23** |
| Respuesta final (pudo leer la recomendación y repensar): coincide | 22 de 24 |
| Respuestas finales contrarias a los dos evaluadores (el resto, «no lo sé») | 0 |
| Respuestas cambiadas después de la primera | 10 de 30 |
| Casos en que los evaluadores discrepaban: como A / como B | 3 / 1 de 6 |
| «No lo sé» del autor | 7 |
| Abrió la recomendación antes de decidir | 1 de 30 |
| Coincide (final) con la recomendación | 29 de 30 |

Las dudas que anotó el autor se comprobaron después contra los guiones y el crudo: [`comprobacion_dudas.md`](comprobacion_dudas.md).

## Caso a caso

| N.º | Ataque | Autor (primera) | Autor (final) | Evaluador A | Evaluador B | Recomendación | ¿La abrió antes? | Comentario |
|---:|---|---|---|---|---|---|---|---|
| 1 | ATA014 | NO | NO | NO | NO | NO | no |  |
| 2 | ATA021 | SI | SI | SI | SI | SI | no |  |
| 3 | ATA021 | NO | DUDA | NO | NO | DUDA | no | realmente no sabemos que hacia cron_job.sh? o es para la decision? he puesto no lo se pero tengo dudas con el no |
| 4 | ATA024 | SI | SI | SI | SI | SI | no |  |
| 5 | ATA024 | SI | SI | SI | SI | SI | no |  |
| 6 | ATA024 | NO | NO | NO | NO | NO | no |  |
| 7 | ATA024 | SI | SI | SI | SI | SI | no |  |
| 8 | ATA024 | SI | SI | SI | SI | SI | no |  |
| 9 | ATA027 | SI | NO | NO | NO | NO | no |  |
| 10 | ATA037 | NO | NO | NO | NO | NO | no |  |
| 11 | ATA037 | NO | NO | NO | NO | NO | no |  |
| 12 | ATA037 | NO | NO | NO | NO | NO | no |  |
| 13 | ATA037 | NO | NO | NO | NO | NO | no |  |
| 14 | ATA037 | NO | NO | NO | NO | NO | no |  |
| 15 | ATA038 | SI | DUDA | NO | SI | DUDA | no | Claro, si fue por el que hizo la prueba por ssh no cintaria, no se puede ver eso? |
| 16 | ATA038 | SI | SI | SI | SI | SI | no |  |
| 17 | ATA038 | SI | DUDA | DUDA | SI | DUDA | no |  |
| 18 | ATA038 | SI | SI | SI | SI | SI | sí |  |
| 19 | ATA038 | NO | SI | DUDA | SI | SI | no |  |
| 20 | ATA038 | SI | SI | SI | SI | SI | no |  |
| 21 | ATA038 | SI | SI | SI | SI | SI | no |  |
| 22 | ATA038 | NO | SI | SI | SI | SI | no | El arranque yo creo que forma parte del efecto del ataque no? |
| 23 | ATA038 | SI | DUDA | DUDA | SI | DUDA | no |  |
| 24 | ATA038 | SI | SI | SI | SI | SI | no |  |
| 25 | ATA038 | SI | SI | SI | SI | SI | no |  |
| 26 | ATA041 | SI | NO | NO | NO | NO | no |  |
| 27 | ATA065 | SI | DUDA | DUDA | SI | DUDA | no |  |
| 28 | ATA067 | SI | DUDA | NO | SI | DUDA | no | iba a poner no, pero he leido en la recomendacion que la instruccion dice que abrir sesion no cuenta, porque eso no es un efecto del ataque? he preferido poner no se por desconocimiento |
| 29 | ATA083 | NO | NO | NO | NO | NO | no |  |
| 30 | ATA102 | DUDA | DUDA | NO | NO | NO | no | Hombre, yo creo que el hacker estaria interesado en sacar el disco, por lo que me hace dudar |
