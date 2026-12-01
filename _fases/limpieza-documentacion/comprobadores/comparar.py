"""Foto de huellas de ahora y comparacion con la foto de antes. Solo lee el repo.
Ejecutar en la raiz del repo:  python comparar.py <foto_antes.tsv> <foto_despues.tsv>"""
import subprocess, sys, hashlib

antes_f, despues_f = sys.argv[1], sys.argv[2]


def ls(*args):
    r = subprocess.run(['git', '-c', 'core.quotepath=off', 'ls-files', '-z', *args], capture_output=True, check=True)
    return [p for p in r.stdout.decode('utf-8').split('\0') if p]


def interesa(p):
    return not (p.startswith(('_recursos/', 'Soporte/Ataques/atomic-red-team/', '.pytest_cache/'))
                or '__pycache__' in p or '.pytest_cache' in p)


ahora = {}
for p in set(ls()) | set(ls('--others', '--exclude-standard')) | {p for p in ls('--others', '--ignored', '--exclude-standard') if interesa(p)}:
    try:
        ahora[p] = hashlib.sha256(open(p, 'rb').read()).hexdigest()
    except FileNotFoundError:
        continue
    except OSError:
        ahora[p] = 'NO_LEIBLE'
with open(despues_f, 'w', encoding='utf-8', newline='\n') as fh:
    for p in sorted(ahora):
        fh.write(f'{ahora[p]}\t{p}\n')

antes = {}
for l in open(antes_f, encoding='utf-8'):
    _, h, p = l.rstrip('\n').split('\t')
    antes[p] = h

nuevos = sorted(set(ahora) - set(antes))
borrados = sorted(set(antes) - set(ahora))
cambiados = sorted(p for p in set(antes) & set(ahora) if antes[p] != ahora[p])
iguales = len(set(antes) & set(ahora)) - len(cambiados)

# movidos: una ruta que desaparece y otra nueva con el mismo contenido
movidos, libres = [], list(nuevos)
for p in borrados[:]:
    cand = [q for q in libres if ahora[q] == antes[p]]
    if cand:
        movidos.append((p, cand[0])); libres.remove(cand[0]); borrados.remove(p)

print(f'antes {len(antes)} ficheros, ahora {len(ahora)}; sin cambios en su sitio: {iguales}')
print(f'\nMOVIDOS con contenido identico ({len(movidos)}):')
for a, b in movidos:
    print(f'   {a}  ->  {b}')
print(f'\nCAMBIADOS en su sitio ({len(cambiados)}):', *cambiados, sep='\n   ')
print(f'\nNUEVOS ({len(libres)}):', *libres, sep='\n   ')
print(f'\nDESAPARECIDOS sin copia identica ({len(borrados)}):', *borrados, sep='\n   ')
