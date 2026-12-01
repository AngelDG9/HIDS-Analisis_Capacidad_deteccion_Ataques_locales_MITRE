"""Comprueba enlaces, rutas citadas y tamano de los documentos nuevos. Solo lee. Ejecutar en la raiz del repo."""
import re, os

NUEVOS = ['CLAUDE.md', 'README.md', 'ESTADO.md', 'docs/proyecto.md', 'docs/datos.md', 'docs/normas-y-trampas.md',
          '_fases/INDICE.md', 'Hojas/LEEME.md', '_archivo/LEEME.md']


def anclas(p):
    out = set()
    for l in open(p, encoding='utf-8'):
        m = re.match(r'#{1,6}\s+(.*)', l)
        if m:
            t = re.sub(r'[^\w\- ]', '', m.group(1).strip().lower().replace('`', ''))
            out.add(t.replace(' ', '-'))
    return out


fallos = total = 0
for f in NUEVOS:
    t = open(f, encoding='utf-8').read()
    base = os.path.dirname(f)
    for u in re.findall(r'\]\(([^)]+)\)', t):
        if u.startswith('http'):
            continue
        total += 1
        ruta, _, anc = u.partition('#')
        dest = os.path.normpath(os.path.join(base, ruta)) if ruta else f
        if not os.path.exists(dest):
            print('ENLACE ROTO', f, u); fallos += 1
        elif anc and anc not in anclas(dest):
            print('ANCLA ROTA', f, u); fallos += 1
print(f'enlaces internos: {total}, con fallo: {fallos}')

print('--- rutas citadas que no aparecen en el repo (revisar a mano)')
nombres = set()
for r, ds, fs in os.walk('.'):
    ds[:] = [d for d in ds if d not in ('.git', '_recursos', 'atomic-red-team')]
    nombres.update(fs)
    nombres.update(ds)
for f in NUEVOS:
    for s in re.findall(r'`([^`]+)`', open(f, encoding='utf-8').read()):
        if not re.search(r'\.(md|csv|py|json|txt|xlsx|ps1|sha256)$', s) or re.search(r'[<>*{}|]|\.\.\.', s) or ' ' in s or ':' in s:
            continue
        c = s.replace('\\', '/')
        if os.path.exists(c) or os.path.exists(os.path.join(os.path.dirname(f), c)) or os.path.basename(c) in nombres:
            continue
        print('  ', f, '->', s)
a = len(open('CLAUDE.md', encoding='utf-8').read().splitlines())
b = len(open('ESTADO.md', encoding='utf-8').read().splitlines())
print(f'tamano: CLAUDE.md {a} + ESTADO.md {b} = {a+b} lineas (maximo 150)')
