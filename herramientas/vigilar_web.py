#!/usr/bin/env python3
"""Vigila la web publicada. Si algo no está como debe, termina con error y llega un aviso.

Comprueba que cada archivo publicado es idéntico al aprobado (el de la carpeta), que la web solo se sirve por HTTPS,
que el certificado y el dominio no están a punto de caducar y que los registros de seguridad del dominio siguen en su sitio.

Uso: python3 herramientas/vigilar_web.py sitio
"""
import datetime, hashlib, json, pathlib, socket, ssl, sys, urllib.request

DOMINIO = 'gervasgoyanes.com'
DIAS_CERTIFICADO = 14
DIAS_DOMINIO = 60
fallos = []
raiz = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'sitio')

def bajar(url):
    pet = urllib.request.Request(url, headers={'User-Agent': 'vigilancia-biblioteca', 'Cache-Control': 'no-cache'})
    with urllib.request.urlopen(pet, timeout=30) as r:
        return r.geturl(), r.read()

# 1. Lo publicado es lo aprobado, archivo por archivo.
for f in sorted(raiz.rglob('*')):
    if f.is_dir() or f.name == 'CNAME':
        continue
    ruta = str(f.relative_to(raiz)).replace('index.html', '')
    url = f'https://{DOMINIO}/{ruta}'
    try:
        _, contenido = bajar(url)
        if hashlib.sha256(contenido).hexdigest() != hashlib.sha256(f.read_bytes()).hexdigest():
            fallos.append(f'{url}: lo publicado no coincide con lo aprobado.')
    except Exception as e:
        fallos.append(f'{url}: no se puede descargar ({e}).')

# 2. Solo HTTPS: la dirección con http:// tiene que acabar en https://.
try:
    final, _ = bajar(f'http://{DOMINIO}/biblioteca/')
    if not final.startswith('https://'):
        fallos.append('La web se sirve sin HTTPS.')
except Exception as e:
    fallos.append(f'No se puede comprobar la redirección a HTTPS ({e}).')

# 3. Certificado.
try:
    ctx = ssl.create_default_context()
    with socket.create_connection((DOMINIO, 443), timeout=30) as s, ctx.wrap_socket(s, server_hostname=DOMINIO) as t:
        caduca = datetime.datetime.strptime(t.getpeercert()['notAfter'], '%b %d %H:%M:%S %Y %Z')
    if (caduca - datetime.datetime.utcnow()).days < DIAS_CERTIFICADO:
        fallos.append(f'El certificado caduca el {caduca:%d-%m-%Y}.')
except Exception as e:
    fallos.append(f'Certificado no válido o inaccesible ({e}).')

# 4. Registros del dominio (consulta por DNS sobre HTTPS).
def dns(nombre, tipo):
    _, r = bajar(f'https://dns.google/resolve?name={nombre}&type={tipo}&do=1')
    return json.loads(r)

try:
    a = dns(DOMINIO, 'A')
    if not a.get('AD'):
        fallos.append('El dominio no tiene DNSSEC activo (las respuestas no van firmadas).')
    caa = ' '.join(x['data'] for x in dns(DOMINIO, 'CAA').get('Answer', []))
    if 'letsencrypt.org' not in caa:
        fallos.append('Falta el registro CAA que limita los certificados a Let\'s Encrypt.')
    txt = ' '.join(x['data'] for x in dns(DOMINIO, 'TXT').get('Answer', []))
    if 'v=spf1' not in txt:
        fallos.append('Falta el registro SPF del correo.')
    dmarc = ' '.join(x['data'] for x in dns('_dmarc.' + DOMINIO, 'TXT').get('Answer', []))
    if 'v=DMARC1' not in dmarc or 'p=none' in dmarc:
        fallos.append('Falta el registro DMARC del correo o no protege (p=none).')
except Exception as e:
    fallos.append(f'No se pueden consultar los registros del dominio ({e}).')

# 5. Caducidad del dominio.
try:
    _, r = bajar(f'https://rdap.verisign.com/com/v1/domain/{DOMINIO}')
    fin = next(e['eventDate'] for e in json.loads(r)['events'] if e['eventAction'] == 'expiration')
    caduca = datetime.datetime.fromisoformat(fin.replace('Z', '+00:00')).replace(tzinfo=None)
    if (caduca - datetime.datetime.utcnow()).days < DIAS_DOMINIO:
        fallos.append(f'El dominio caduca el {caduca:%d-%m-%Y}: hay que renovarlo.')
except Exception as e:
    fallos.append(f'No se puede consultar la caducidad del dominio ({e}).')

if fallos:
    print(f'AVISO: {len(fallos)} problema(s) en la web publicada.')
    for x in fallos:
        print(' -', x)
    sys.exit(1)
print('Todo en orden.')
