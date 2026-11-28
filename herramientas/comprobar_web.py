#!/usr/bin/env python3
"""Comprueba la carpeta de la web antes de publicarla. Si algo falla, termina con error y no se publica.

Uso: python3 herramientas/comprobar_web.py sitio
"""
import base64, hashlib, pathlib, re, sys, zipfile

DOMINIO = 'gervasgoyanes.com'
EXTENSIONES = {'.html', '.json', '.jpg', '.png', '.webp', '.woff2', '.epub', '.pdf', '.txt'}
SOLO_ESTOS = {'.js': {'sw.js'}, '.xml': {'sitemap.xml'}}   # sw.js: leer sin conexión; sitemap.xml: el mapa para los buscadores (25-11-2026)   # el único código aparte: el que guarda la web para leer sin conexión (25-11-2026)
SIN_EXTENSION = {'CNAME'}
LICENCIAS = re.compile(r'LICENSE|LICENCIA', re.I)          # textos de licencia de las letras: se publican tal cual
ENLACES_PERMITIDOS = ('https://creativecommons.org/', 'https://ko-fi.com/gervasgoyanes', 'http://www.sitemaps.org/schemas/sitemap/0.9', 'https://schema.org')
PROHIBIDO = [
    (r'gmail\.com', 'un correo personal'),
    (r'docs\.google|drive\.google|notion\.(so|site)', 'un enlace a documentos privados'),
    (r'/home/|/tmp/|[A-Z]:\\\\', 'una ruta de un ordenador'),
    (r'(?i)\bborrador\b|duda para|pendiente de carlos|sin resolver', 'una marca de borrador'),
    (r'(ghp_|github_pat_|sk_live_|pk_live_|AKIA[0-9A-Z]{16}|-----BEGIN)', 'algo que parece una clave'),
]

# Nombres de herramientas de trabajo que no deben aparecer, guardados por su huella para no escribirlos aquí.
VETADAS = {'add92b9cde2bdbf3', '5d72436256ada538', '7d3194f79e645c42', '60965168ce762e94', 'c70eca6b0f88f44d', 'c857d09db23e6822', '3ea125d0bff386e6'}

fallos = []
raiz = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'sitio')
if not raiz.is_dir():
    sys.exit(f'No existe la carpeta {raiz}.')

def huella(js):
    return "'sha256-" + base64.b64encode(hashlib.sha256(js.encode('utf-8')).digest()).decode() + "'"

def revisar_texto(nombre, texto):
    if any(hashlib.sha256(w.encode()).hexdigest()[:16] in VETADAS for w in set(re.findall(r'[a-z]+', texto.lower()))):
        fallos.append(f'{nombre}: lleva el nombre de una herramienta de trabajo.')
    for patron, que in PROHIBIDO:
        if re.search(patron, texto):
            fallos.append(f'{nombre}: lleva {que}.')
    for url in re.findall(r'https?://[^\s"\'<>)\\]+', texto):
        if DOMINIO in url or url.startswith(ENLACES_PERMITIDOS):
            continue
        if url.startswith(('http://www.w3.org/', 'http://www.idpf.org/', 'http://purl.org/', 'http://www.daisy.org/', 'http://ns.adobe.com/')):
            continue                                       # espacios de nombres de XML, no enlaces
        fallos.append(f'{nombre}: enlace de fuera no previsto: {url}')

for f in sorted(raiz.rglob('*')):
    if f.is_dir():
        continue
    nombre = str(f.relative_to(raiz))
    permitido = f.suffix.lower() in EXTENSIONES or f.name in SIN_EXTENSION or f.name in SOLO_ESTOS.get(f.suffix.lower(), ())
    if f.name.startswith('.') or not permitido:
        fallos.append(f'{nombre}: tipo de archivo no previsto.')
        continue
    if f.suffix == '.txt' and LICENCIAS.search(f.name):
        continue
    if f.suffix in ('.html', '.json', '.txt', '.js', '.xml') or f.name == 'CNAME':
        revisar_texto(nombre, f.read_text(encoding='utf-8'))
    if f.suffix == '.html':
        html = f.read_text(encoding='utf-8')
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
        if not csp:
            fallos.append(f'{nombre}: no lleva la política de seguridad (Content-Security-Policy).')
        else:
            politica = csp.group(1)
            script_src = (re.search(r'script-src ([^;]+)', politica) or [None, ''])[1]
            if 'unsafe' in script_src or not script_src:
                fallos.append(f'{nombre}: la política deja ejecutar código no previsto.')
            for js in re.findall(r'<script>(.*?)</script>', html, flags=re.S):
                if huella(js) not in script_src:
                    fallos.append(f'{nombre}: un script no coincide con su huella en la política.')
            for directiva in ("default-src 'none'", "base-uri 'none'", "form-action 'none'"):
                if directiva not in politica:
                    fallos.append(f'{nombre}: falta «{directiva}» en la política.')
        if 'name="referrer" content="no-referrer"' not in html:
            fallos.append(f'{nombre}: falta la política de referencias (no-referrer).')
        if re.search(r'<script[^>]+src=|<link[^>]+href="https?:(?!//gervasgoyanes\.com/)|<iframe|<object|<embed', html):
            fallos.append(f'{nombre}: carga recursos de fuera o incrusta otras páginas.')
        if re.search(r'\son[a-z]+\s*=\s*["\']', html):
            fallos.append(f'{nombre}: lleva código dentro de atributos (onclick, oninput…).')
        if re.search(r'<!--|/\*', html):
            fallos.append(f'{nombre}: lleva comentarios en el código fuente.')
    if f.suffix in ('.jpg', '.png', '.webp'):
        from PIL import Image
        if Image.open(f).getexif():
            fallos.append(f'{nombre}: lleva datos ocultos (EXIF: cámara, fecha o lugar).')
    if f.suffix == '.pdf':
        from pypdf import PdfReader
        meta = {k: str(v) for k, v in (PdfReader(f).metadata or {}).items()}
        if any(re.search(r'Chrome|Skia|Mozilla|/home|/tmp', v) for v in meta.values()):
            fallos.append(f'{nombre}: sus datos internos llevan el nombre de una herramienta o una ruta.')
    if f.suffix == '.epub':
        with zipfile.ZipFile(f) as z:
            for parte in z.namelist():
                if parte.endswith(('.xhtml', '.html', '.opf', '.ncx', '.css')):
                    revisar_texto(f'{nombre}:{parte}', z.read(parte).decode('utf-8', 'replace'))

if fallos:
    print(f'NO SE PUEDE PUBLICAR: {len(fallos)} problema(s).')
    for x in fallos:
        print(' -', x)
    sys.exit(1)
print('Comprobación superada.')
