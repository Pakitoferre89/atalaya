"""Crea la app de Android de Atalaya: una sola para todo el mundo, sin ninguna dirección dentro.

    python android/hacer_apk.py CARPETA-PRIVADA

Deja en la carpeta privada el APK, su suma SHA-256 y, la primera vez, la clave que lo firma. Guarda esa clave: sin ella,
una versión nueva no se instala encima de la anterior. Nunca debe publicarse.
Solo usa las herramientas oficiales de Android y ZXing (las baja y comprueba su suma) y un JDK 17 o posterior.
"""
import argparse
import hashlib
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

AQUI = Path(__file__).resolve().parent
ORIGEN = 'https://dl.google.com/android/repository/'
PIEZAS = {'platform-36_r02.zip': '2c1a80dd4d9f7d0e6dd336ec603d9b5c55a6f576'}
PIEZAS.update({'build-tools_r36.1_windows.zip': '95f048ae758dad90617975fe3f787f038b03338c'} if os.name == 'nt' else {})
ZXING = ('https://repo1.maven.org/maven2/com/google/zxing/core/3.6.0/core-3.6.0.jar',
         '79f35eddfe9d72b3a0c84324a712d6fd4c14263e34cff15cb2ab1f3fad6e5392')
MINIMO, DESTINO = 26, 36
PAQUETE = 'casa.atalaya.app'


def java(orden):
    casa = os.environ.get('JAVA_HOME')
    sitios = ([Path(casa)] if casa else []) + sorted(Path('C:/Program Files/Java').glob('jdk*'), reverse=True)
    for sitio in sitios:
        for nombre in (orden, orden + '.exe'):
            if (sitio / 'bin' / nombre).is_file():
                return str(sitio / 'bin' / nombre)
    return shutil.which(orden) or sys.exit(f'Falta {orden}: instala un JDK 17 o posterior.')


def version():
    """La de Atalaya, y su número para Android: 1.2.3 es 10203."""
    nombre = (AQUI.parent / 'VERSION').read_text(encoding='ascii').strip()
    if not re.fullmatch(r'\d{1,3}\.\d{1,2}\.\d{1,2}', nombre):
        sys.exit('VERSION tiene que ser como 1.2.3.')
    uno, dos, tres = map(int, nombre.split('.'))
    return nombre, uno * 10000 + dos * 100 + tres


def herramientas(carpeta):
    """Las piezas de Google, ya comprobadas. Lo que falte se descarga."""
    if os.name != 'nt':
        sys.exit('De momento solo está preparado para Windows.')
    carpeta.mkdir(parents=True, exist_ok=True)
    for nombre, suma in PIEZAS.items():
        zip_, listo = carpeta / nombre, carpeta / nombre[:-4]
        if listo.is_dir():
            continue
        if not zip_.is_file():
            print('Descargando', nombre, flush=True)
            urllib.request.urlretrieve(ORIGEN + nombre, zip_)
        if hashlib.sha1(zip_.read_bytes()).hexdigest() != suma:
            sys.exit(f'{nombre} no es el que publica Google: no lo uso.')
        with zipfile.ZipFile(zip_) as z:
            z.extractall(listo.with_suffix('.tmp'))
        listo.with_suffix('.tmp').rename(listo)
    qr = carpeta / ZXING[0].rsplit('/', 1)[1]
    if not qr.is_file():
        print('Descargando', qr.name, flush=True)
        urllib.request.urlretrieve(ZXING[0], qr)
    if hashlib.sha256(qr.read_bytes()).hexdigest() != ZXING[1]:
        sys.exit(f'{qr.name} no es el que publica ZXing: no lo uso.')
    return next(carpeta.glob('platform-*/**/android.jar')), next(carpeta.glob('build-tools_*/**/aapt2.exe')).parent, qr


def clave(privada):
    """La clave que firma la app. Se crea una vez y no se enseña."""
    almacen, palabra = privada / 'firma.p12', privada / 'firma.txt'
    if almacen.exists() != palabra.exists():
        sys.exit(f'En {privada} solo está una de las dos partes de la clave (firma.p12 y firma.txt).')
    if not almacen.exists():
        palabra.write_text(secrets.token_urlsafe(32), encoding='ascii')
        subprocess.run([java('keytool'), '-genkeypair', '-keystore', almacen, '-storetype', 'PKCS12', '-storepass:file', palabra, '-alias', 'atalaya',
                        '-keyalg', 'RSA', '-keysize', '3072', '-validity', '10950', '-dname', 'CN=Atalaya'], check=True, capture_output=True)
    return almacen, palabra


def hacer(privada, sdk):
    android, bin_, qr = herramientas(sdk)
    privada.mkdir(parents=True, exist_ok=True)
    almacen, palabra = clave(privada)
    nombre, numero = version()
    (privada / 'publicar').mkdir(exist_ok=True)
    destino = privada / 'publicar/Atalaya.apk'       # siempre el mismo nombre: así el enlace de descarga no cambia

    def orden(*partes):
        r = subprocess.run([str(x) for x in partes], capture_output=True, text=True, encoding='utf-8', errors='replace')
        if r.returncode:
            sys.exit((r.stdout + r.stderr)[-3000:])
        return r.stdout

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        for d in ('clases', 'dex'):
            (t / d).mkdir()
        shutil.copytree(AQUI / 'licencias', t / 'assets/licencias')
        orden(bin_ / 'aapt2.exe', 'compile', '--dir', AQUI / 'res', '-o', t / 'res.zip')
        orden(bin_ / 'aapt2.exe', 'link', '-I', android, '--manifest', AQUI / 'AndroidManifest.xml', '--java', t, '-A', t / 'assets', '-o', t / 'base.apk',
              '--min-sdk-version', MINIMO, '--target-sdk-version', DESTINO, '--version-code', numero, '--version-name', nombre,
              '--rename-manifest-package', PAQUETE, t / 'res.zip')
        orden(java('javac'), '--release', '11', '-Xlint:-options', '-encoding', 'UTF-8', '-classpath', f'{android}{os.pathsep}{qr}', '-d', t / 'clases',
              t / 'casa/atalaya/R.java', *(AQUI / 'fuente').glob('*.java'))
        (t / 'reglas.pro').write_text('-keep class casa.atalaya.Atalaya, casa.atalaya.Vincular, casa.atalaya.Escaner { <init>(); }\n'
                                      '-dontobfuscate\n-dontwarn\n', encoding='ascii')
        # R8 deja fuera lo que no se usa de ZXing: es casi todo.
        orden(java('java'), '-cp', bin_ / 'lib/d8.jar', 'com.android.tools.r8.R8', '--release', '--min-api', MINIMO, '--lib', android,
              '--pg-conf', t / 'reglas.pro', '--output', t / 'dex', qr, *(t / 'clases').rglob('*.class'))
        with zipfile.ZipFile(t / 'base.apk', 'a', zipfile.ZIP_DEFLATED) as z:
            z.write(t / 'dex/classes.dex', 'classes.dex')
        orden(bin_ / 'zipalign.exe', '-f', '4', t / 'base.apk', t / 'listo.apk')
        orden(java('java'), '-jar', bin_ / 'lib/apksigner.jar', 'sign', '--ks', almacen, '--ks-pass', f'file:{palabra}', '--ks-key-alias', 'atalaya',
              '--v4-signing-enabled', 'false', '--out', t / 'firmado.apk', t / 'listo.apk')
        print(orden(java('java'), '-jar', bin_ / 'lib/apksigner.jar', 'verify', '--print-certs', t / 'firmado.apk').strip())
        shutil.copyfile(t / 'firmado.apk', destino)
    suma = hashlib.sha256(destino.read_bytes()).hexdigest()
    destino.with_suffix('.apk.sha256').write_text(f'{suma}  {destino.name}\n', encoding='ascii', newline='\n')
    print(f'Hecho: {destino} ({destino.stat().st_size // 1024} KB)\nSHA-256: {suma}')
    return destino


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('privada', type=Path)
    p.add_argument('--sdk', type=Path, default=Path(tempfile.gettempdir()) / 'atalaya-android')
    a = p.parse_args()
    hacer(a.privada.resolve(), a.sdk.resolve())
