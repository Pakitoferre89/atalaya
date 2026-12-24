"""Pruebas de la app de Android. Ejecutar: python -B android/test_apk.py"""
import re
import sys
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import hacer_apk

sys.path[:0] = [str(Path(__file__).resolve().parent.parent)]
from bot import vinculo

AQUI = Path(__file__).parent
CASA = 'https://192.0.2.14/'
CLAVE, OTRA = 'A' * 43, 'B' * 42 + 'A'

PRUEBA = '''
import casa.atalaya.Reglas;
class Prueba { public static void main(String[] a) {
  if (a[0].equals("juzgar")) { System.out.println(Reglas.juzgar(a[1].equals("1"), a[2], a[3].equals("1"), a[4], a[5].equals("1"))); return; }
  if (a[0].equals("certificado")) { System.out.println(Reglas.certificado("%s", a[1], a[2].equals("1"), a[3], a[4], a[5].equals("1"))); return; }
  if (a[0].equals("primera")) { System.out.println(Reglas.primera(a[1], a[2], a[3].equals("1"))); return; }
  for (int i = 1; i < a.length; i++) System.out.println(uno(a[0], a[i]));
}
static String uno(String que, String x) {
  switch (que) {
    case "url": return Reglas.destino("%s", x);
    case "eterno": return "" + Reglas.eterno("%s", x);
    case "direccion": return Reglas.direccion(x);
    case "qr": String[] s = Reglas.leer(x); return s == null ? "null" : String.join("|", s);
    case "corto": byte[] b = new byte[32]; for (int i = 0; i < 32; i++) b[i] = (byte) Integer.parseInt(x.substring(2 * i, 2 * i + 2), 16); return Reglas.corto(b) + " " + Reglas.base64(b);
    default: return Reglas.aviso(Integer.parseInt(x))[0];
  }
} }''' % (CASA, CASA, CASA)


class Reglas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        (cls.dir / 'Prueba.java').write_text(PRUEBA, encoding='utf-8')
        subprocess.run([hacer_apk.java('javac'), '-encoding', 'UTF-8', '-d', cls.dir, AQUI / 'fuente/Reglas.java', cls.dir / 'Prueba.java'], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def pide(self, que, *datos):
        out = subprocess.run([hacer_apk.java('java'), '-Dstdout.encoding=UTF-8', '-cp', self.dir, 'Prueba', que, *map(str, datos)], capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(out.stderr, '')
        return out.stdout.split('\n')[:-1]

    def test_solo_tu_grafana_se_abre_dentro(self):
        self.assertEqual(self.pide('url', CASA, CASA + 'd/infra-movil?kiosk', 'https://192.0.2.14:443/login', 'HTTPS://192.0.2.14/x'), ['DENTRO'] * 4)

    def test_lo_demas_sale_al_navegador(self):
        self.assertEqual(self.pide('url', 'https://nvd.nist.gov/vuln/detail/CVE-2026-1', 'http://192.0.2.14/', 'https://192.0.2.14:8443/', 'https://192.0.2.140/',
                                   'https://192.0.2.14@malo.example/', 'https://192.0.2.14.malo.example/', 'https://nvd.nist.gov/x|y'), ['FUERA'] * 7)

    def test_nada_que_no_sea_una_web_se_abre(self):
        self.assertEqual(self.pide('url', 'intent://x#Intent;end', 'file:///data/x', 'javascript:alert(1)', 'content://x', 'tel:112', '', 'no es una url'), ['NADA'] * 7)

    def test_la_conexion_en_directo_tambien_es_de_casa(self):
        """24/12: Grafana abre «wss://» al entrar, y la app decía «Este no parece tu servidor» siéndolo."""
        BIEN, CERTIFICADO, CADUCADO, CALLAR = '1', '-1', '-2', '2'
        directo = 'wss://192.0.2.14/api/live/ws'
        for caso, sale in (((directo, 0, CLAVE, CLAVE, 0), BIEN), ((CASA + 'login', 0, CLAVE, CLAVE, 0), BIEN),
                           ((directo, 0, CLAVE, OTRA, 0), CERTIFICADO), ((CASA, 0, CLAVE, OTRA, 0), CERTIFICADO), ((CASA, 0, CLAVE, '', 0), CERTIFICADO),
                           ((directo, 0, CLAVE, CLAVE, 1), CADUCADO),
                           # lo de otra web no se acepta nunca, ni con la clave buena, pero tampoco tapa la página
                           (('https://malo.example/x.js', 0, CLAVE, CLAVE, 0), CALLAR), (('wss://malo.example/', 0, CLAVE, OTRA, 0), CALLAR),
                           (('wss://192.0.2.14@malo.example/', 0, CLAVE, CLAVE, 0), CALLAR), (('wss://192.0.2.14:8443/', 0, CLAVE, CLAVE, 0), CALLAR)):
            self.assertEqual(self.pide('certificado', *caso), [sale], caso)
        self.assertEqual(self.pide('url', directo), ['NADA'])               # como enlace sigue sin abrirse

    def test_solo_se_guarda_el_programa_de_grafana_que_no_cambia(self):
        self.assertEqual(self.pide('eterno', CASA + 'public/build/grafana.dark.b3a9f0c1d2e4a5b6.css', CASA + 'public/build/npm.react-dom.0123456789abcdef0123.js',
                                   CASA + 'public/build/static/img/logo.0123456789abcdef.svg'), ['true'] * 3)
        self.assertEqual(self.pide('eterno', CASA + 'api/ds/query', CASA + 'public/build/../../api/user.0123456789abcdef.js', CASA + 'public/build/x.0123456789abcdef.js?a=1',
                                   CASA + 'd/infra-movil', 'https://malo.example/public/build/x.0123456789abcdef.js'), ['false'] * 5)

    def test_la_direccion_a_mano(self):
        self.assertEqual(self.pide('direccion', '192.0.2.14', ' https://192.0.2.14/ ', '192.0.2.14:443', 'Atalaya.Ejemplo.org', 'casa:8443'),
                         [CASA, CASA, CASA, 'https://atalaya.ejemplo.org/', 'https://casa:8443/'])
        self.assertEqual(self.pide('direccion', '', 'http://192.0.2.14', '192.0.2.300', '1.2.3', 'https://a@b', 'a b', 'x/y', 'casa:0', 'casa:99999', '-a.es'), ['null'] * 10)

    def test_el_qr_que_hace_el_servidor_lo_entiende_la_app(self):
        huella = bytes(range(200, 232))
        texto = vinculo.link('https://192.0.2.14', 'Atalaya · casa', huella)
        dir_, nombre, clave = self.pide('qr', texto)[0].split('|')
        self.assertEqual((dir_, nombre), (CASA, 'Atalaya · casa'))
        self.assertEqual(self.pide('corto', huella.hex()), [f'{vinculo.code(huella)} {clave}'])
        self.assertEqual(self.pide('qr', vinculo.link('https://casa.example:8443', 'x', None)), ['https://casa.example:8443/|x|'])

    def test_el_codigo_corto_es_el_mismo_en_los_dos_lados(self):
        for huella in (bytes(32), b'\xff' * 32, bytes(range(32)), bytes(range(255, 223, -1))):
            self.assertEqual(self.pide('corto', huella.hex())[0].split()[0], vinculo.code(huella))

    def test_un_qr_manipulado_o_de_otra_cosa_no_vale(self):
        bien = f'atalaya:1?d=192.0.2.14&n=x&k={CLAVE}'
        self.assertEqual(self.pide('qr', bien), [f'{CASA}|x|{CLAVE}'])
        malos = ('https://malo.example/', 'atalaya:2?d=192.0.2.14', 'atalaya:1?n=x', bien[:-1], bien + 'A', bien.replace(CLAVE, 'A' * 42 + 'B'), 'atalaya:1?d=http%3A%2F%2F192.0.2.14',
                 bien + '&orden=reiniciar', 'atalaya:1?d=a%40b&n=x', 'atalaya:1?d=%zz&n=x', 'x' * 700, '')
        self.assertEqual(self.pide('qr', *malos), ['null'] * len(malos))

    def test_quien_vale_como_mi_servidor(self):
        BIEN, CERTIFICADO, CADUCADO, CAMBIO, AJENO = '1', '-1', '-2', '-3', '-4'
        casos = {('0', CLAVE, '0', CLAVE, '0'): BIEN,               # renovado con la misma clave
                 ('0', CLAVE, '0', OTRA, '0'): CERTIFICADO,
                 ('0', CLAVE, '0', CLAVE, '1'): CADUCADO,
                 ('0', CLAVE, '0', OTRA, '1'): CERTIFICADO,
                 ('0', CLAVE, '1', CLAVE, '0'): CAMBIO,             # de propio a público, ni con la misma clave
                 ('1', CLAVE, '1', OTRA, '0'): BIEN,                # renovación pública: suele cambiar la clave
                 ('1', CLAVE, '0', CLAVE, '0'): CAMBIO,
                 ('1', CLAVE, '0', CLAVE, '1'): CADUCADO}
        for caso, sale in casos.items():
            self.assertEqual(self.pide('juzgar', *caso), [sale], caso)
        self.assertEqual([self.pide('primera', *c)[0] for c in ((CLAVE, CLAVE, '0'), (CLAVE, OTRA, '0'), (CLAVE, CLAVE, '1'), ('', OTRA, '0'))], [BIEN, AJENO, CADUCADO, BIEN])

    def test_cada_fallo_dice_lo_que_pasa(self):
        self.assertEqual(self.pide('aviso', 0, -1, -2, -3, -4, 403, 502, 404),
                         ['No llego a tu Atalaya', 'Este no parece tu servidor', 'El certificado ha caducado', 'El certificado es de otro tipo', 'El código no es de este servidor',
                          'Atalaya no te deja entrar desde esta red', 'Atalaya está arrancando', 'Atalaya ha contestado con un error'])


class Paquete(unittest.TestCase):
    def test_pide_lo_justo_y_no_deja_copiar_la_sesion(self):
        m = (AQUI / 'AndroidManifest.xml').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'uses-permission android:name="([^"]+)"', m), ['android.permission.INTERNET', 'android.permission.CAMERA'])
        self.assertIn('android:allowBackup="false"', m)
        self.assertNotIn('debuggable', m)
        self.assertEqual(m.count('android:exported="true"'), 1)             # solo el icono: ninguna otra app abre nada aquí
        self.assertEqual(re.findall(r'<action android:name="([^"]+)"', m), ['android.intent.action.MAIN'])

    def test_un_certificado_propio_solo_sigue_si_es_la_clave_vinculada(self):
        codigo = (AQUI / 'fuente/Atalaya.java').read_text(encoding='utf-8')
        self.assertEqual(codigo.count('.proceed('), 1)
        self.assertIn('if (que == Reglas.BIEN) h.proceed();', codigo)

    def test_la_version_es_la_de_atalaya(self):
        nombre, numero = hacer_apk.version()
        self.assertEqual(nombre, vinculo.version())
        self.assertEqual(numero, sum(int(n) * peso for n, peso in zip(nombre.split('.'), (10000, 100, 1))))

    def test_el_codigo_no_lleva_datos_de_ninguna_red(self):
        for f in AQUI.rglob('*'):
            if f.suffix in ('.java', '.xml', '.py'):
                self.assertNotRegex(f.read_text(encoding='utf-8'), r'\b(192\.168|10\.10)\.\d|MII[A-Za-z0-9+/]{20}', f.name)


if __name__ == '__main__':
    unittest.main()
