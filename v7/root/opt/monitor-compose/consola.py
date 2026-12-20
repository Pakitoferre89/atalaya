#!/usr/bin/python3
import os,subprocess as sp,time,sys,ipaddress,json,getpass,re,tempfile
from pathlib import Path
os.chdir('/opt/monitor-compose')
if os.geteuid() or not sys.stdin.isatty():sys.exit('Usa la consola de root.')
def run(*a):sp.run(a,check=True)
def yes(q):return input(q+' [s/N] ').strip().lower() in ('s','si','sí')
def save(path,d):
 with tempfile.NamedTemporaryFile(dir=path.parent,delete=False,mode='w') as t:
  json.dump(d,t)
  os.fchown(t.fileno(),0,10001)
  os.fchmod(t.fileno(),0o640)
 os.replace(t.name,path)
def field(q,regex,hide=False):
 while True:
  v=(getpass.getpass if hide else input)(q+' > ').strip()
  if re.fullmatch(regex,v):return v
  print('Formato incorrecto. Inténtalo otra vez.')
def networks(key,text):
 while True:
  value=input(text+' · CIDR separados por espacios, Enter conserva > ').split()
  if not value:return
  try:
   nets=[ipaddress.IPv4Network(x) for x in value]
   if not all(any(n.subnet_of(ipaddress.IPv4Network(k)) for k in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')) for n in nets):raise ValueError
  except ValueError:
   print('Usa direcciones de red privadas con prefijo.');continue
  if yes('Sustituir la lista de '+key+' por '+', '.join(value)+'?'):
   run('python3','network.py',key,*value)
   if key=='wireguard':
    for flags in [('-t',),('-s','reload')]:run('docker','compose','exec','-T','front','nginx',*flags)
  return
import fcntl,hashlib,shlex,base64,socket,ssl,urllib.request
import avisos
lock=open('/run/monitoring-guia.lock','w')
try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:sys.exit('Asistente activo en otra consola.')
os.umask(0o077)
def capture(*args):return sp.check_output(args,text=True).strip()
def collector(script):
 sp.run(['docker','compose','exec','-T','collector','python','-'],input=script,text=True,check=True)
def check(name):
 collector("""import urllib.request,ssl,json
c=json.load(open('/etc/infra/%s.json'))
r=urllib.request.Request(c['url'],headers={'Authorization':c['authorization']})
with urllib.request.urlopen(r,context=ssl.create_default_context(cafile=c.get('ca')),timeout=10) as f:
 d=json.load(f)
 if not ('items' in d or d.get('data')):raise ValueError('Respuesta inesperada')
 print('Conexión TLS y acceso de lectura verificados')
"""%name)
def nodal():
 print('En la Shell del nodo Proxmox pega esta línea. Extrae y verifica el auxiliar de la plantilla original.\nElige 1 para la API, 2 para añadir NPM u otros CT y 0 para salir.')
 storage=input('Almacenamiento de CT Templates [local] > ').strip() or 'local'
 if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*',storage):raise ValueError('Almacenamiento inválido')
 sha=hashlib.sha256(Path('nodo.py').read_bytes()).hexdigest()
 print(f"""(set -eo pipefail; f=$(mktemp); trap 'rm -f "$f"' EXIT; tar --zstd -xOf "$(pvesm path {storage}:vztmpl/debian-grafana_7.0_amd64.tar.zst)" ./opt/monitor-compose/nodo.py >"$f"; echo "{sha}  $f" | sha256sum -c - && install -m700 "$f" /root/monitoring-nodo && python3 /root/monitoring-nodo)""")
 print('Si ya hay un agente en otro Monitoring, usa la opción 8 con una copia de seguridad previa.')
 print('En adelante usa python3 /root/monitoring-nodo en el nodo.')
 input('Vuelve aquí y pulsa Enter cuando hayas terminado > ')
def external():
 print('Gestiona registros desde Monitoring. El servidor externo debe alcanzar el puerto 9443 y admitir Debian o Ubuntu con systemd.')
 run('python3','registro.py','lista')
 op=input('alta / actualizar / rotar / confirmar / revocar / Enter para volver > ').strip()
 if not op:return False
 if op not in ('alta','actualizar','rotar','confirmar','revocar'):raise ValueError('Opción incorrecta')
 name=field('Alias corto del equipo externo',r'[a-z0-9-]{1,30}')
 ident='ext-'+name
 args=[field('IP privada del agente',r'[0-9.]+')] if op=='alta' else []
 if op=='revocar' and not yes('Revocar la clave y retirar sus datos actuales?'):return False
 run('python3','registro.py',op,ident,*args)
 if op in ('alta','actualizar','rotar'):
  server=field('Usuario e IP o nombre SSH de destino, ejemplo admin@equipo',r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*')
  src=Path('/root/monitoring-'+ident+'.tgz')
  print('Se copia el paquete privado mediante SCP. Verifica la huella SSH del destino.')
  run('scp',str(src),server+':'+src.name)
  print(f'En el equipo externo ejecuta una línea desde tu directorio personal\n( set -e; umask 077; d=$(mktemp -d); tar xzf {src.name} -C "$d"; sudo bash "$d/agent.sh" {ident}; rm -rf -- "$d"; rm -f {src.name} )')
  src.unlink()
  input('Cuando termine pulsa Enter para validar > ')
  if op=='rotar':run('python3','registro.py','confirmar',ident)
  report(ident)
 print('Para retirar el servicio en el servidor usa sudo bash /opt/infra/retirar.sh '+ident)
 return True
def report(n):
 f=Path('runtime/inventory/'+n+'.report')
 if not f.exists() or time.time()-json.loads(f.read_text())[0]>180:raise ValueError('Informe ausente o antiguo. Comprueba TCP 9443 y el agente.')
def step(i):
 c=json.loads(guard.read_text()) if guard.exists() else {}
 if i==0:
  run('ip','-br','addr');run('ip','route');run('df','-h','/');run('free','-h')
  print('CPU disponibles',len(os.sched_getaffinity(0)))
  if not Path('runtime/installed').exists():print('El servicio inicial se ejecuta en paralelo. Si faltan herramientas, entra en el paso 2 y vuelve al 1.')
  for name in ('deb.debian.org','registry-1.docker.io'):
   with socket.create_connection((name,443),timeout=7):print(name,'TCP 443 OK')
 elif i==1:
  print('Docker y Compose se instalan al arrancar. Se reintenta automáticamente ante fallos.')
  for j in range(270):
   if Path('runtime/installed').exists():break
   if j%6==0:sp.run(['journalctl','-u','grafana-inicial','-n','3','--no-pager'])
   time.sleep(10)
  else:raise ValueError('Comprueba grafana-estado y reintenta.')
  run('docker','info','--format','Docker {{.ServerVersion}}')
  run('docker','compose','ps')
 elif i==2:
  print('Grafana · https://'+Path('.env').read_text().split('BIND_IP=')[1].splitlines()[0])
  print('OPNsense · LAN y WireGuard → Monitoring TCP 443 · agentes → Monitoring TCP 9443 · Monitoring → PVE TCP 8006 y destinos de sondas. Sin exposición WAN.')
  run('openssl','x509','-in','runtime/tls/monitor.crt','-noout','-fingerprint','-sha256')
  if yes('Mostrar clave inicial de admin en esta consola privada?'):print(Path('runtime/admin').read_text().strip(),'· Cámbiala al entrar.')
  networks('origins','Redes de servidores de origen')
  networks('wireguard','Redes adicionales de administración autorizadas, incluidas VLAN y WireGuard')
 elif i==3:
  if not Path('runtime/collector/pve.json').exists():nodal()
  check('pve')
 elif i==4:
  if not Path('runtime/inventory/npm.report').exists():nodal()
  report('npm')
  collector("""import urllib.request
s=urllib.request.urlopen('http://collector:9280/metrics',timeout=6).read()
if b'infra_nginx_activas' not in s:raise SystemExit('Sin métricas stub_status')
print('Estado Nginx verificado. Comprueba una visita al origen en el dashboard 05.')
""")
 elif i==5:
  run('python3','registro.py','lista')
  if not Path('/etc/infra/key').exists() and yes('Añadir también este CT como agente local de recursos y Docker?'):
   bind=Path('.env').read_text().split('BIND_IP=')[1].splitlines()[0]
   run('python3','registro.py','alta' if not Path('runtime/collector/keys/local.key').exists() else 'actualizar','local',bind)
   with tempfile.TemporaryDirectory() as td:
    run('tar','xzf','/root/monitoring-local.tgz','-C',td)
    run('bash',td+'/agent.sh','local')
   Path('/root/monitoring-local.tgz').unlink()
   report('local')
  if yes('Mostrar el auxiliar del nodo para altas, actualización o retirada?'):nodal()
  run('python3','registro.py','lista')
 elif i==6:return external()
 elif i==7:
  print('Cloudflare · Mi perfil → Tokens API. Habilita Zone Analytics Read únicamente para las zonas seleccionadas. El ID de zona aparece en la vista general de cada dominio.')
  if c.get('cf') and not yes('Sustituir credenciales de Cloudflare?'):return True
  zones=field('Zone ID separados por comas',r'[a-fA-F0-9]{32}(,[a-fA-F0-9]{32})*')
  cf=dict(zones=zones.split(','),token=field('Token oculto',r'\S+',True))
  sys.path.insert(0,'guard-v4')
  import guard as sec
  orig=sec.push
  try:
   sec.push=lambda job,rows:print('Eventos en la muestra',len(rows))
   result=sec.cloud(cf,{},int(time.time()))
   if result!='OK' and not yes('Muestra parcial o error GraphQL. Guardar de todos modos?'):return False
  finally:sec.push=orig
  c['cf']=cf;save(guard,c)
 elif i==8:
  print('OPNsense · Crea una clave API de solo lectura para gateways. Usa HTTPS con nombre válido. Si tu CA es propia, coloca su certificado público en runtime/collector y usa /etc/infra/archivo.pem.')
  f=Path('runtime/collector/opnsense.json')
  old=json.loads(f.read_text()) if f.exists() else None
  try:
   if not old or yes('Cambiar la configuración de OPNsense?'):run('python3','configure.py','opnsense')
   check('opnsense')
  except BaseException:
   if old:save(f,old)
   else:f.unlink(missing_ok=True)
   raise
 elif i==9:return avisos.configure(save,guard,c)
 elif i==10:
  run('bash','verify.sh');run('systemctl','is-active','infra-guard.timer')
  run('python3','registro.py','lista')
  for name in ('pve','opnsense'):
   if Path('runtime/collector/'+name+'.json').exists():check(name)
  collector("""import urllib.request,json
for url in ['http://prometheus:9090/api/v1/query?query=up','http://loki:3100/loki/api/v1/labels']:
 if json.load(urllib.request.urlopen(url,timeout=10))['status']!='success':raise SystemExit('Error de consulta')
 print(url,'OK')
""")
 return True
if __name__=='__main__':
 guard=Path('runtime/collector/guard.json')
 state=Path('/var/lib/monitoring-setup.json')
 names=['Red, DNS y recursos','Docker y servicios','Acceso, VLAN y sondas','Proxmox · API de lectura','Nginx Proxy Manager','Agentes LXC','Servidores externos','Cloudflare · WAF','OPNsense · gateways','Telegram · alertas','Verificación general']
 statuses=json.loads(state.read_text()) if state.exists() else {}
 def persist():
  tmp=state.with_suffix('.tmp');tmp.write_text(json.dumps(statuses));tmp.replace(state)
 def nextstep():return next((i for i in range(len(names)) if statuses.get(str(i)) not in ('OK','Omitido')),10)
 pos=nextstep()
 try:
  while True:
   print('\n  MONITORING   /   07                              '+str(sum(v=='OK' for v in statuses.values()))+' de 11 verificados')
   print('  '+'─'*58)
   for i,n in enumerate(names):print(f'  {">" if pos==i else " "} {i+1:02}   {n:36} {statuses.get(str(i),"Pendiente")}')
   op=input('\n  Enter ejecutar · número elegir · v volver · o omitir · q guardar y salir > ').strip().lower()
   if op=='q':break
   if op=='v':pos=max(0,pos-1);continue
   if op.isdigit() and 1<=int(op)<=11:pos=int(op)-1;continue
   if op=='o' and 3<=pos<=9:statuses[str(pos)]='Omitido';persist();pos=nextstep();continue
   if op:continue
   if pos>1 and not Path('runtime/installed').exists():pos=1;continue
   try:
    if not step(pos):continue
    statuses[str(pos)]='OK';persist()
    if pos==10 and all(statuses.get(str(j)) in ('OK','Omitido') for j in range(11)):
     Path('runtime/guia-local-ok').touch();print('Configuración completada · ejecuta monitoring para volver al menú.');break
    pos=nextstep()
   except Exception as e:
    statuses[str(pos)]='Reintentar';persist()
    print('Paso incompleto ·',type(e).__name__,str(e) if isinstance(e,ValueError) and pos!=9 else 'Revisa la conexión y los permisos. Puedes volver a intentarlo.')
 except (EOFError,KeyboardInterrupt):print('Progreso guardado. Vuelve con monitoring.')
