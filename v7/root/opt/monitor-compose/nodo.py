#!/usr/bin/env python3
"""Ejecutar en el nodo PVE. Los secretos nunca se pasan por argumentos."""
import base64,gzip,json,sys,os,subprocess as sp,re,ipaddress,socket,ssl,tempfile,shlex,time,shutil
from pathlib import Path
os.umask(0o077)
B='/opt/monitor-compose'
def run(*a,data=None,quiet=False):
 return sp.run(a,input=data,stdout=sp.PIPE if quiet else None,check=True).stdout
def read(*a):return run(*a,quiet=True).decode().strip()
def ct(i,*a):return ('pct','exec',str(i),'--',*a)
def exists(i,path):return sp.run(ct(i,'test','-e',path)).returncode==0
def mon(cmd,data=None):return run(*ct(M,'bash','-ec','cd '+B+'; '+cmd),data=data)
def ask(label,default=''):
 return input(label+(' ['+default+']' if default else '')+' > ').strip() or default
def yes(label):return ask(label+' [s/N]').lower() in ('s','si','sí')
def select(title,default=''):
 while True:
  i=ask(title,default)
  if i in running:return i
  print('Elige el ID de un CT en marcha.')
def ipv4(i):
 rows=json.loads(read(*ct(i,'ip','-j','-4','addr','show')))
 opts=[a['local'] for r in rows if not r['ifname'].startswith(('docker','veth','br-','lo')) for a in r.get('addr_info',[]) if a['scope']=='global']
 return opts[0] if len(opts)==1 else ''
def address(label,value):
 while True:
  try:
   a=ipaddress.IPv4Address(ask(label,value))
   if any(a in ipaddress.ip_network(n) for n in ('10.0.0.0/8','192.168.0.0/16','172.16.0.0/12')):return str(a)
  except ValueError:pass
  print('Indica una IPv4 privada.')
def pve():
 if exists(M,B+'/runtime/collector/pve.json'):
  print('Se conserva la configuración de Proxmox existente.');return
 if not yes('Crear una identidad PVEAuditor de solo lectura y conectar el nodo?'):return
 name=read('hostname','-f').lower()
 route=json.loads(read('ip','-j','route','get',ipv4(M) or address('IP de Monitoring','')))[0]
 ip=address('IP de gestión de Proxmox',route.get('prefsrc',''))
 if not re.fullmatch('[a-z0-9][a-z0-9.-]*',name):sys.exit('Nombre de nodo inválido.')
 ca=Path('/etc/pve/pve-root-ca.pem')
 with socket.create_connection((ip,8006),timeout=7) as sock:
  with ssl.create_default_context(cafile=str(ca)).wrap_socket(sock,server_hostname=name):print('Certificado verificado para',name,ip)
 cfg='compose.override.yaml'
 for f in (cfg,'docker-compose.override.yml','docker-compose.override.yaml','compose.override.yml'):
  if exists(M,B+'/'+f):sys.exit('Se conserva el override existente. Revisa antes de configurar la API nueva.')
 uid='monitor-'+M+'-'+os.urandom(3).hex()+'@pve'
 run('pveum','user','add',uid,'--comment','Grafana CT '+M)
 print('Identidad creada',uid,flush=True)
 stored=False
 try:
  run('pveum','acl','modify','/','--users',uid,'--roles','PVEAuditor','--propagate','1')
  token=json.loads(read('pveum','user','token','add',uid,'monitoring','--privsep','0','--output-format','json'))
  conf=dict(url='https://'+name+':8006/api2/json/cluster/resources',ca='/etc/infra/pve-ca.pem',authorization='PVEAPIToken='+uid+'!monitoring='+token['value'])
  override=dict(services=dict(collector=dict(extra_hosts={name:ip})))
  mon('set -C; cat >compose.override.yaml',json.dumps(override).encode())
  mon('cat >runtime/collector/pve-ca.pem; chmod 644 runtime/collector/pve-ca.pem',ca.read_bytes())
  mon('docker compose config -q; docker compose up -d --no-deps collector')
  mon('umask 077; f=runtime/collector/pve.json; cat >"$f.tmp"; chown 0:10001 "$f.tmp"; chmod 640 "$f.tmp"; mv "$f.tmp" "$f"',json.dumps(conf).encode())
  stored=True
 finally:
  if not stored:
   sp.run(['pveum','user','token','remove',uid,'monitoring'])
   sp.run(['pveum','user','delete',uid])
   print('Alta incompleta. Revisa compose.override.yaml antes de repetir.')
def validate():
 if not exists(M,B+'/runtime/collector/pve.json'):return
 mon('docker compose exec -T collector python -',b"""
import json,ssl,urllib.request
c=json.load(open('/etc/infra/pve.json'))
req=urllib.request.Request(c['url'],headers={'Authorization':c['authorization']})
with urllib.request.urlopen(req,context=ssl.create_default_context(cafile=c.get('ca')),timeout=10) as r:
 data=json.load(r)['data']
 if not data:raise SystemExit('Sin recursos visibles. Comprueba PVEAuditor.')
 print('Proxmox OK. Recursos visibles',len(data))
""")
def available():
 print(read('pct','list'))
 print('Agentes registrados · versión y edad')
 mon('python3 registro.py lista')
def compatible(i):
 return i!=M and sp.run(ct(i,'bash','-ec','test -d /run/systemd/system; . /etc/os-release; [[ $ID = debian || $ID = ubuntu ]]'),stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0
def npm(i):return exists(i,'/data/nginx/proxy_host')
def label(i):
 if exists(i,'/etc/infra/identidad'):
  n=read(*ct(i,'cat','/etc/infra/identidad'))
  if not re.fullmatch('[a-z0-9-]{1,48}',n):raise ValueError('Identidad incorrecta')
  return n
 return 'npm' if npm(i) else 'ct-'+i
def handle(i,op,migrating=False):
 if not compatible(i):raise ValueError('CT incompatible')
 name=label(i)
 if op!='alta' and exists(i,'/etc/infra/key'):
  if read(*ct(i,'sha256sum','/etc/infra/monitor.crt')).split()[0]!=read(*ct(M,'sha256sum',B+'/runtime/tls/monitor.crt')).split()[0]:
   raise ValueError('Agente asociado a otro servidor. Se conserva.')
 if op=='retirar' and not exists(i,'/etc/infra/identidad'):raise ValueError('Actualiza el agente anterior primero')
 if op=='estado':
  run(*ct(i,'systemctl','is-active','infra-report.timer'))
  run(*ct(i,'systemctl','start','infra-report.service'))
  print('Transmisión HTTPS completada');return
 if op=='retirar':
  run(*ct(i,'bash','/opt/infra/retirar.sh',name))
  mon('python3 registro.py revocar '+name);return
 if op=='alta':
  if exists(i,'/etc/infra/key'):raise ValueError('Agente preexistente. Se conserva.')
  if name=='npm':
   run(*ct(i,'nginx','-t'))
   if not migrating and exists(i,'/etc/alloy/config.alloy'):raise ValueError('Alloy preexistente. Se conserva.')
  ip=ipv4(i)
  if not ip or not ipaddress.ip_address(ip).is_private:ip=address('IP privada CT '+i,'')
  if exists(M,B+'/runtime/collector/keys/'+name+'.key'):
   raise ValueError('Identidad ya emitida. Usa actualizar para completar el alta en el mismo CT.')
  mon('python3 registro.py alta '+name+' '+str(ipaddress.IPv4Address(ip)))
 else:mon('python3 registro.py '+op+' '+name)
 src='/root/monitoring-'+name+'.tgz'
 dest=read(*ct(i,'mktemp','-d','/root/agente.XXXXXXXX'))
 if not re.fullmatch('/root/agente[.][a-zA-Z0-9]{8}',dest):raise ValueError('Ruta inesperada')
 try:
  with tempfile.TemporaryDirectory() as tmp:
   run('pct','pull',M,src,tmp+'/kit')
   run('pct','push',i,tmp+'/kit',dest+'/kit','--perms','0600')
  run(*ct(i,'bash','-ec','cd '+dest+'; tar xzf kit; bash agent.sh '+name+'; systemctl start infra-report.service'))
  if op=='rotar':mon('python3 registro.py confirmar '+name)
  mon('test -s runtime/inventory/'+name+'.report')
  if name=='npm':run(*ct(i,'bash','-ec','nginx -t; systemctl is-active infra-npm.timer alloy'))
 finally:
  sp.run(ct(i,'rm','-rf','--',dest))
  sp.run(ct(M,'rm','-f','--',src))
 print('Verificado',name)
def batch(op):
 ids=[i for i in running if compatible(i)]
 if op=='alta':ids=[i for i in ids if not exists(i,'/etc/infra/key')]
 print('Compatibles',', '.join(i+' '+running[i]+' ('+label(i)+')' for i in ids))
 selection=ask('IDs separados por espacios'+(' o todos' if op!='retirar' else ''))
 chosen=ids if selection=='todos' and op!='retirar' else list(dict.fromkeys(selection.split()))
 if not chosen or not set(chosen)<=set(ids):return
 if not yes(op+' en '+', '.join(chosen)+'? Incluye los NPM seleccionados con Alloy y recarga de Nginx cuando corresponda.'):return
 for i in chosen:
  print('CT',i,flush=True)
  try:handle(i,op)
  except (ValueError,sp.CalledProcessError,OSError) as exc:print('Pendiente',i,str(exc)[:160])
def migrate():
 i=select('ID del agente existente')
 if i==M or not compatible(i) or not exists(i,'/etc/infra/key') or not exists(i,'/opt/infra/agent.py'):raise ValueError('Agente no compatible')
 name=label(i)
 if not exists(i,'/etc/systemd/system/infra-report.timer'):raise ValueError('Agente desconocido')
 if name=='npm' and not exists(i,'/etc/systemd/system/alloy.service.d/infra.conf'):raise ValueError('Alloy no administrado')
 if exists(M,B+'/runtime/collector/keys/'+name+'.key'):raise ValueError('El destino ya tiene esta identidad')
 print('Se detendrán los informes al Monitoring anterior. Conserva una copia Proxmox de ambos CT. No se trasladan los históricos.')
 if ask('Escribe MIGRAR '+i+' para confirmar')!='MIGRAR '+i:return
 code="""set -eu
d=$(mktemp -d /root/antes-monitoring.XXXXXXXX)
cd /
files=()
for f in etc/infra opt/infra opt/npm-monitoring etc/systemd/system/infra-{report,updates,npm}.{timer,service} etc/systemd/system/alloy.service.d/infra.conf etc/logrotate.d/infra data/nginx/custom; do
 if [[ -e "$f" ]]; then files+=("$f"); fi
done
tar czf "$d/archivos.tgz" "${files[@]}"
echo "$d"
"""
 dest=read(*ct(i,'bash','-ec',code))
 if not re.fullmatch('/root/antes-monitoring[.][a-zA-Z0-9]{8}',dest):raise ValueError('Ruta incorrecta')
 print('Respaldo privado en CT',i,dest,flush=True)
 services='infra-report.timer infra-updates.timer'+(' infra-npm.timer alloy' if name=='npm' else '')
 try:
  run(*ct(i,'bash','-ec','systemctl stop '+services+' infra-report.service infra-updates.service'+(' infra-npm.service' if name=='npm' else '')+'; mv /etc/infra/key '+dest+'/clave'))
  handle(i,'alta',True)
 except BaseException:
  print('Recuperando el registro anterior')
  run(*ct(i,'bash','-ec','systemctl stop '+services+' || true; tar xzf '+dest+'/archivos.tgz -C /; systemctl daemon-reload; '+('nginx -t && nginx -s reload; ' if name=='npm' else '')+'systemctl start '+services+'; systemctl start infra-report.service'))
  if exists(M,B+'/runtime/collector/keys/'+name+'.key'):mon('python3 registro.py revocar '+name)
  raise
 print('Traspaso verificado. Retira los avisos del sistema anterior para evitar falsas alarmas.')

def main():
 global M,running
 if not shutil.which('pct') or os.geteuid():sys.exit('Usa la Shell de Proxmox como root')
 def refresh():
  global running
  running={r.split()[0]:r.split()[-1] for r in read('pct','list').splitlines() if len(r.split())>=3 and r.split()[1]=='running' and r.split()[0].isdigit()}
 refresh()
 print(read('pct','list'))
 if not running:sys.exit('Arranca Monitoring.')
 M=select('CT Monitoring',next((k for k,v in running.items() if 'monitor' in v.lower()),''))
 if not exists(M,B+'/registro.py'):sys.exit('Este CT no es Monitoring V7')
 mon('for i in {1..270}; do if test -f runtime/installed; then exit; fi; sleep 10; done; exit 1')
 while True:
  refresh()
  print('\nMONITORING  /  Nodo y agentes     CT '+M)
  available()
  print('Sin agente en marcha · candidatos',', '.join(i for i in running if i!=M and not exists(i,'/etc/infra/key')) or 'ninguno')
  print('1  API Proxmox y verificación\n2  Instalar en CT seleccionados o todos\n3  Actualizar o reparar\n4  Comprobar comunicación\n5  Rotar claves\n6  Desinstalar y revocar\n7  Diagnóstico general\n8  Migrar un agente existente\n0  Volver al CT')
  action=ask('Opción')
  try:
   if action=='0':return
   if action=='1':pve();validate()
   elif action in '23456' and len(action)==1:batch(dict(zip('23456',['alta','actualizar','estado','rotar','retirar']))[action])
   elif action=='8':migrate()
   elif action=='7':validate();mon('bash verify.sh')
  except (OSError,ValueError,SystemExit,sp.CalledProcessError) as e:print('Paso incompleto',str(e)[:180])
if __name__=='__main__':
 try:main()
 except (KeyboardInterrupt,EOFError):sys.exit('Configuración interrumpida.')
