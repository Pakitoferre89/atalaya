"""Registro local, paquetes privados y rotación con confirmación."""
from pathlib import Path
import ipaddress,sys,os,re,json,time,subprocess as sp,secrets,fcntl,tarfile,io
os.chdir('/opt/monitor-compose')
os.umask(0o077)
lock=open('runtime/.registro','w')
fcntl.flock(lock,fcntl.LOCK_EX)
keys=Path('runtime/collector/keys')
inv=Path('runtime/inventory')
cfg=json.loads(Path('runtime/collector/network.json').read_text())
agents=cfg.get('agents',{})
def history(ident):
 f=inv/(ident+'.report')
 if not f.exists():return 'pendiente'
 ts,d=json.loads(f.read_text())
 return '%s · hace %ds'%(d.get('version','anterior'),time.time()-ts)
def run(*a):sp.run(a,check=True)
def net(*a):
 run('python3','network.py',*a)
 for flags in [('-t',),('-s','reload')]:run('docker','compose','exec','-T','front','nginx',*flags)
def issue(path):
 tmp=path.with_suffix('.tmp')
 tmp.write_text(secrets.token_hex(32))
 os.chown(tmp,0,10001);tmp.chmod(0o640);tmp.replace(path)
def bundle(key):
 bind=Path('.env').read_text().split('BIND_IP=')[1].splitlines()[0]
 with tarfile.open(out,'w:gz') as t:
  for name in ['agent.sh','agent.py','retirar.sh','repo.sh','alloy.conf','npm.py','monitor.crt',ident+'.key']:
   p=key if name.endswith('.key') else Path('runtime/tls/monitor.crt') if name=='monitor.crt' else Path(name)
   b=p.read_bytes().replace(b'__MONITOR__',bind.encode())
   info=tarfile.TarInfo(name);info.size=len(b);info.mode=0o600
   t.addfile(info,io.BytesIO(b))
 out.chmod(0o600)
cmd,*args=sys.argv[1:]
if cmd=='lista':
 for n,ip in sorted(agents.items()):print(n,ip,history(n),sep='  ')
 sys.exit()
ident=args[0]
if not re.fullmatch('[a-z0-9-]{1,48}',ident):sys.exit('Identificador inválido')
key=keys/(ident+'.key');pending=keys/(ident+'.next');ack=inv/(ident+'.rotation')
out=Path('/root/monitoring-'+ident+'.tgz')
if cmd=='revocar':
 if ident not in agents:sys.exit('Sin registro')
 net('remove',ident)
 for f in [key,pending,ack,out,inv/(ident+'.report')]:f.unlink(missing_ok=True)
 if ident=='npm':(inv/'targets.json').write_text('[]')
elif cmd=='confirmar':
 if not pending.exists() or not ack.exists() or str(pending.stat().st_mtime_ns)!=ack.read_text():sys.exit('Falta el primer informe con la clave nueva. Se conserva la anterior.')
 pending.replace(key);ack.unlink();out.unlink(missing_ok=True)
 print('Rotación verificada')
elif cmd in ('alta','actualizar','rotar'):
 if cmd=='alta':
  ip=str(ipaddress.IPv4Address(args[1]))
  if ident in agents or key.exists():
   if ident in agents and agents[ident]==ip and not key.exists():pass
   else:sys.exit('Ya registrado. Usa actualizar.')
  net('agent',ident,ip);issue(key)
 elif not key.exists():sys.exit('Sin registro')
 if cmd=='rotar' and not pending.exists():issue(pending)
 bundle(pending if cmd=='rotar' else key)
 print(out)
else:sys.exit('Operación desconocida')
