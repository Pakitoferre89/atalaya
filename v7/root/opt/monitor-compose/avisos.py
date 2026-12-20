import os,re,json,getpass,tempfile,urllib.request,subprocess
from pathlib import Path
cats={'1':'ServicioInaccesible|ServicioFallido','2':'RecursosElevados|CPUAlta','3':'CertificadoProximoACaducar','4':'AgenteSinDatos|NginxSinEstado|CloudflareDesactualizado','5':'DockerNoSaludable|ContenedorDetenido','6':'ActualizacionesDeSeguridad|AvisoCritico'}
def route(token,chat,groups):
 names='|'.join(cats[x] for x in groups if x in cats)
 cfg=dict(route=dict(receiver='local',group_by=['alertname','web','equipo','instance'],group_wait='45s',group_interval='10m',repeat_interval='4h'),receivers=[dict(name='local')])
 if names:
  cfg['route']['routes']=[dict(receiver='telegram',matchers=['alertname=~"'+names+'"'])]
  msg='{{ if eq .Status "resolved" }}Recuperado{{ else }}Alerta{{ end }} · {{ .CommonLabels.alertname }}{{ range .Alerts }} {{ .Labels.web }} {{ .Labels.equipo }} {{ .Labels.instance }} {{ .Labels.ruta }} {{ .Labels.servicio }} {{ .Labels.contenedor }}{{ end }}'
  cfg['receivers'].append(dict(name='telegram',telegram_configs=[dict(bot_token=token,chat_id=int(chat),send_resolved=True,parse_mode='',message=msg)]))
 return cfg
def configure(save,guard,c):
 print('En Telegram abre @BotFather, usa /newbot y copia el token. Envía /start al nuevo bot en un chat privado.')
 token=getpass.getpass('Token oculto o - para desactivar Telegram > ').strip()
 groups=[];chat='0'
 state=Path('runtime/inventory/guard/state.json')
 if token!='-' and state.exists() and json.loads(state.read_text()).get('queue'):
  raise ValueError('Hay avisos pendientes. Espera al envío o desactiva Telegram durante un ciclo.')
 if token!='-':
  if not re.fullmatch(r'\d+:[\w-]+',token):raise ValueError('Token inválido')
  def api(action,**data):
   try:
    with urllib.request.urlopen(urllib.request.Request('https://api.telegram.org/bot'+token+'/'+action,json.dumps(data).encode(),{'Content-Type':'application/json'}),timeout=12) as res:result=json.load(res)
    return result['result']
   except Exception:raise ValueError('Telegram no confirmó la solicitud. Comprueba bot, token y conexión.') from None
  print('Bot verificado @'+api('getMe')['username'])
  try:
   for row in api('getUpdates',limit=30):
    m=row.get('message',{})
    if m.get('text')=='/start' and m['chat']['type']=='private':print('Chat privado',m['chat']['id'],m['chat'].get('username',''))
  except ValueError:print('Introduce el chat manualmente.')
  chat=input('Confirma el ID numérico del chat > ').strip()
  if not re.fullmatch(r'-?\d+',chat):raise ValueError('Chat incorrecto')
  print('1 Servicios  2 Recursos  3 TLS  4 Agentes  5 Docker  6 Actualizaciones  7 Seguridad web')
  groups=sorted(set(input('Categorías juntas, Enter todas > ').strip() or '1234567'))
  if not set(groups)<=set('1234567'):raise ValueError('Categoría incorrecta')
  if input('Enviar una prueba a este chat y aplicar los avisos [s/N] > ').lower()!='s':return False
  api('sendMessage',chat_id=chat,text='Monitoring 7 · Conexión verificada')
 elif input('Desactivar ambos canales de Telegram [s/N] > ').lower()!='s':return False
 a=Path('runtime/alerts/alert.yml')
 before=json.loads(guard.read_text()) if guard.exists() else {}
 old=a.read_bytes()
 if '7' in groups:c['tg']=dict(token=token,chat=chat)
 else:c.pop('tg',None)
 def change(data):
  with tempfile.NamedTemporaryFile(dir=a.parent,delete=False) as t:
   t.write(data);os.fchown(t.fileno(),65534,65534);os.fchmod(t.fileno(),0o600)
  os.replace(t.name,a)
 def am(*args):subprocess.run(['docker','compose',*args],check=True)
 try:
  change(json.dumps(route(token,chat,groups),ensure_ascii=False).encode())
  am('exec','-T','alertmanager','amtool','check-config','/etc/infra/alert.yml')
  save(guard,c);am('restart','alertmanager')
 except Exception:
  save(guard,before);change(old);am('restart','alertmanager');raise
 return True
