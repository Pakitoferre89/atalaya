"""One bounded cycle, invoked by the CT timer in the collector container."""
import os, time, json, statistics, re, ipaddress, datetime as dt, collections
import urllib.request as req, urllib.parse as parse
from pathlib import Path
C=Path('/etc/infra/guard.json')
S=Path('/var/lib/infra/guard/state.json')
LOKI='http://loki:3100/loki/api/v1/'
class Stay(req.HTTPRedirectHandler):
    def redirect_request(self,*a): return None
def api(url,body=None,token=None):
    headers={'Content-Type':'application/json'}
    if token: headers['Authorization']='Bearer '+token
    q=req.Request(url,None if body is None else json.dumps(body).encode(),headers)
    with req.build_opener(Stay).open(q,timeout=12) as r:
        return None if r.status==204 else json.load(r)
def error(e):
    return type(e).__name__+' '+str(getattr(e,'code',''))
def query(expr):
    r=api(LOKI+'query?'+parse.urlencode({'query':expr}))
    if r['status']!='success':raise ValueError()
    return [(v['metric'],int(float(v['value'][1]))) for v in r['data']['result']]
def push(job,rows):
    if rows:
        t=time.time_ns()
        api(LOKI+'push',{'streams':[{'stream':{'job':job},'values':[[str(t+i),json.dumps(row,ensure_ascii=False)] for i,row in enumerate(rows)]}]})
def web(x):
    return x.lower() if re.fullmatch('[a-zA-Z0-9._:-]{1,253}',x) else 'otro'
def signals(state,now,rows,denied):
    hist=state.setdefault('samples',{})
    hist={k:v for k,v in hist.items() if int(k)>now-3600}
    state['samples']=hist
    minute=now//60*60
    current=collections.Counter()
    errors=collections.Counter()
    events={}
    for labels,n in rows:
        if not labels.get("web") or not labels.get("estado"):continue
        host=web(labels["web"])
        current[host]+=n
        if labels['estado'].startswith('5'):errors[host]+=n
    for host,n in current.items():
        past=[v.get(host,0) for k,v in hist.items() if int(k)<minute]
        med=statistics.median(past) if past else 0
        if n>=300 or (len(past)>=15 and n>=150 and n>=4*max(med,1)):
            events['pico:'+host]=dict(tipo='Pico de tráfico',web=host,cantidad=n,mediana=med,ventana='1 min')
        if errors[host]>=10 and errors[host]>=n*.1:
            events['fallos:'+host]=dict(tipo='Errores 5xx',web=host,cantidad=errors[host],ventana='1 min')
    hist[str(minute)]=dict(current.most_common(100))
    groups=collections.defaultdict(collections.Counter)
    for labels,n in denied:
        try:addr=str(ipaddress.ip_address(labels['ip']))
        except (ValueError,KeyError):continue
        groups[addr][web(labels['web'])]+=n
    for addr,hosts in groups.items():
        n=sum(hosts.values())
        multi=sum(v>=3 for v in hosts.values())>=2 and n>=10
        if multi or n>=20:
            events['ip:'+addr]=dict(tipo='Varios dominios' if multi else 'Accesos denegados',ip=addr,web=', '.join(sorted(hosts)[:10]),cantidad=n,ventana='5 min')
    return events
def transitions(state,events,now):
    active=state.setdefault('active',{})
    out=[]
    for k,item in events.items():
        if k not in active or now-active[k]['sent']>=14400:
            out.append(dict(item,estado='Recordatorio' if k in active else 'Nueva'))
            active[k]={'sent':now}
        active[k].update(last=now,item=item)
    for k,v in list(active.items()):
        if k not in events and now-v['last']>=180:
            out.append(dict(v['item'],estado='Resuelta'))
            del active[k]
    return out
def utc(t):
    return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def lugar(v,state):
    other=v['clientCountryName']
    try:ip=ipaddress.ip_address(v.get('clientIP') or '')
    except ValueError:return other
    if not ip.is_global:return other
    known=state.setdefault('paises',{})
    ip=str(ip)
    if ip in known:return known[ip]
    if time.time()<state.get('dbip_pausa',0):return other
    try:code=str(api('https://api.db-ip.com/v2/free/'+ip).get('countryCode'))
    except Exception:
        state['dbip_pausa']=time.time()+600
        return other
    if not re.fullmatch('[A-Z]{2}',code) or code=='ZZ':return other
    while len(known)>=3000:del known[next(iter(known))]
    known[ip]=code
    return code
# Lo que se busca en una web ajena. Con Cloudflare lo cuenta él; sin él, se mira en el registro de Nginx.
PROBES=r'(?i)(\.env|\.git|\.aws|\.ssh|wp-login|wp-admin|xmlrpc|phpmyadmin|\.sql|backup)'
def nginx(state,now):
    """Los intentos que han llegado a las webs. Nginx los apunta, pero no los para."""
    end=now-30                                  # margen para lo que tarda en llegar el registro
    start=max(state.get('nginx',0),end-600)
    if end<=start:return 'OK'
    r=api(LOKI+'query_range?'+parse.urlencode({'query':'{job="npm"} | json | estado=~"403|429|444" or ruta=~`.*'+PROBES+'.*`',
        'start':start*10**9,'end':end*10**9,'limit':1000,'direction':'forward'}))
    if r['status']!='success':raise ValueError()
    lines=[v for s in r['data']['result'] for v in s['values']]
    if len(lines)>=1000:print('Nginx: 1000 intentos o más en una vuelta, se guardan los primeros',flush=True)
    out=[]
    for ts,line in sorted(lines):
        try:
            v=json.loads(line)
            if not ipaddress.ip_address(v['ip']).is_global:continue      # la red de casa no ataca
            code=int(v['estado'])
        except (ValueError,KeyError,TypeError):continue
        route=str(v.get('ruta') or '')
        out.append(dict(fecha=utc(int(ts)//10**9),web=web(str(v.get('web') or '')),
            accion='respondida' if code<400 else 'rechazada',fuente='sondeo' if re.search(PROBES,route) else 'rechazo',
            pais=lugar(dict(clientIP=v['ip'],clientCountryName=str(v.get('pais') or '-')),state),ip=v['ip'],
            ruta=route[:120],metodo=str(v.get('metodo') or '')[:10],agente=str(v.get('ua') or v.get('agente') or '')[:120],estado=str(code)))
    push('infra_waf',out)
    state['nginx']=end
    return 'OK'
def cloud(c,state,now):
    # Overlap windows to allow for delayed analytics. Keep zone and Ray IDs locally.
    seen={k:t for k,t in state.get('seen',{}).items() if now-t<1800}
    out=[]; ok=True
    for zone in c['zones']:
        try:
            q='''query Events($zone:String!, $filter:FirewallEventsAdaptiveFilter_InputObject!) {
              viewer { zones(filter:{zoneTag:$zone}) {
                firewallEventsAdaptive(filter:$filter, limit:200, orderBy:[datetime_DESC]) {
                  datetime action source clientRequestHTTPHost clientCountryName rayName ruleId
                }
              } }
            }'''
            body=dict(query=q,variables=dict(zone=zone,filter=dict(datetime_geq=utc(now-600),datetime_lt=utc(now-60))))
            r=api('https://api.cloudflare.com/client/v4/graphql',body,c['token'])
            if r.get('errors'):raise ValueError()
            rows=r['data']['viewer']['zones'][0]['firewallEventsAdaptive']
            if len(rows)>=200:print('Cloudflare: 200 eventos o más, se guardan los más recientes',flush=True)
            for v in rows:
                key='|'.join(str(v.get(k)) for k in ('datetime','rayName','action','ruleId','source'))+zone
                if key in seen:continue
                seen[key]=now
                out.append(dict(fecha=v['datetime'],web=web(v.get('clientRequestHTTPHost') or ''),accion=v['action'],fuente=v['source'],pais=v['clientCountryName'],ray=v['rayName'],regla=v['ruleId']))
        except Exception as e:
            print('Cloudflare',error(e),flush=True);ok=False
    push('infra_waf',out)
    state['seen']=seen
    return 'OK' if ok else 'Parcial o error'
def notify(c,text):
    r=api('https://api.telegram.org/bot'+c['token']+'/sendMessage',dict(chat_id=c['chat'],text=text[:1800],disable_web_page_preview=True))
    if not r['ok']:raise ValueError()
def persist(state):
    S.parent.mkdir(exist_ok=True,mode=0o700)
    t=S.with_suffix('.tmp')
    t.write_text(json.dumps(state)); t.replace(S)
def cycle(c,state,now):
    state.setdefault('active',{})               # sin una sola visita también hay que decir que funciona
    status=dict(cloudflare='Desactivado',telegram='En espera' if c.get('tg') else 'Desactivado')
    try:
        alerts=api('http://prometheus:9090/api/v1/alerts')['data']['alerts']
        live={json.dumps(a['labels'],sort_keys=True):a['labels'] for a in alerts if a['state']=='firing'}
        previous=state.get('alerts',{})
        logs=[]
        for keys,v,phase in [(live.keys()-previous.keys(),live,'Nueva'),(previous.keys()-live.keys(),previous,'Resuelta')]:
            for k in keys:
                l=v[k]
                logs.append(dict(estado=phase,tipo=l['alertname'],equipo=l.get('equipo',l.get('instance','-')),web=l.get('web','-'),ruta=l.get('ruta','-')))
        push('infra_platform',logs)
        state['alerts']=live
        persist(state)
    except Exception as e:print('Historial',error(e))
    q='{job="npm"} | json web="web", estado="estado" | __error__=""'
    rows=query('sum by(web,estado)(count_over_time('+q+' [1m]))')
    denied=query('sum by(ip,web)(count_over_time({job="npm"} | json ip="ip",web="web",estado="estado" | estado=~"401|403|429" | __error__="" [5m]))')
    events=signals(state,now,rows,denied)
    changes=transitions(state,events,now) if rows or denied else []
    for row in changes:row['fecha']=utc(now)
    push('infra_incident',changes)
    pending=state.setdefault('pending',{})
    for row in changes:
        k=row['estado']+' · '+row['tipo']
        pending[k]=pending.get(k,0)+1
    persist(state)
    if c.get('cf'):
        if now-state.get('poll',0)>=300:
            try:state['cf_status']=cloud(c['cf'],state,now)
            except Exception as e:state['cf_status']=error(e)
            state['poll']=now
        status['cloudflare']=state.get('cf_status','En espera')
    else:
        try:status['ataques']=nginx(state,now)
        except Exception as e:status['ataques']=error(e)
    if pending and now-state.get('last_group',0)>=600:
        text='Seguridad web · '+utc(now)+'\n'+'\n'.join(f'{k} · {n}' for k,n in sorted(pending.items()))
        if c.get('tg'):
            if len(state.get('queue',[]))>=12:
                status['telegram']='Cola llena'
            else:
                state.setdefault('queue',[]).append(text)
                pending.clear()
        else:pending.clear()
        state['last_group']=now
    persist(state)
    if c.get('tg') and state.get('queue') and now-state.get('last_try',0)>=600:
        state['last_try']=now
        try:
            notify(c['tg'],state['queue'][0])
            state['queue'].pop(0);status['telegram']='OK'
        except Exception as e:status['telegram']=error(e)
    elif not c.get('tg'):state['queue']=[]
    persist(state)
    push('infra_guard',[dict(status,activas=len(state['active']),muestras=len(state["samples"]),pendientes=len(state.get('queue',[])),motor="OK" if rows else "Sin tráfico reciente")])
if __name__=='__main__':
    os.umask(0o077)
    try:cycle(json.loads(C.read_text()) if C.exists() else {},json.loads(S.read_text()) if S.exists() else {},int(time.time()))
    except Exception as e:
        print('Ciclo incompleto',error(e))
        try:push('infra_guard',[dict(motor='Error '+error(e))])
        except Exception:pass
        raise SystemExit(1)
