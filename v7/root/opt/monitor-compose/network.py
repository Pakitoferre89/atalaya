"""Deriva la dirección del CT sin modificar sus interfaces."""
from pathlib import Path
from ipaddress import IPv4Network,IPv4Address,IPv4Interface
import json,sys,subprocess,re,os

tls=Path('runtime/tls')
config=Path('runtime/collector/network.json')

def private(net):
    if not net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_reserved or net.is_unspecified:
        raise ValueError('Usa una red de gestión privada')
    return net

def select(rows,dev=None):
    options=[IPv4Interface(f"{a['local']}/{a['prefixlen']}") for r in rows
             if (r['ifname']==dev if dev else not r['ifname'].startswith(('br-','docker','veth','lo')))
             for a in r.get('addr_info',[]) if a['family']=='inet' and a['scope']=='global']
    if len(options)!=1:
        raise ValueError('Indica una única interfaz de gestión en /etc/grafana-interface')
    private(options[0].ip)
    private(options[0].network)
    return options[0]

def write(p,s):
    tmp=p.with_suffix('.new')
    tmp.write_text(s)
    if p == config:
        os.chown(tmp,0,10001)
        tmp.chmod(0o640)
    tmp.replace(p)

def main(args):
    tls.mkdir(parents=True,exist_ok=True)
    config.parent.mkdir(parents=True,exist_ok=True)
    cfg=json.loads(config.read_text()) if config.exists() else {}
    cmd,*values=args
    if cmd=='detect':
        dev=Path('/etc/grafana-interface')
        iface=select(json.loads(subprocess.check_output(['ip','-j','-4','addr','show'])), dev.read_text().strip() if dev.exists() else None)
        write(Path('.env'),f'BIND_IP={iface.ip}\n')
        write(tls/'lan.inc',f'allow {iface.network};\n')
        print('Interfaz de gestión',iface)
    elif cmd=='agent':
        name,address=values
        if not re.fullmatch('[a-z0-9-]+',name):raise ValueError()
        cfg.setdefault('agents',{})[name]=str(private(IPv4Address(address)))
        if name=='npm':cfg['npm']=cfg['agents'][name]
    elif cmd=='remove':
        cfg.setdefault('agents',{}).pop(values[0],None)
        if values[0]=='npm':cfg.pop('npm',None)
    elif cmd=='origins':
        cfg['origins']=[str(private(IPv4Network(n))) for n in values]
    elif cmd=='wireguard':
        write(tls/'wg.inc',''.join(f'allow {private(IPv4Network(n))};\n' for n in values))
    else:raise ValueError(cmd)
    write(config,json.dumps(cfg))
    write(tls/'agents.inc',''.join(f'allow {ip};\n' for ip in sorted(set(cfg.get('agents',{}).values()))))
    write(tls/'npm.inc',('allow '+cfg['npm']+';\n') if cfg.get('npm') else '')
    (tls/'wg.inc').touch()

if __name__=='__main__':main(sys.argv[1:])
