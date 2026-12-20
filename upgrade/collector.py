import os, json, time, re, hmac, ipaddress, threading, base64, ssl, urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

root = Path("/var/lib/infra")
config = Path("/etc/infra")
lock = threading.Lock()


def save(p, s):
    t = p.with_name(p.name + ".tmp")
    t.write_text(s)
    t.replace(p)


def targets(rows):
    out = []
    f=config/"network.json"
    cfg=json.loads(f.read_text()) if f.exists() else {}
    nets=[ipaddress.IPv4Network(n) for n in cfg.get("origins",[])]
    for name, scheme, ip, port in rows:
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", name) or len(name) > 253:
            continue

        def add(kind, url, module):
            out.append(
                dict(targets=[url], labels=dict(web=name, ruta=kind, modulo=module))
            )

        add("DNS local", "https://" + name, "web")
        if cfg.get("npm"):
            add("NPM","https://"+cfg["npm"],"web")
        if (
            scheme in ("http", "https")

            and port.isdecimal()
            and 0 < int(port) < 65536
        ):
            try:
                if not any(ipaddress.IPv4Address(ip) in net for net in nets):continue
            except ValueError:
                continue
            add("Origen", f"{scheme}://{ip}:{port}", "web")
    return out


def metrics(reports, now):
    lines = []

    def emit(k, v, **labels):
        label = ",".join(
            f"{a}={json.dumps(str(b),ensure_ascii=False)}" for a, b in labels.items()
        )
        lines.append("infra_" + k + "{" + label + "} " + str(float(v)))

    for node, (ts, r) in reports.items():
        emit("ultimo", ts, equipo=node)
        if now - ts > 180:
            continue

        def m(k, v, **kw):
            emit(k, v, equipo=node, **kw)

        for k in (
            "swap","uptime","aviso_ts",
            "memory",
            "disk",
            "load",
            "cpu_total",
            "cpu_idle",
            "engine",
            "cloudflare",
        ):
            if k in r:
                m(k, r[k])
        m("agente",1,version=str(r.get("version","anterior")),sistema=str(r.get("os","Linux")))
        for iface,rx,tx,dr,dt in r.get("errors",[]):
            m("errores",rx+tx,interfaz=iface)
            m("descartes",dr+dt,interfaz=iface)
        seen=set()
        for row in r.get('apps',[]):
            keys=tuple(str(row.get(k,'-'))[:96] for k in ('nombre','version','dependencia','declarada'))
            if keys not in seen:
                m("aplicacion",1,nombre=keys[0],version=keys[1],dependencia=keys[2],declarada=keys[3])
                seen.add(keys)
        for name, state in r.get("units", {}).items():
            m("servicio", state == "active", servicio=name, estado=state)
        for name, image, state, restarts, health in r.get("docker", []):
            m(
                "docker",
                state == "running",
                contenedor=name,
                imagen=image,
                estado=state,
                salud=health,
            )
            m("reinicios", restarts, contenedor=name)
        for name, cpu, ram in r.get("stats", []):
            m("docker_cpu", cpu, contenedor=name)
            m("docker_ram", ram, contenedor=name)
        for iface, rx, tx in r.get("network", []):
            m("recibidos", rx, interfaz=iface)
            m("enviados", tx, interfaz=iface)
        known=set()
        for aviso in r.get("avisos", []):
            sig=tuple(str(aviso.get(k,"-"))[:96] for k in ("paquete","version","corregida","cve","prioridad","fuente"))
            if sig in known:continue
            known.add(sig)
            m(
                "aviso",
                1,
                **{
                    k: str(aviso.get(k, "-"))[:96]
                    for k in ("paquete", "version", "corregida", "cve", "prioridad","fuente")
                },
            )
        for name, _, ip, port in r.get("hosts", []):
            m("web", 1, web=name, destino=ip + ":" + port)
        for key, val in zip(
            (
                "activas",
                "aceptadas",
                "gestionadas",
                "peticiones",
                "lectura",
                "escritura",
                "espera",
            ),
            r.get("nginx", []),
        ):
            m("nginx_" + key, val)
        for key, val in r.get("updates", {}).items():
            if key in ["apt", "seguridad", "revision", "reinicio"]:
                m(key, val)
    for key in (config/'keys').glob('*.key'):
        emit('registrado',1,equipo=key.stem)
        if key.stem not in reports:emit('ultimo',0,equipo=key.stem)
    netfile=config/'network.json'
    agents=json.loads(netfile.read_text()).get('agents',{}) if netfile.exists() else {}
    for key in (config/'keys').glob('*.key'):
        node=key.stem
        ts,r=reports.get(node,(0,{}))
        version=str(r.get('version','Anterior' if ts else '—'))[:32]
        machine=str(r.get('host') or node)[:80]
        osname=str(r.get('os','—'))[:70]
        addr=agents.get(node,'—')
        state,action='En línea','Sin incidencias'
        if not ts:state,action='Sin alta','Completar instalación y primer envío'
        elif now-ts>180:state,action='Sin señal','Revisar temporizador y TCP 9443'
        elif now-ts>90:state,action='Retraso','Verificar el siguiente envío'
        elif version=='Anterior':action='Actualizar agente desde el nodo'
        elif r.get('engine')==0:action='Comprobar Docker'
        elif any(v=='failed' for v in r.get('units',{}).values()):action='Revisar servicios fallidos'
        elif r.get('disk',0)>=90:action='Revisar espacio en disco'
        elif r.get('updates',{}).get('reinicio'):action='Programar reinicio'
        emit('ficha',ts*1000,equipo=node,maquina=machine,ip=addr,sistema=osname,version=version,estado=state,accion=action)
        emit('senal',{'Sin alta':0,'Sin señal':1,'Retraso':2,'En línea':3}[state],equipo=node)
    return "\n".join(dict.fromkeys(lines)) + "\n"


def external():
    while True:
        lines = []
        for name in ["pve", "adguard", "opnsense"]:
            f = config / (name + ".json")
            if not f.exists():
                continue
            try:
                c = json.loads(f.read_text())
                req = urllib.request.Request(
                    c["url"], headers={"Authorization": c["authorization"]}
                )
                ctx = ssl.create_default_context(cafile=c.get("ca"))
                data = json.load(urllib.request.urlopen(req, context=ctx, timeout=8))
                if name == "pve":
                    for r in data["data"]:
                        for k in (
                            "cpu",
                            "mem",
                            "maxmem",
                            "disk",
                            "maxdisk",
                            "uptime",
                            "netin",
                            "netout",
                            "status",
                        ):
                            if k not in r:
                                continue
                            v = (
                                int(r[k] in ("running", "online", "available"))
                                if k == "status"
                                else float(r[k])
                            )
                            lines.append(
                                "infra_pve_"
                                + k
                                + "{recurso="
                                + json.dumps(r["id"])
                                + ",nombre="
                                + json.dumps(r.get("name", r["id"]))
                                + "} "
                                + str(v)
                            )
                elif name == "adguard":
                    for k in (
                        "num_dns_queries",
                        "num_blocked_filtering",
                        "avg_processing_time",
                    ):
                        lines.append("infra_dns_" + k + " " + str(float(data[k])))
                    for group in (
                        "top_queried_domains",
                        "top_blocked_domains",
                        "top_clients",
                    ):
                        for row in data.get(group, [])[:15]:
                            for label, v in row.items():
                                lines.append(
                                    "infra_dns_"
                                    + group
                                    + "{nombre="
                                    + json.dumps(label)
                                    + "} "
                                    + str(float(v))
                                )
                else:
                    for gw in data["items"]:
                        lines.append(
                            "infra_gateway{nombre="
                            + json.dumps(gw["name"])
                            + "} "
                            + str(
                                int(
                                    gw.get("status") in ("none", "online", "up")
                                    or gw.get("status_translated") == "Online"
                                )
                            )
                        )
                ok = 1
            except Exception as e:
                print(name, type(e).__name__, flush=True)
                ok = 0
            lines.append('infra_api{origen="' + name + '"} ' + str(ok))
        save(root / "api.prom", "\n".join(lines) + "\n")
        time.sleep(60)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/report":
            return self.send_error(404)
        key = self.headers.get("Authorization", "")
        node = next(
            (
                p.stem
                for p in (config / "keys").iterdir() if p.suffix in (".key",".next") and p.is_file()
                if hmac.compare_digest(key, "Bearer " + p.read_text().strip())
            ),
            None,
        )
        if not node:
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size < 1000000:
                raise ValueError()
            report = json.loads(self.rfile.read(size))
            if node != "npm":
                for k in ("hosts", "nginx", "cloudflare"):
                    report.pop(k, None)
            metrics({node: (0, report)}, 0)
            with lock:
                if node == "npm" and "hosts" in report:
                    save(root / "targets.json", json.dumps(targets(report["hosts"])))
                save(root / (node + ".report"), json.dumps([time.time(), report]))
                staged=config/'keys'/(node+'.next')
                if staged.exists() and hmac.compare_digest(key,'Bearer '+staged.read_text().strip()):
                    save(root/(node+'.rotation'),str(staged.stat().st_mtime_ns))
        except (ValueError, TypeError, AttributeError, KeyError, IndexError):
            return self.send_error(400)
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path != "/metrics":
            return self.send_error(404)
        reports = {p.stem: json.loads(p.read_text()) for p in root.glob("*.report")}
        body = metrics(reports, time.time()) + (root / "api.prom").read_text()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body.encode())


if __name__ == "__main__":
    threading.Thread(target=external, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 9280), Handler).serve_forever()
