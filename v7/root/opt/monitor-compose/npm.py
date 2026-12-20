import os, stat, sys, json, subprocess, ipaddress, urllib.request, time
from pathlib import Path

base = Path("/opt/npm-monitoring")
custom = Path("/data/nginx/custom")


def cf():
    data = json.load(
        urllib.request.urlopen("https://api.cloudflare.com/client/v4/ips", timeout=15)
    )
    if not data["success"]:
        raise ValueError()
    rules = []
    for family, min_net in [(4, 8), (6, 16)]:
        nets = data["result"][f"ipv{family}_cidrs"]
        if not nets:
            raise ValueError()
        for item in nets:
            net = ipaddress.ip_network(item)
            if net.version != family or not net.is_global or net.prefixlen < min_net:
                raise ValueError()
            rules.append(f"{net} 1;")
    return "\n".join(rules) + "\n"


http_top = r"""
geo $realip_remote_addr $infra_cf {
 default 0;
 include /opt/npm-monitoring/cf.inc;
}
map "$infra_cf:$http_cf_connecting_ip" $infra_client {
 default $realip_remote_addr;
 "~^1:([a-fA-F0-9:.]+)$" $http_cf_connecting_ip;
}
map $host $infra_uri {
 default $uri;
 ~*^vaultwarden[.] "-";
}
map $http_user_agent $infra_ua {
 default "-";
 "~^(?<infra_ua_text>[ -~]{1,384})" $infra_ua_text;
}
map $infra_ua $infra_agente {
 default "Otro";
 "-" "Sin agente";
 ~*blackbox_exporter "Sonda declarada";
 ~*(Googlebot|bingbot|DuckDuckBot|YandexBot|Baiduspider) "Buscador declarado";
 ~*(bot|crawler|spider|slurp) "Bot declarado";
 ~*curl/ "curl";
 ~*wget/ "Wget";
 ~*(python-requests|python-httpx|aiohttp) "Python";
 ~*Go-http-client "Go";
 ~*Edg "Edge";
 ~*(OPR/|Opera) "Opera";
 ~*(Firefox/|FxiOS/) "Firefox";
 ~*(Chrome/|CriOS/) "Chrome";
 ~*Safari/ "Safari";
}
map $infra_ua $infra_so {
 default "Otro";
 ~*(iPhone|iPad|iPod) "iOS";
 ~*Android "Android";
 ~*Windows "Windows";
 ~*CrOS "ChromeOS";
 ~*Macintosh "macOS";
 ~*Linux "Linux";
}
map $infra_cf $infra_pais {
 default "-";
 1 $http_cf_ipcountry;
}
map $infra_cf $infra_ray {
 default "-";
 1 $http_cf_ray;
}
log_format infra_json escape=json '{"web":"$host","ip":"$infra_client","peer":"$realip_remote_addr","cf":"$infra_cf","pais":"$infra_pais","metodo":"$request_method","ruta":"$infra_uri","estado":$status,"bytes":$body_bytes_sent,"duracion":$request_time,"ray":"$infra_ray","ua":"$infra_ua","agente":"$infra_agente","so":"$infra_so","http":"$server_protocol","tls":"$ssl_protocol","entrada":$request_length,"origen_estado":"$upstream_status","origen_s":"$upstream_response_time","id":"$request_id"}';
"""
parts = {
    "http_top": http_top,
    "http": "server { listen 127.0.0.1:18081; location = /status { stub_status; } }\n",
    "server_proxy": "access_log /var/log/infra/web.log infra_json;\n",
}


def put(p, b):
    tmp = p.with_suffix(".infra-new")
    tmp.write_bytes(b)
    if p.exists():
        info = p.stat()
        tmp.chmod(stat.S_IMODE(info.st_mode))
        os.chown(tmp, info.st_uid, info.st_gid)
    tmp.replace(p)


def apply(remove=False):
    custom.mkdir(parents=True, exist_ok=True)
    desired = {}
    if not remove:
        path = base / "cf.inc"
        if not path.exists() or time.time() - path.stat().st_mtime > 86400:
            try:
                desired[path] = cf().encode()
            except Exception:
                if not path.exists():
                    raise
                print(
                    "Cloudflare no disponible, se conserva la última lista",
                    file=sys.stderr,
                )
    for k, v in parts.items():
        p = custom / (k + ".conf")
        inc = base / (k + ".inc")
        line = f"include {inc}; # infra-monitor\n"
        s = p.read_text() if p.exists() else ""
        if remove:
            if line in s:
                desired[p] = s.replace(line, "").encode()
        else:
            desired[inc] = v.encode()
            if line not in s:
                desired[p] = (
                    s + ("\n" if s and not s.endswith("\n") else "") + line
                ).encode()
    old = {}
    try:
        for p, b in desired.items():
            if p.is_symlink():
                raise RuntimeError("Enlace existente " + str(p))
            before = p.read_bytes() if p.exists() else None
            if before == b:
                if p.name == "cf.inc":
                    p.touch()
                continue
            old[p] = before
            if before is not None and not (base / (p.name + ".orig")).exists():
                (base / (p.name + ".orig")).write_bytes(before)
            put(p, b)
        if old:
            conf = subprocess.check_output(["nginx", "-T"], stderr=subprocess.STDOUT)
            if not remove and not all(
                (str(base) + "/" + k + ".inc").encode() in conf
                for k in ("http_top", "http")
            ):
                raise RuntimeError("NPM no incluye los archivos personalizados")
            subprocess.run(["nginx", "-s", "reload"], check=True)
    except Exception:
        for p, b in old.items():
            if b is None:
                p.unlink(missing_ok=True)
            else:
                put(p, b)
        raise


if __name__ == "__main__":
    apply("--remove" in sys.argv)
