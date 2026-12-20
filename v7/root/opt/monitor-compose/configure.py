"""Configurar integraciones en el CT sin mostrar claves."""

import base64, getpass, grp, json, os, sys, urllib.parse, ipaddress
from pathlib import Path

os.umask(0o077)


def write(path, data, group):
    tmp = path.with_suffix(".new")
    tmp.write_text(data)
    os.chown(tmp, 0, 10001 if group=="infra" else 0)
    tmp.chmod(0o640)
    tmp.replace(path)


def main(name):
    base = Path(__file__).resolve().parent / "runtime" / ("tls" if name=="wireguard" else "collector")
    paths = {
        "pve": "/api2/json/cluster/resources",
        "adguard": "/control/stats",
        "opnsense": "/api/routes/gateway/status",
    }
    if name not in paths:
        raise ValueError("pve, adguard, opnsense o wireguard")
    origin = input("Origen HTTPS con puerto, sin ruta: ").rstrip("/")
    if urllib.parse.urlsplit(origin).scheme != "https":
        raise ValueError("Se requiere HTTPS")
    ca = input(
        "Ruta absoluta del certificado CA local, en blanco para CA del sistema: "
    )
    user = input("Usuario, clave pública API o usuario@realm!token de PVE: ")
    secret = getpass.getpass("Secreto: ")
    auth = (
        "PVEAPIToken=" + user + "=" + secret
        if name == "pve"
        else "Basic " + base64.b64encode((user + ":" + secret).encode()).decode()
    )
    write(
        base / (name + ".json"),
        json.dumps(dict(url=origin + paths[name], authorization=auth, ca=ca or None)),
        "infra",
    )


if __name__ == "__main__":
    main(sys.argv[1])
