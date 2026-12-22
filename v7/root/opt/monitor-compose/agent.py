"""Colector local Debian/Ubuntu. Solo publica estado, nunca variables de entorno."""

import os, json, re, shutil, socket, subprocess, time, ssl, urllib.request
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True, timeout=20).strip()


def hosts(folder):
    result = []
    for f in sorted(folder.glob("*.conf")):
        conf = f.read_text()
        names = re.findall(r"^\s*server_name\s+([^;]+);", conf, re.M)

        def var(key):
            m = re.search(r"set\s+\$" + key + r'\s+["\']?([^\s;"\']+)', conf)
            return m[1] if m else ""

        for line in names:
            for name in line.split():
                result.append(
                    [name.lower(), var("forward_scheme"), var("server"), var("port")]
                )
    return result


def collect():
    data = {"units": {}, "docker": [], "host": socket.gethostname()}
    for line in run(
        "systemctl",
        "list-units",
        "--type=service",
        "--all",
        "--plain",
        "--no-legend",
        "--no-pager",
    ).splitlines():
        p = line.split()
        if len(p) >= 4 and p[0].endswith(".service"):
            data["units"][p[0]] = p[2]
    mem = {
        l.split(":")[0]: int(l.split()[1])
        for l in Path("/proc/meminfo").read_text().splitlines()
        if l.startswith(("MemTotal:", "MemAvailable:"))
    }
    data.update(version="7.0",os=__import__('platform').freedesktop_os_release().get('PRETTY_NAME','Linux'), uptime=float(Path('/proc/uptime').read_text().split()[0]),errors=[])
    swap_total = mem.get("SwapTotal")
    swap_free = mem.get("SwapFree")
    if swap_total == 0:
        data["swap"] = 0.0
    elif swap_total and swap_free is not None:
        data["swap"] = 100 * (swap_total - swap_free) / swap_total
    disk = shutil.disk_usage("/")
    data.update(
        memory=100 * (1 - mem["MemAvailable"] / mem["MemTotal"]),
        disk=100 * disk.used / disk.total,
        load=float(Path("/proc/loadavg").read_text().split()[0]),
    )
    if shutil.which("docker"):
        try:
            for cid in run("docker", "ps", "-aq").split():
                d = json.loads(run("docker", "inspect", cid))[0]
                s = d["State"]
                restart = d.get("HostConfig", {}).get("RestartPolicy", {}).get("Name", "")
                if s["Status"] == "exited" and s.get("ExitCode") == 0 and restart in ("", "no"):
                    continue  # tarea de arranque terminada: no es un contenedor caído
                data["docker"].append(
                    [
                        d["Name"].strip("/"),
                        d["Config"]["Image"],
                        s["Status"],
                        d["RestartCount"],
                        s.get("Health", {}).get("Status", "-"),
                    ]
                )
            data["engine"] = 1
            data["stats"] = []
            for row in run(
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}} {{.CPUPerc}} {{.MemPerc}}",
            ).splitlines():
                name, cpu, ram = row.split()
                if all(re.fullmatch(r"[0-9.]+%", x) for x in (cpu, ram)):
                    data["stats"].append([name, float(cpu[:-1]), float(ram[:-1])])
        except subprocess.SubprocessError:
            data["engine"] = 0
    if Path("/data/nginx/proxy_host").is_dir():
        data["hosts"] = hosts(Path("/data/nginx/proxy_host"))
        try:
            stats = urllib.request.urlopen(
                "http://127.0.0.1:18081/status", timeout=2
            ).read()
            data["nginx"] = list(map(int, re.findall(rb"\d+", stats)))
        except OSError:
            data["nginx"] = []
        cf = Path("/opt/npm-monitoring/cf.inc")
        data["cloudflare"] = int(cf.stat().st_mtime) if cf.exists() else 0
    if Path("/var/lib/infra/updates.json").exists():
        data["updates"] = json.loads(Path("/var/lib/infra/updates.json").read_text())
    stat = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    data["cpu_total"] = sum(stat) / os.sysconf("SC_CLK_TCK")
    data["cpu_idle"] = (stat[3] + stat[4]) / os.sysconf("SC_CLK_TCK")
    data["network"] = []
    for row in Path("/proc/net/dev").read_text().splitlines()[2:]:
        device, values = row.split(":")
        if device.strip().startswith(("en", "eth", "wl", "wg", "vmbr")):
            data["errors"].append([device.strip(),int(values.split()[2]),int(values.split()[10]),int(values.split()[3]),int(values.split()[11])])
            data["network"].append(
                [device.strip(), int(values.split()[0]), int(values.split()[8])]
            )
    feed = Path("/etc/infra/avisos.json")
    if feed.exists():
        try:
            rows=json.loads(feed.read_text())
            data['avisos']=[row for row in rows if isinstance(row,dict)][:300]
            data['aviso_ts']=feed.stat().st_mtime
        except (ValueError,TypeError):pass
    declared=Path('/etc/infra/aplicaciones.json')
    if declared.is_file():
        try:
            data['apps']=[a for a in json.loads(declared.read_text()) if isinstance(a,dict) and a.get('nombre')][:200]
        except (TypeError,ValueError):pass
    return data


if __name__ == "__main__":
    data = collect()
    ctx = ssl.create_default_context(cafile="/etc/infra/monitor.crt")
    key = Path("/etc/infra/key").read_text().strip()
    req = urllib.request.Request(
        "https://__MONITOR__:9443/report",
        json.dumps(data).encode(),
        {"Authorization": "Bearer " + key},
    )
    urllib.request.urlopen(req, context=ctx, timeout=10).close()
