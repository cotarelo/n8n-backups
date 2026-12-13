#!/usr/bin/env python3
"""
Proxmox VE Cluster Security, Log Anomaly & Package Collector
Read-only audit across PVE host, running LXC containers (pct exec),
and running QEMU VMs with QEMU Guest Agent (qm guest exec).
Uses a pure POSIX sh probe inside guests so even minimal containers
without python3 (e.g. DietPi) are audited seamlessly.
Outputs a single JSON document to stdout.
"""

import base64
import datetime
import json
import re
import subprocess
from collections import Counter

GUEST_SH_PROBE = r'''
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "===SEC:HOST==="
hostname 2>/dev/null || echo "unknown"
uname -r 2>/dev/null || echo ""
awk '{print int($1)}' /proc/uptime 2>/dev/null || echo "0"

echo "===SEC:OS==="
cat /etc/os-release 2>/dev/null || true

echo "===SEC:IPS==="
ip -4 -o addr show scope global 2>/dev/null || true

echo "===SEC:METRICS==="
awk '{print $1, $2, $3}' /proc/loadavg 2>/dev/null || echo ""
cat /proc/meminfo 2>/dev/null | grep -E '^(MemTotal|MemAvailable|MemFree):' || true
df -P / 2>/dev/null | tail -n 1 || true

echo "===SEC:FAILED_UNITS==="
systemctl --failed --no-legend --plain 2>/dev/null || true

echo "===SEC:PORTS==="
ss -tlnp 2>/dev/null | tail -n +2 || true

echo "===SEC:LOG_ERR==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl -p emerg..err --since "24 hours ago" --no-pager -o cat 2>/dev/null | tail -n 1500 || true
else
  tail -n 300 /var/log/syslog /var/log/messages 2>/dev/null | grep -Ei 'error|crit|emerg|alert|fatal' || true
fi

echo "===SEC:LOG_WARN==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl -p warning..warning --since "24 hours ago" --no-pager -o cat 2>/dev/null | tail -n 1200 || true
fi

echo "===SEC:LOG_AUTH==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl --since "24 hours ago" --no-pager -o cat 2>/dev/null | grep -Ei 'Failed password|Invalid user|authentication failure|sudo:.*incorrect|Break-in|refused connect|banned' | tail -n 500 || true
elif [ -f /var/log/auth.log ]; then
  tail -n 500 /var/log/auth.log 2>/dev/null | grep -Ei 'Failed password|Invalid user|authentication failure|sudo:.*incorrect|Break-in' || true
fi

echo "===SEC:LOG_KERN==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl -k --since "24 hours ago" --no-pager -o cat 2>/dev/null | grep -Ei 'Out of memory|Killed process|segfault|I/O error|EXT4-fs error|ZFS|Call Trace|BUG:|hardware error|thermal' | tail -n 300 || true
fi

echo "===SEC:APT==="
if command -v apt-get >/dev/null 2>&1; then
  NOW=$(date +%s)
  STAMP=0
  for f in /var/lib/apt/lists/*Release* /var/cache/apt/pkgcache.bin; do
    if [ -e "$f" ]; then
      MT=$(stat -c %Y "$f" 2>/dev/null || echo 0)
      if [ "$MT" -gt "$STAMP" ]; then STAMP=$MT; fi
    fi
  done
  AGE=$((NOW - STAMP))
  if [ "$(id -u)" = "0" ] && [ "$AGE" -gt 43200 ]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    AGE=0
  fi
  echo "APT_AGE_SEC=$AGE"
  apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ' || true
fi

echo "===SEC:DPKG_ALL==="
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -W -f='${binary:Package}\t${Source}\t${Version}\n' 2>/dev/null || true
fi

echo "===SEC:DOCKER==="
if command -v docker >/dev/null 2>&1; then
  IDS=$(docker ps -a --format '{{.ID}}' 2>/dev/null || true)
  if [ -n "$IDS" ]; then
    docker inspect $IDS 2>/dev/null || true
  fi
fi
echo "===SEC:END==="
'''

KEY_SERVICE_PKGS = {
    "openssh-server", "dropbear", "openssl", "sudo", "systemd", "libc6", "curl",
    "docker-ce", "docker.io", "containerd", "containerd.io",
    "nginx", "caddy", "apache2", "haproxy", "traefik",
    "postgresql", "mariadb-server", "redis-server", "sqlite3",
    "nodejs", "python3", "git", "pve-manager", "qemu-server", "lxc-pve"
}


def normalize_msg(msg: str) -> str:
    msg = re.sub(r'\b0x[0-9a-fA-F]+\b', '0xHEX', msg)
    msg = re.sub(r'\[\d+\]', '[PID]', msg)
    msg = re.sub(r'\bpid=\d+\b', 'pid=N', msg)
    msg = re.sub(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b', 'TS', msg)
    return msg.strip()[:220]


def summarize_lines(raw: str, limit: int = 20):
    if not raw.strip():
        return []
    counts = Counter()
    samples = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        norm = normalize_msg(line)
        counts[norm] += 1
        samples[norm] = line[:240]
    return [{"count": c, "message": samples[k]} for k, c in counts.most_common(limit)]


def parse_probe_output(raw: str) -> dict:
    sections = {}
    current = None
    buf = []
    for line in raw.splitlines():
        if line.startswith("===SEC:") and line.endswith("==="):
            if current is not None:
                sections[current] = "\n".join(buf)
            current = line[7:-3]
            buf = []
        else:
            if current is not None:
                buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf)

    # HOST
    host_lines = sections.get("HOST", "").splitlines()
    hostname = host_lines[0].strip() if len(host_lines) > 0 and host_lines[0].strip() else "unknown"
    kernel = host_lines[1].strip() if len(host_lines) > 1 else ""
    try:
        uptime_s = int(host_lines[2].strip()) if len(host_lines) > 2 else 0
    except ValueError:
        uptime_s = 0

    # OS
    os_info = {}
    for line in sections.get("OS", "").splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            os_info[k] = v.strip('"')

    # IPS
    ips = []
    for line in sections.get("IPS", "").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            iface = parts[1]
            cidr = parts[3]
            ip = cidr.split("/")[0]
            if not iface.startswith(("docker", "br-", "veth", "virbr", "cni", "flannel")):
                ips.append({"iface": iface, "ip": ip, "cidr": cidr})

    # METRICS
    m_lines = sections.get("METRICS", "").splitlines()
    load_avg = m_lines[0].strip() if m_lines else ""
    mem = {}
    disk_pct = 0.0
    for line in m_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            try:
                mem[k.strip()] = int(v.strip().split()[0])
            except Exception:
                pass
        elif "/" in line:
            parts = line.split()
            for p in parts:
                if p.endswith("%"):
                    try:
                        disk_pct = float(p.rstrip("%"))
                    except ValueError:
                        pass
    total = mem.get("MemTotal", 0)
    avail = mem.get("MemAvailable", mem.get("MemFree", 0))
    mem_pct = round((total - avail) * 100.0 / total, 1) if total > 0 else 0.0

    # FAILED UNITS
    failed_units = [
        line.split()[0]
        for line in sections.get("FAILED_UNITS", "").splitlines()
        if line.strip()
    ]

    # PORTS
    ports = []
    for line in sections.get("PORTS", "").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            proc = ""
            m = re.search(r'\("([^"]+)"', line)
            if m:
                proc = m.group(1)
            ports.append({"listen": parts[3], "process": proc})

    # DPKG MAP
    src_map = {}
    installed_services = []
    seen_key = set()
    for line in sections.get("DPKG_ALL", "").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[2]:
            bin_pkg = parts[0].split(":")[0]
            src_pkg = parts[1].split(" ")[0] if parts[1] else bin_pkg
            ver = parts[2]
            src_map[bin_pkg] = src_pkg
            if bin_pkg in KEY_SERVICE_PKGS and bin_pkg not in seen_key:
                seen_key.add(bin_pkg)
                installed_services.append({
                    "package": bin_pkg,
                    "source_package": src_pkg,
                    "installed_version": ver
                })

    # APT
    apt_age_hours = None
    upgradable = []
    security_updates_count = 0
    for line in sections.get("APT", "").splitlines():
        if line.startswith("APT_AGE_SEC="):
            try:
                sec = int(line.split("=", 1)[1])
                apt_age_hours = round(sec / 3600.0, 1)
            except ValueError:
                pass
        elif line.startswith("Inst "):
            m = re.match(r'^Inst\s+(\S+)\s+\[([^\]]+)\]\s+\(([^\s\)]+)\s+([^\)]+)\)', line)
            if m:
                pkg, inst_ver, cand_ver, origin = m.groups()
                base_pkg = pkg.split(":")[0]
                is_sec = bool(re.search(r'security', origin, re.I))
                if is_sec:
                    security_updates_count += 1
                upgradable.append({
                    "package": pkg,
                    "source_package": src_map.get(base_pkg, base_pkg),
                    "installed_version": inst_ver,
                    "candidate_version": cand_ver,
                    "origin": origin.strip(),
                    "is_security_repo": is_sec
                })

    # DOCKER
    docker_containers = []
    docker_raw = sections.get("DOCKER", "").strip()
    if docker_raw.startswith("["):
        try:
            for c in json.loads(docker_raw):
                state = c.get("State", {})
                cfg = c.get("Config", {})
                docker_containers.append({
                    "name": c.get("Name", "").lstrip("/"),
                    "image": cfg.get("Image", ""),
                    "image_id": c.get("Image", "")[:19],
                    "created": c.get("Created", "")[:10],
                    "status": state.get("Status", ""),
                    "health": (state.get("Health") or {}).get("Status"),
                    "restart_count": c.get("RestartCount", 0),
                    "oom_killed": state.get("OOMKilled", False)
                })
        except Exception:
            pass

    return {
        "hostname": hostname,
        "kernel": kernel,
        "uptime_hours": round(uptime_s / 3600.0, 1),
        "os_id": os_info.get("ID", "unknown"),
        "os_version_id": os_info.get("VERSION_ID", ""),
        "os_pretty": os_info.get("PRETTY_NAME", ""),
        "ips": ips,
        "metrics": {
            "load_avg": load_avg,
            "mem_used_pct": mem_pct,
            "disk_root_used_pct": disk_pct
        },
        "failed_systemd_units": failed_units,
        "listening_ports": ports[:30],
        "logs_24h": {
            "errors": summarize_lines(sections.get("LOG_ERR", ""), limit=20),
            "warnings": summarize_lines(sections.get("LOG_WARN", ""), limit=12),
            "auth_events": summarize_lines(sections.get("LOG_AUTH", ""), limit=12),
            "kernel_events": summarize_lines(sections.get("LOG_KERN", ""), limit=10)
        },
        "packages": {
            "apt_cache_age_hours": apt_age_hours,
            "upgradable_count": len(upgradable),
            "security_updates_count": security_updates_count,
            "upgradable": upgradable[:80],
            "installed_key_services": installed_services
        },
        "docker_containers": docker_containers
    }


def sh(cmd, input_text=None, timeout=65):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def collect_local_pve():
    r = sh(["sh", "-s"], input_text=GUEST_SH_PROBE, timeout=65)
    if "===SEC:END===" not in r.stdout:
        return {"error": (r.stderr or "Failed to probe PVE host").strip()[:300]}
    return parse_probe_output(r.stdout)


def collect_lxc(vmid):
    r = sh(["pct", "exec", str(vmid), "--", "sh", "-s"], input_text=GUEST_SH_PROBE, timeout=65)
    if "===SEC:END===" not in r.stdout:
        return {"error": (r.stderr or f"pct exec {vmid} failed").strip()[:300]}
    return parse_probe_output(r.stdout)


def collect_qm(vmid):
    b64 = base64.b64encode(GUEST_SH_PROBE.encode("utf-8")).decode("ascii")
    remote_cmd = f"echo {b64} | base64 -d | sh"
    r = sh(["qm", "guest", "exec", str(vmid), "--timeout", "55", "--", "sh", "-c", remote_cmd], timeout=65)
    if r.returncode != 0 or not r.stdout.strip():
        return {"error": (r.stderr or f"qm guest exec {vmid} failed (check QEMU Guest Agent)").strip()[:300]}
    wrapper = json.loads(r.stdout.strip())
    out_data = wrapper.get("out-data") or ""
    if "===SEC:END===" not in out_data:
        return {"error": (wrapper.get("err-data") or "Guest command failed").strip()[:300]}
    return parse_probe_output(out_data)


def list_lxcs():
    r = sh(["pct", "list"], timeout=10)
    items = []
    for line in r.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            vmid = parts[0]
            status = parts[1]
            name = parts[-1] if len(parts) >= 3 else f"lxc-{vmid}"
            items.append({"vmid": vmid, "status": status, "name": name})
    return items


def list_vms():
    r = sh(["qm", "list"], timeout=10)
    items = []
    for line in r.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            items.append({"vmid": parts[0], "name": parts[1], "status": parts[2]})
    return items


def main():
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    machines = []
    stopped_guests = []

    pve_data = collect_local_pve()
    pve_data["machine_id"] = "pve-host"
    pve_data["machine_type"] = "proxmox-host"
    pve_data["pve_name"] = pve_data.get("hostname", "pve")
    machines.append(pve_data)

    for lxc in list_lxcs():
        if lxc["status"] == "running":
            data = collect_lxc(lxc["vmid"])
            data["machine_id"] = f"lxc-{lxc['vmid']}"
            data["machine_type"] = "lxc"
            data["pve_name"] = lxc["name"]
            machines.append(data)
        else:
            stopped_guests.append({
                "machine_id": f"lxc-{lxc['vmid']}",
                "machine_type": "lxc",
                "name": lxc["name"],
                "status": lxc["status"]
            })

    for vm in list_vms():
        if vm["status"] == "running":
            data = collect_qm(vm["vmid"])
            data["machine_id"] = f"vm-{vm['vmid']}"
            data["machine_type"] = "qemu-vm"
            data["pve_name"] = vm["name"]
            machines.append(data)
        else:
            stopped_guests.append({
                "machine_id": f"vm-{vm['vmid']}",
                "machine_type": "qemu-vm",
                "name": vm["name"],
                "status": vm["status"]
            })

    ip_owners = {}
    for m in machines:
        label = f"{m.get('machine_id')} ({m.get('pve_name')})"
        for entry in m.get("ips", []):
            ip = entry.get("ip")
            if ip:
                ip_owners.setdefault(ip, []).append(label)

    ip_conflicts = [
        {"ip": ip, "machines": owners}
        for ip, owners in ip_owners.items()
        if len(owners) > 1
    ]
    for m in machines:
        m_ips = {e.get("ip") for e in m.get("ips", [])}
        m["ip_conflicts"] = [c for c in ip_conflicts if c["ip"] in m_ips]

    output = {
        "collected_at": started,
        "proxmox_host": pve_data.get("hostname", "pve"),
        "machines_count": len(machines),
        "stopped_guests": stopped_guests,
        "cluster_ip_conflicts": ip_conflicts,
        "machines": machines,
    }
    print(json.dumps(output, ensure_ascii=False))


if __name__ == "__main__":
    main()
