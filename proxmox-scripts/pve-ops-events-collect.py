#!/usr/bin/env python3
"""
Proxmox VE Real Operational Error & Incident Collector (Read-Only)
Scans the Proxmox host, cluster tasks, storage/LVM-thin/SMART disks, backup coverage,
all LXC containers (pct exec), and running QEMU VMs with Guest Agent (qm guest exec)
over the last N days (default: 7 days for weekly digests).

Outputs a single JSON document containing:
- cluster metadata & health snapshot
- structured `events` array ready for n8n pre-filtering & AI Ops Triage
  (includes 1 routine `heartbeat` event + all real `alert` / `warning` events found).
"""

import argparse
import base64
import datetime
import hashlib
import json
import re
import subprocess
import time
from collections import Counter


def build_guest_probe(days: int) -> str:
    return f'''
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "===OPS:HOST==="
hostname 2>/dev/null || echo "unknown"
uname -r 2>/dev/null || echo ""
awk '{{print int($1)}}' /proc/uptime 2>/dev/null || echo "0"

echo "===OPS:METRICS==="
awk '{{print $1, $2, $3}}' /proc/loadavg 2>/dev/null || echo ""
grep -E '^(MemTotal|MemAvailable|MemFree|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null || true
df -P -k / 2>/dev/null | tail -n 1 || true

echo "===OPS:FAILED_UNITS==="
systemctl --failed --no-legend --plain 2>/dev/null || true

echo "===OPS:KERN_CRIT==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl -k --since "{days} days ago" --no-pager -o short-iso 2>/dev/null | \
    grep -Ei 'Out of memory|oom-kill|Killed process|I/O error|Buffer I/O|EXT4-fs error|XFS.*error|ZFS.*error|segfault at|Call Trace|BUG:|hardware error|mce:|thermal.*throttl|critical temperature|temperature above threshold|nvme.*error|thin.*full|metadata.*full' | \
    grep -Eiv 'mounted filesystem|unmounting filesystem|taints kernel|regulatory\\.db|unchecked data buffer|Registered thermal governor' | \
    tail -n 200 || true
fi

echo "===OPS:JOURNAL_ERR==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl -p emerg..err --since "{days} days ago" --no-pager -o short-iso 2>/dev/null | \
    grep -Eiv 'ACPI BIOS Error|ACPI Error: AE_|ACPI Error: Aborting method|blkmapd.*rpc_pipefs|hp_bioscfg|regulatory\\.db' | \
    tail -n 600 || true
else
  tail -n 400 /var/log/syslog /var/log/messages 2>/dev/null | grep -Ei 'emerg|alert|crit|fatal|error' || true
fi

echo "===OPS:DOCKER==="
if command -v docker >/dev/null 2>&1; then
  IDS=$(docker ps -a --format '{{{{.ID}}}}' 2>/dev/null || true)
  if [ -n "$IDS" ]; then
    docker inspect $IDS 2>/dev/null || true
  fi
fi
echo "===OPS:END==="
'''


def sh(cmd, input_text=None, timeout=60):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def pvesh_json(path_args, timeout=20):
    r = sh(["pvesh", "get"] + path_args + ["--output-format", "json"], timeout=timeout)
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout)
    except Exception:
        return None


def make_event_id(prefix: str, key: str) -> str:
    digest = hashlib.sha1(key.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{prefix}-{digest}"


def normalize_log_line(line: str) -> str:
    # Strip leading ISO timestamp and hostname
    s = re.sub(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\s+\S+\s+', '', line.strip())
    s = re.sub(r'\[\d+\]', '[PID]', s)
    s = re.sub(r'\b0x[0-9a-fA-F]+\b', '0xHEX', s)
    s = re.sub(r'\bpid[= ]\d+\b', 'pid=N', s, flags=re.I)
    s = re.sub(r'\bport \d+\b', 'port N', s)
    return s.strip()[:200]


def summarize_log_lines(raw: str, max_patterns: int = 8):
    counts = Counter()
    latest_sample = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("-- "):
            continue
        norm = normalize_log_line(line)
        if not norm:
            continue
        counts[norm] += 1
        latest_sample[norm] = line[:260]
    return [
        {"count": cnt, "pattern": pat, "latest_sample": latest_sample[pat]}
        for pat, cnt in counts.most_common(max_patterns)
    ]


def parse_kv_config(raw: str) -> dict:
    cfg = {}
    for line in raw.splitlines():
        if line.startswith("["):
            break  # snapshot section
        if ":" in line:
            k, v = line.split(":", 1)
            cfg[k.strip()] = v.strip()
    return cfg


def parse_probe(raw: str) -> dict:
    sections = {}
    cur = None
    buf = []
    for line in raw.splitlines():
        if line.startswith("===OPS:") and line.endswith("==="):
            if cur is not None:
                sections[cur] = "\n".join(buf)
            cur = line[7:-3]
            buf = []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        sections[cur] = "\n".join(buf)

    h_lines = sections.get("HOST", "").splitlines()
    hostname = h_lines[0].strip() if h_lines else "unknown"
    kernel = h_lines[1].strip() if len(h_lines) > 1 else ""
    try:
        uptime_h = round(int(h_lines[2].strip()) / 3600.0, 1) if len(h_lines) > 2 else 0.0
    except ValueError:
        uptime_h = 0.0

    m_lines = sections.get("METRICS", "").splitlines()
    load_avg = m_lines[0].strip() if m_lines else ""
    mem = {}
    disk_pct = 0.0
    disk_avail_gb = None
    for line in m_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            try:
                mem[k.strip()] = int(v.strip().split()[0])
            except Exception:
                pass
        elif "/" in line:
            parts = line.split()
            if len(parts) >= 5:
                try:
                    disk_avail_gb = round(int(parts[3]) / (1024 * 1024), 1)
                except ValueError:
                    pass
                for p in parts:
                    if p.endswith("%"):
                        try:
                            disk_pct = float(p.rstrip("%"))
                        except ValueError:
                            pass

    mem_total = mem.get("MemTotal", 0)
    mem_avail = mem.get("MemAvailable", mem.get("MemFree", 0))
    mem_pct = round((mem_total - mem_avail) * 100.0 / mem_total, 1) if mem_total > 0 else 0.0

    failed_units = [
        ln.split()[0]
        for ln in sections.get("FAILED_UNITS", "").splitlines()
        if ln.strip()
    ]

    kern_crit = summarize_log_lines(sections.get("KERN_CRIT", ""), max_patterns=8)
    journal_err = summarize_log_lines(sections.get("JOURNAL_ERR", ""), max_patterns=8)

    docker_issues = []
    docker_raw = sections.get("DOCKER", "").strip()
    if docker_raw.startswith("["):
        try:
            for c in json.loads(docker_raw):
                name = c.get("Name", "").lstrip("/")
                image = (c.get("Config") or {}).get("Image", "")
                st = c.get("State") or {}
                status = st.get("Status", "")
                exit_code = st.get("ExitCode", 0)
                oom = bool(st.get("OOMKilled", False))
                health = ((st.get("Health") or {}).get("Status") or "")
                restarts = int(c.get("RestartCount", 0) or 0)

                reasons = []
                if oom:
                    reasons.append("OOMKilled=true")
                if status != "running" and exit_code != 0:
                    reasons.append(f"status={status} (exit_code={exit_code})")
                if health and health not in ("healthy", "starting"):
                    reasons.append(f"health={health}")
                if restarts >= 3:
                    reasons.append(f"restart_count={restarts}")

                if reasons:
                    docker_issues.append({
                        "container": name,
                        "image": image,
                        "reasons": reasons,
                    })
        except Exception:
            pass

    return {
        "hostname": hostname,
        "kernel": kernel,
        "uptime_hours": uptime_h,
        "load_avg": load_avg,
        "mem_used_pct": mem_pct,
        "disk_used_pct": disk_pct,
        "disk_avail_gb": disk_avail_gb,
        "failed_units": failed_units,
        "kernel_criticals": kern_crit,
        "journal_errors": journal_err,
        "docker_issues": docker_issues,
    }


def probe_host(probe_script: str):
    r = sh(["sh", "-s"], input_text=probe_script, timeout=55)
    if "===OPS:END===" not in r.stdout:
        return {"error": (r.stderr or "Host probe failed").strip()[:250]}
    return parse_probe(r.stdout)


def probe_lxc(vmid: str, probe_script: str):
    r = sh(["pct", "exec", str(vmid), "--", "sh", "-s"], input_text=probe_script, timeout=55)
    if "===OPS:END===" not in r.stdout:
        return {"error": (r.stderr or f"pct exec {vmid} failed").strip()[:250]}
    return parse_probe(r.stdout)


def probe_vm(vmid: str, probe_script: str):
    b64 = base64.b64encode(probe_script.encode("utf-8")).decode("ascii")
    r = sh(
        ["qm", "guest", "exec", str(vmid), "--timeout", "45", "--", "sh", "-c", f"echo {b64} | base64 -d | sh"],
        timeout=55,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return {"error": (r.stderr or f"qm guest exec {vmid} failed").strip()[:250]}
    try:
        data = json.loads(r.stdout.strip())
    except Exception:
        return {"error": f"Invalid JSON from qm guest exec {vmid}"}
    out = data.get("out-data") or ""
    if "===OPS:END===" not in out:
        return {"error": (data.get("err-data") or f"Guest probe failed on VM {vmid}").strip()[:250]}
    return parse_probe(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=7, help="Lookback window in days")
    args = ap.parse_args()
    days = max(1, min(args.days, 30))

    now_ts = int(time.time())
    cutoff_ts = now_ts - (days * 86400)
    collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    node_name = sh(["hostname"], timeout=5).stdout.strip() or "pve"

    events = []
    probe_script = build_guest_probe(days)

    # 1. Failed Proxmox tasks within lookback window
    failed_tasks = pvesh_json([f"/nodes/{node_name}/tasks", "--errors", "1", "--limit", "50"]) or []
    recent_failed_tasks = [
        t for t in failed_tasks
        if int(t.get("endtime") or t.get("starttime") or 0) >= cutoff_ts
    ]
    for t in recent_failed_tasks[:8]:
        upid = t.get("upid", "")
        ttype = t.get("type", "task")
        tid = t.get("id") or node_name
        status = t.get("status", "ERROR")
        ts_iso = datetime.datetime.fromtimestamp(
            int(t.get("endtime") or t.get("starttime") or now_ts),
            tz=datetime.timezone.utc,
        ).strftime("%Y-%m-%d %H:%M UTC")
        log_entries = pvesh_json([f"/nodes/{node_name}/tasks/{upid}/log", "--limit", "30"]) or []
        tail_lines = [entry.get("t", "") for entry in log_entries[-10:] if entry.get("t")]
        events.append({
            "event_id": make_event_id("pve-task", upid or f"{ttype}-{tid}-{ts_iso}"),
            "event_type": "alert",
            "source": f"proxmox-task-{ttype}",
            "host": f"{node_name} ({tid})" if tid != node_name else node_name,
            "title": f"Tarea Proxmox fallida ({ttype} en {tid}): {status}",
            "raw_message": f"[{ts_iso}] UPID={upid} | status={status} | últimas líneas log: {' || '.join(tail_lines)[:900]}",
        })

    # 2. Storage pools, LVM-thin metadata & physical disk SMART / NVMe wearout
    storages = pvesh_json([f"/nodes/{node_name}/storage"]) or []
    backup_storages = []
    healthy_storages = []
    for st in storages:
        st_name = st.get("storage", "unknown")
        if not st.get("enabled", 1):
            continue
        content_types = (st.get("content") or "").split(",")
        if "backup" in content_types:
            backup_storages.append(st_name)
        if not st.get("active", 1):
            events.append({
                "event_id": make_event_id("pve-st-down", st_name),
                "event_type": "alert",
                "source": "proxmox-storage",
                "host": node_name,
                "title": f"Storage Proxmox inactivo: {st_name}",
                "raw_message": f"El pool de almacenamiento '{st_name}' (tipo={st.get('type')}) está habilitado pero reporta active=0.",
            })
            continue
        frac = float(st.get("used_fraction") or 0.0)
        pct = round(frac * 100.0, 1)
        healthy_storages.append(f"{st_name}:{pct}%")
        if pct >= 75.0:
            avail_gb = round(int(st.get("avail") or 0) / (1024 ** 3), 1)
            events.append({
                "event_id": make_event_id("pve-st-cap", f"{st_name}-{int(pct // 5)}"),
                "event_type": "alert",
                "source": "proxmox-storage",
                "host": node_name,
                "title": f"Almacenamiento Proxmox '{st_name}' al {pct}% ({avail_gb} GiB libres)",
                "raw_message": f"Storage '{st_name}' (tipo={st.get('type')}) usa {pct}% de su capacidad ({avail_gb} GiB disponibles).",
            })

    # Check LVM thin-pool data/metadata %
    lvs_res = sh(["lvs", "--noheadings", "--nosuffix", "--units", "g", "-o", "lv_name,vg_name,lv_attr,data_percent,metadata_percent"], timeout=10)
    if lvs_res.returncode == 0:
        for line in lvs_res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[2].startswith("t"):
                lv_name, vg_name, _, data_p, meta_p = parts[:5]
                try:
                    dp = float(data_p)
                    mp = float(meta_p)
                    if dp >= 80.0 or mp >= 70.0:
                        events.append({
                            "event_id": make_event_id("pve-lvmthin", f"{vg_name}-{lv_name}"),
                            "event_type": "alert",
                            "source": "proxmox-lvmthin",
                            "host": node_name,
                            "title": f"LVM-Thin {vg_name}/{lv_name} con uso alto (data={dp}%, metadata={mp}%)",
                            "raw_message": f"Thin pool {vg_name}/{lv_name}: data_percent={dp}%, metadata_percent={mp}%. Si metadata llega al 100% los volúmenes entran en solo-lectura.",
                        })
                except ValueError:
                    pass

    # Physical disks SMART & NVMe wearout
    disks = pvesh_json([f"/nodes/{node_name}/disks/list"]) or []
    healthy_disks = []
    for d in disks:
        dev = d.get("devpath", "/dev/unknown")
        model = d.get("model", "disk")
        health = str(d.get("health") or "UNKNOWN")
        wearout = d.get("wearout")
        healthy_disks.append(f"{dev}({health}, vida={wearout}%)")
        if health not in ("PASSED", "OK"):
            events.append({
                "event_id": make_event_id("pve-smart", f"{dev}-{health}"),
                "event_type": "alert",
                "source": "proxmox-smart",
                "host": node_name,
                "title": f"Alerta SMART en disco físico {dev} ({model}): {health}",
                "raw_message": f"Disco {dev} ({model}, S/N {d.get('serial')}) reporta estado SMART '{health}' y vida restante={wearout}%.",
            })
        elif isinstance(wearout, (int, float)) and 0 <= wearout <= 20:
            events.append({
                "event_id": make_event_id("pve-wearout", dev),
                "event_type": "alert",
                "source": "proxmox-smart",
                "host": node_name,
                "title": f"Desgaste elevado en SSD/NVMe {dev} ({model}): {wearout}% vida restante",
                "raw_message": f"El SSD/NVMe {dev} ({model}) tiene solo {wearout}% de vida útil restante (wearout Proxmox).",
            })

    # 3. Discover LXCs and VMs + check autostart (`onboot: 1`) vs stopped
    lxcs = []
    r_pct = sh(["pct", "list"], timeout=10)
    for line in r_pct.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            vmid = parts[0]
            status = parts[1]
            name = parts[-1] if len(parts) >= 3 else f"lxc-{vmid}"
            cfg = parse_kv_config(sh(["pct", "config", vmid], timeout=8).stdout)
            onboot = cfg.get("onboot", "0") == "1"
            lxcs.append({"vmid": vmid, "name": name, "status": status, "onboot": onboot, "type": "lxc"})

    vms = []
    r_qm = sh(["qm", "list"], timeout=10)
    for line in r_qm.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            vmid, name, status = parts[0], parts[1], parts[2]
            cfg = parse_kv_config(sh(["qm", "config", vmid], timeout=8).stdout)
            onboot = cfg.get("onboot", "0") == "1"
            vms.append({"vmid": vmid, "name": name, "status": status, "onboot": onboot, "type": "qemu-vm"})

    all_guests = lxcs + vms
    for g in all_guests:
        if g["onboot"] and g["status"] != "running":
            events.append({
                "event_id": make_event_id("pve-guest-down", f"{g['type']}-{g['vmid']}"),
                "event_type": "alert",
                "source": "proxmox-ha-watch",
                "host": f"{node_name} / {g['type']}-{g['vmid']} ({g['name']})",
                "title": f"Máquina con autostart (onboot=1) detenida: {g['type']}-{g['vmid']} ({g['name']})",
                "raw_message": f"El guest {g['type']} {g['vmid']} ({g['name']}) tiene onboot=1 pero su estado actual es '{g['status']}'.",
            })

    # 4. Check backup schedule & recent vzdump backups for production (onboot=1 / running) guests
    backup_jobs = pvesh_json(["/cluster/backup"]) or []
    recent_backed_vmids = set()
    for bst in backup_storages:
        bfiles = pvesh_json([f"/nodes/{node_name}/storage/{bst}/content", "--content", "backup"]) or []
        for bf in bfiles:
            ctime = int(bf.get("ctime") or 0)
            vmid = str(bf.get("vmid") or "")
            if ctime >= (now_ts - 8 * 86400) and vmid:
                recent_backed_vmids.add(vmid)

    unbacked_prod = [
        f"{g['type']}-{g['vmid']} ({g['name']})"
        for g in all_guests
        if (g["status"] == "running" or g["onboot"]) and str(g["vmid"]) not in recent_backed_vmids
    ]
    if not backup_jobs or unbacked_prod:
        events.append({
            "event_id": make_event_id("pve-backup-gap", ",".join(sorted(unbacked_prod)) or "no-jobs"),
            "event_type": "warning",
            "source": "proxmox-vzdump",
            "host": node_name,
            "title": f"Sin copias vzdump recientes para {len(unbacked_prod)} máquinas activas (jobs programados: {len(backup_jobs)})",
            "raw_message": (
                f"Jobs de backup en /cluster/backup: {len(backup_jobs)}. "
                f"Storages con soporte backup: {', '.join(backup_storages) or 'ninguno'}. "
                f"Máquinas activas sin backup en los últimos 8 días: {', '.join(unbacked_prod)}."
            ),
        })

    # 5. Probe host + running guests for 7-day operational errors
    targets = [{"id": "pve-host", "name": node_name, "kind": "host", "vmid": None}]
    for g in lxcs:
        if g["status"] == "running":
            targets.append({"id": f"lxc-{g['vmid']}", "name": g["name"], "kind": "lxc", "vmid": g["vmid"]})
    for g in vms:
        if g["status"] == "running":
            targets.append({"id": f"vm-{g['vmid']}", "name": g["name"], "kind": "vm", "vmid": g["vmid"]})

    machines_probed = []
    for tgt in targets:
        label = f"{tgt['id']} ({tgt['name']})"
        if tgt["kind"] == "host":
            res = probe_host(probe_script)
        elif tgt["kind"] == "lxc":
            res = probe_lxc(tgt["vmid"], probe_script)
        else:
            res = probe_vm(tgt["vmid"], probe_script)

        if "error" in res:
            events.append({
                "event_id": make_event_id("probe-err", tgt["id"]),
                "event_type": "warning",
                "source": "proxmox-guest-probe",
                "host": label,
                "title": f"No se pudo sondear internamente {label}",
                "raw_message": res["error"],
            })
            continue

        machines_probed.append({
            "machine": label,
            "uptime_hours": res["uptime_hours"],
            "mem_used_pct": res["mem_used_pct"],
            "disk_used_pct": res["disk_used_pct"],
            "disk_avail_gb": res["disk_avail_gb"],
        })

        # Disk saturation
        if res["disk_used_pct"] >= 75.0:
            sev_type = "alert" if res["disk_used_pct"] >= 88.0 else "warning"
            events.append({
                "event_id": make_event_id("disk-cap", f"{tgt['id']}-{int(res['disk_used_pct'] // 5)}"),
                "event_type": sev_type,
                "source": "proxmox-disk-monitor",
                "host": label,
                "title": f"Disco raíz al {res['disk_used_pct']}% en {label} ({res['disk_avail_gb']} GiB libres)",
                "raw_message": (
                    f"{label} tiene el filesystem raíz '/' al {res['disk_used_pct']}% de uso "
                    f"(quedan {res['disk_avail_gb']} GiB disponibles). RAM actual: {res['mem_used_pct']}%."
                ),
            })

        # Memory saturation
        if res["mem_used_pct"] >= 88.0:
            events.append({
                "event_id": make_event_id("mem-cap", tgt["id"]),
                "event_type": "alert" if res["mem_used_pct"] >= 94.0 else "warning",
                "source": "proxmox-mem-monitor",
                "host": label,
                "title": f"Uso de RAM elevado ({res['mem_used_pct']}%) en {label}",
                "raw_message": f"{label} consume {res['mem_used_pct']}% de RAM (loadavg: {res['load_avg']}).",
            })

        # Failed systemd units
        if res["failed_units"]:
            units_str = ", ".join(res["failed_units"][:8])
            events.append({
                "event_id": make_event_id("systemd-fail", f"{tgt['id']}-{units_str}"),
                "event_type": "alert",
                "source": "systemd-monitor",
                "host": label,
                "title": f"Servicios systemd en estado FAILED en {label}: {units_str}",
                "raw_message": f"Unidades systemd fallidas activas en {label}: {units_str}.",
            })

        # Kernel / OOM / FS critical logs
        if res["kernel_criticals"]:
            total_k = sum(x["count"] for x in res["kernel_criticals"])
            details = " || ".join(f"({x['count']}x) {x['latest_sample']}" for x in res["kernel_criticals"][:5])
            events.append({
                "event_id": make_event_id("kern-crit", f"{tgt['id']}-{res['kernel_criticals'][0]['pattern']}"),
                "event_type": "alert",
                "source": "kernel-journal",
                "host": label,
                "title": f"Eventos críticos de kernel/OOM/FS en {label} ({total_k} en {days}d)",
                "raw_message": details[:1000],
            })

        # Docker container issues
        if res["docker_issues"]:
            c_names = ", ".join(x["container"] for x in res["docker_issues"])
            details = " || ".join(
                f"{x['container']} [{x['image']}]: {', '.join(x['reasons'])}"
                for x in res["docker_issues"]
            )
            events.append({
                "event_id": make_event_id("docker-err", f"{tgt['id']}-{c_names}"),
                "event_type": "alert",
                "source": "docker-health",
                "host": label,
                "title": f"Contenedores Docker con fallos/reinicios en {label}: {c_names}",
                "raw_message": details[:900],
            })

        # Journal emerg..err errors (grouped per machine so Ollama gets full context cleanly without token spam)
        if res["journal_errors"]:
            total_e = sum(x["count"] for x in res["journal_errors"])
            details = " || ".join(f"({x['count']}x) {x['latest_sample']}" for x in res["journal_errors"][:6])
            events.append({
                "event_id": make_event_id("journal-err", f"{tgt['id']}-{res['journal_errors'][0]['pattern']}"),
                "event_type": "warning",
                "source": "systemd-journal-err",
                "host": label,
                "title": f"Errores en journalctl (emerg..err) en {label}: {len(res['journal_errors'])} patrones ({total_e} líneas en {days}d)",
                "raw_message": details[:1100],
            })

    # Always emit 1 deterministic heartbeat summarizing healthy checks
    events.insert(0, {
        "event_id": f"hb-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')}",
        "event_type": "heartbeat",
        "source": "proxmox-health-heartbeat",
        "host": node_name,
        "title": f"Heartbeat semanal Proxmox OK ({len(machines_probed)} máquinas sondeadas)",
        "raw_message": (
            f"Sondeo de {days} días completado en {node_name}. "
            f"Máquinas activas revisadas: {len(machines_probed)}. "
            f"Storages: {', '.join(healthy_storages)}. "
            f"Discos SMART: {', '.join(healthy_disks)}."
        ),
    })

    out = {
        "collected_at": collected_at,
        "proxmox_host": node_name,
        "lookback_days": days,
        "machines_probed": machines_probed,
        "total_events": len(events),
        "actionable_events_count": sum(1 for e in events if e["event_type"] != "heartbeat"),
        "events": events,
    }
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
