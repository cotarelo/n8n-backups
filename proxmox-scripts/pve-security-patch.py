#!/usr/bin/env python3
"""
Proxmox VE Restricted Guest Security Patcher (/usr/local/sbin/pve-security-patch.py)
Invoked via forced SSH command in /root/.ssh/authorized_keys.
Reads target ONLY from SSH_ORIGINAL_COMMAND (or sys.argv when tested locally as root)
against a strict whitelist:
  - "patch lxc-<id>"
  - "patch vm-<id>"
  - "patch all"
  - "dry-run lxc-<id>" | "dry-run vm-<id>" | "dry-run all"

Safety guarantees:
  1. NEVER patches the Proxmox hypervisor host (pve-host is strictly excluded).
  2. Upgrades ONLY packages on the guest that come from Debian-Security (-security)
     or fix real CVEs according to OSV.dev (CVEs(installed) - CVEs(candidate)).
  3. Uses `apt-get install --only-upgrade -y` with `--force-confdef --force-confold`.
  4. On lxc-100 (n8n host), excludes docker/containerd packages so n8n does not kill itself mid-run.
  5. Serializes concurrent runs with flock (/run/pve-security-patch.lock).
"""

import base64
import datetime
import fcntl
import json
import os
import re
import subprocess
import sys
import urllib.request

PKG_NAME_RE = re.compile(r'^[a-z0-9][a-z0-9+.-]+(?::[a-z0-9]+)?$')
CMD_RE = re.compile(r'^(patch|dry-run)\s+(all|lxc-\d{1,5}|vm-\d{1,5})$')

# Never auto-upgrade Docker runtime inside LXC 100 while n8n is executing inside Docker
N8N_LXC_ID = "100"
DOCKER_PROTECTED_PKGS = {
    "docker-ce", "docker-ce-cli", "docker.io", "containerd", "containerd.io",
    "docker-buildx-plugin", "docker-compose-plugin", "docker-ce-rootless-extras"
}

DISCOVER_SH = r'''
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
echo "===SEC:OS==="
cat /etc/os-release 2>/dev/null || true
echo "===SEC:DPKG==="
dpkg-query -W -f='${binary:Package}\t${Source}\t${Version}\n' 2>/dev/null || true
echo "===SEC:APT==="
DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ' || true
echo "===SEC:END==="
'''


def sh(cmd, input_text=None, timeout=180):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def exec_in_guest(guest_type: str, vmid: str, script: str, timeout: int = 300):
    if guest_type == "lxc":
        r = sh(["pct", "exec", vmid, "--", "sh", "-s"], input_text=script, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    elif guest_type == "vm":
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        remote_cmd = f"echo {b64} | base64 -d | sh"
        qtimeout = max(30, min(timeout - 10, 600))
        r = sh(["qm", "guest", "exec", vmid, "--timeout", str(qtimeout), "--", "sh", "-c", remote_cmd], timeout=timeout)
        if r.returncode != 0 or not r.stdout.strip():
            return 1, "", (r.stderr or f"qm guest exec {vmid} failed")
        wrapper = json.loads(r.stdout.strip())
        return wrapper.get("exitcode", 1), (wrapper.get("out-data") or ""), (wrapper.get("err-data") or "")
    raise ValueError(f"Unsupported guest_type: {guest_type}")


def list_running_guests():
    guests = []
    r_lxc = sh(["pct", "list"], timeout=10)
    for line in r_lxc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "running":
            vmid = parts[0]
            name = parts[-1] if len(parts) >= 3 else f"lxc-{vmid}"
            guests.append({"machine_id": f"lxc-{vmid}", "type": "lxc", "vmid": vmid, "name": name})

    r_qm = sh(["qm", "list"], timeout=10)
    for line in r_qm.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "running":
            guests.append({"machine_id": f"vm-{parts[0]}", "type": "vm", "vmid": parts[0], "name": parts[1]})
    return guests


def query_osv_fixed_sources(eco: str, candidates: list) -> dict:
    """Returns {source_pkg: sorted_cve_list} where CVEs(installed) - CVEs(candidate) is non-empty."""
    pair_set = set()
    for c in candidates:
        pair_set.add((eco, c["source_package"], c["installed_version"]))
        pair_set.add((eco, c["source_package"], c["candidate_version"]))
    pairs = sorted(pair_set)
    if not pairs:
        return {}

    queries = [{"package": {"name": p[1], "ecosystem": p[0]}, "version": p[2]} for p in pairs[:950]]
    pairs = pairs[:950]
    try:
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": queries}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            results = json.loads(resp.read().decode("utf-8")).get("results", [])
    except Exception:
        return {}

    vmap = {
        pairs[i]: {v.get("id", "") for v in (results[i].get("vulns") or []) if v.get("id")}
        for i in range(min(len(pairs), len(results)))
    }
    fixed_by_src = {}
    for c in candidates:
        spkg = c["source_package"]
        i_set = vmap.get((eco, spkg, c["installed_version"]), set())
        c_set = vmap.get((eco, spkg, c["candidate_version"]), set())
        diff = sorted(x.replace("DEBIAN-CVE-", "CVE-") for x in (i_set - c_set))
        if diff:
            fixed_by_src[spkg] = diff
    return fixed_by_src


def patch_one_guest(guest: dict, dry_run: bool = False) -> dict:
    gtype = guest["type"]
    vmid = guest["vmid"]
    mid = guest["machine_id"]
    name = guest["name"]

    rc, out, err = exec_in_guest(gtype, vmid, DISCOVER_SH, timeout=90)
    if "===SEC:END===" not in out:
        return {
            "machine_id": mid,
            "name": name,
            "status": "error",
            "error": (err or "No se pudo inspeccionar paquetes en la máquina")[:300]
        }

    sections = {}
    cur = None
    buf = []
    for line in out.splitlines():
        if line.startswith("===SEC:") and line.endswith("==="):
            if cur is not None:
                sections[cur] = "\n".join(buf)
            cur = line[7:-3]
            buf = []
        elif cur is not None:
            buf.append(line)

    os_info = {}
    for line in sections.get("OS", "").splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            os_info[k] = v.strip('"')
    eco = f"Debian:{os_info.get('VERSION_ID', '13')}" if os_info.get("ID") == "debian" else "Debian"

    src_map = {}
    for line in sections.get("DPKG", "").splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            b = parts[0].split(":")[0]
            s = parts[1].split(" ")[0] if parts[1] else b
            src_map[b] = s

    upgradable = []
    for line in sections.get("APT", "").splitlines():
        if line.startswith("Inst "):
            m = re.match(r'^Inst\s+(\S+)\s+\[([^\]]+)\]\s+\(([^\s\)]+)\s+([^\)]+)\)', line)
            if m:
                pkg, inst_v, cand_v, origin = m.groups()
                base_pkg = pkg.split(":")[0]
                if not PKG_NAME_RE.match(pkg):
                    continue
                upgradable.append({
                    "package": pkg,
                    "base_package": base_pkg,
                    "source_package": src_map.get(base_pkg, base_pkg),
                    "installed_version": inst_v,
                    "candidate_version": cand_v,
                    "is_security_repo": bool(re.search(r'security', origin, re.I))
                })

    fixed_sources = query_osv_fixed_sources(eco, upgradable)

    selected = []
    skipped_protected = []
    cves_resolved = set()
    for u in upgradable:
        spkg = u["source_package"]
        has_cve = spkg in fixed_sources
        if u["is_security_repo"] or has_cve:
            if gtype == "lxc" and vmid == N8N_LXC_ID and u["base_package"] in DOCKER_PROTECTED_PKGS:
                skipped_protected.append(u["package"])
                continue
            selected.append(u)
            for cve in fixed_sources.get(spkg, []):
                cves_resolved.add(cve)

    if not selected:
        return {
            "machine_id": mid,
            "name": name,
            "status": "up_to_date",
            "dry_run": dry_run,
            "upgraded_count": 0,
            "upgraded_packages": [],
            "skipped_protected": skipped_protected,
            "cves_addressed_count": 0,
            "reboot_required": False
        }

    pkg_list = [u["package"] for u in selected]
    if dry_run:
        return {
            "machine_id": mid,
            "name": name,
            "status": "dry_run_ok",
            "dry_run": True,
            "upgraded_count": len(pkg_list),
            "upgraded_packages": [f"{u['package']} ({u['installed_version']} -> {u['candidate_version']})" for u in selected[:25]],
            "skipped_protected": skipped_protected,
            "cves_addressed_count": len(cves_resolved),
            "reboot_required": False
        }

    quoted_pkgs = " ".join(pkg_list)
    upgrade_sh = f"""
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
export APT_LISTCHANGES_FRONTEND=none
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

apt-get install --only-upgrade -y \\
  -o Dpkg::Options::="--force-confdef" \\
  -o Dpkg::Options::="--force-confold" \\
  -- {quoted_pkgs}
APT_RC=$?
echo "===APT_RC:$APT_RC==="
if [ -f /var/run/reboot-required ]; then
  echo "===REBOOT:yes==="
else
  echo "===REBOOT:no==="
fi
REM=$(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ' | grep -ic 'security' || true)
echo "===REM_SEC:$REM==="
"""
    u_rc, u_out, u_err = exec_in_guest(gtype, vmid, upgrade_sh, timeout=420)
    apt_rc_m = re.search(r'===APT_RC:(\d+)===', u_out)
    apt_rc = int(apt_rc_m.group(1)) if apt_rc_m else u_rc
    reboot_req = "===REBOOT:yes===" in u_out
    rem_m = re.search(r'===REM_SEC:(\d+)===', u_out)
    rem_sec = int(rem_m.group(1)) if rem_m else 0

    return {
        "machine_id": mid,
        "name": name,
        "status": "patched" if apt_rc == 0 else "error",
        "dry_run": False,
        "apt_exit_code": apt_rc,
        "upgraded_count": len(pkg_list) if apt_rc == 0 else 0,
        "upgraded_packages": [f"{u['package']} ({u['candidate_version']})" for u in selected[:25]],
        "source_packages": sorted({u["source_package"] for u in selected}),
        "skipped_protected": skipped_protected,
        "cves_addressed_count": len(cves_resolved),
        "remaining_security_repo_updates": rem_sec,
        "reboot_required": reboot_req,
        "error": None if apt_rc == 0 else (u_err or u_out)[-400:]
    }


def main():
    raw_cmd = os.environ.get("SSH_ORIGINAL_COMMAND", "").strip()
    if not raw_cmd and len(sys.argv) > 1:
        raw_cmd = " ".join(sys.argv[1:]).strip()

    # n8n's SSH node (node-ssh) prepends `cd "/" ; ` or `cd '/' && ` when cwd="/" is set
    cleaned_cmd = re.sub(r'^cd\s+[\'"]?/[\'"]?\s*(?:;|&&)\s*', '', raw_cmd).strip()

    m = CMD_RE.match(cleaned_cmd)
    if not m:
        print(json.dumps({
            "ok": False,
            "error": "Comando no permitido. Formato válido: 'patch lxc-<id>', 'patch vm-<id>' o 'patch all' (pve-host excluido por seguridad)."
        }, ensure_ascii=False))
        sys.exit(1)

    action, target = m.groups()
    dry_run = (action == "dry-run")

    os.makedirs("/run", exist_ok=True)
    lock_f = open("/run/pve-security-patch.lock", "w")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX)
    except Exception:
        pass

    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    running = list_running_guests()
    by_id = {g["machine_id"]: g for g in running}

    if target == "all":
        targets = running
    else:
        if target not in by_id:
            print(json.dumps({
                "ok": False,
                "target": target,
                "error": f"La máquina {target} no existe o no está en ejecución (running)."
            }, ensure_ascii=False))
            sys.exit(1)
        targets = [by_id[target]]

    results = [patch_one_guest(g, dry_run=dry_run) for g in targets]
    all_ok = all(r.get("status") in ("patched", "up_to_date", "dry_run_ok") for r in results)

    print(json.dumps({
        "ok": all_ok,
        "action": action,
        "target": target,
        "executed_at": started,
        "pve_host_note": "Host PVE excluido intencionadamente (actualizar manualmente con apt dist-upgrade).",
        "results": results
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
