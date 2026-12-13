#!/usr/bin/env python3
"""
Sincroniza y respalda workflows de n8n + scripts de Proxmox hacia Git (con redacción automática de secretos).

Modos de conexión soportados:
  1. Directamente DENTRO del servidor donde corre n8n (--local o N8N_LOCAL=1):
       python3 sync-n8n-backup.py --local --push
     (Si n8n corre sin Docker en systemd/npm, añade N8N_USE_DOCKER=0).
  2. Desde tu Mac hacia Proxmox LXC (por defecto actual):
       python3 sync-n8n-backup.py --push
  3. Desde tu Mac hacia el nuevo servidor n8n por SSH:
       N8N_DIRECT_SSH="usuario@ip-nuevo-server" python3 sync-n8n-backup.py --push

Uso:
  python3 sync-n8n-backup.py           # Exporta, limpia secretos y muestra cambios
  python3 sync-n8n-backup.py --push    # Exporta, limpia secretos, hace git commit y git push
"""

import argparse
import datetime
import glob
import json
import os
import re
import subprocess
import sys

REPO_DIR = os.path.dirname(os.path.abspath(__file__))
WORKFLOWS_DIR = os.path.join(REPO_DIR, "workflows")
SCRIPTS_DIR = os.path.join(REPO_DIR, "proxmox-scripts")

SENSITIVE_NAME_RE = re.compile(
    r'(token|secret|password|passwd|api_?key|private_?key|bearer|auth_?key|access_?key)',
    re.IGNORECASE,
)
TG_TOKEN_RE = re.compile(r'\b\d{8,12}:[A-Za-z0-9_-]{30,}\b')
SK_TOKEN_RE = re.compile(r'\bsk-[A-Za-z0-9_-]{20,}\b')
PEM_KEY_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----'
)


def slugify(text: str) -> str:
    s = text.lower()
    s = re.sub(r'[^a-z0-9]+', '-', s).strip('-')
    return s[:60] or "workflow"


def scrub_string(val: str) -> str:
    val = TG_TOKEN_RE.sub("__REDACTED_TELEGRAM_BOT_TOKEN__", val)
    val = SK_TOKEN_RE.sub("__REDACTED_API_KEY__", val)
    val = PEM_KEY_RE.sub("__REDACTED_PRIVATE_KEY__", val)
    return val


def sanitize_obj(obj, parent_key: str = ""):
    if isinstance(obj, dict):
        # Special case: n8n Set node assignment entry {"name": "...", "value": "..."}
        if "name" in obj and "value" in obj and isinstance(obj.get("name"), str):
            field_name = obj["name"]
            val = obj["value"]
            if (
                isinstance(val, str)
                and val.strip()
                and not val.strip().startswith("={{")
                and SENSITIVE_NAME_RE.search(field_name)
            ):
                new_d = dict(obj)
                new_d["value"] = "__REDACTED__"
                return {k: (v if k == "value" else sanitize_obj(v, k)) for k, v in new_d.items()}

        out = {}
        for k, v in obj.items():
            if (
                isinstance(v, str)
                and v.strip()
                and not v.strip().startswith("={{")
                and SENSITIVE_NAME_RE.search(str(k))
                and k not in ("type", "name", " genericAuthType", "authentication")
            ):
                out[k] = "__REDACTED__"
            else:
                out[k] = sanitize_obj(v, str(k))
        return out
    elif isinstance(obj, list):
        return [sanitize_obj(x, parent_key) for x in obj]
    elif isinstance(obj, str):
        return scrub_string(obj)
    return obj


def assert_no_secrets(text: str, filepath: str):
    if TG_TOKEN_RE.search(text):
        raise RuntimeError(f"ALERTA: Posible token de Telegram detectado sin redactar en {filepath}")
    if SK_TOKEN_RE.search(text):
        raise RuntimeError(f"ALERTA: Posible API key 'sk-...' detectada sin redactar en {filepath}")
    if "PRIVATE KEY-----" in text and "__REDACTED_PRIVATE_KEY__" not in text:
        raise RuntimeError(f"ALERTA: Clave privada PEM detectada en {filepath}")


def fetch_workflows_json(local_mode: bool = False) -> list:
    direct_ssh = os.environ.get("N8N_DIRECT_SSH", "").strip()
    container = os.environ.get("N8N_CONTAINER", "n8n").strip()
    pve_ssh = os.environ.get("PVE_SSH", "root@192.168.31.253").strip()
    lxc_id = os.environ.get("N8N_LXC_ID", "100").strip()
    use_docker = os.environ.get("N8N_USE_DOCKER", "1").strip() != "0"

    if local_mode or os.environ.get("N8N_LOCAL", "") == "1":
        if use_docker:
            cmd = ["docker", "exec", container, "n8n", "export:workflow", "--all"]
        else:
            cmd = ["n8n", "export:workflow", "--all"]
    elif direct_ssh:
        remote_exec = f"docker exec {container} n8n export:workflow --all" if use_docker else "n8n export:workflow --all"
        cmd = ["ssh", "-o", "BatchMode=yes", direct_ssh, remote_exec]
    else:
        cmd = [
            "ssh", "-o", "BatchMode=yes", pve_ssh,
            f"pct exec {lxc_id} -- docker exec {container} n8n export:workflow --all"
        ]

    r = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"Error exportando workflows de n8n:\n{r.stderr or r.stdout}")

    raw = r.stdout
    idx = raw.find("[")
    if idx == -1:
        raise RuntimeError(f"No se encontró array JSON en la salida de n8n:\n{raw[:400]}")
    return json.loads(raw[idx:])


def fetch_proxmox_scripts():
    if os.environ.get("SKIP_PVE_SCRIPTS", "") == "1":
        return []
    pve_ssh = os.environ.get("PVE_SSH", "root@192.168.31.253").strip()
    os.makedirs(SCRIPTS_DIR, exist_ok=True)
    r_ls = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", pve_ssh, "ls -1 /usr/local/sbin/pve-* 2>/dev/null || true"],
        text=True,
        capture_output=True,
        timeout=15,
    )
    remote_paths = [p.strip() for p in r_ls.stdout.splitlines() if p.strip()]
    fetched = []
    for rpath in sorted(remote_paths):
        sname = os.path.basename(rpath)
        remote = f"{pve_ssh}:{rpath}"
        local = os.path.join(SCRIPTS_DIR, sname)
        r = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", remote, local], timeout=30)
        if r.returncode == 0 and os.path.exists(local):
            with open(local, "r", encoding="utf-8") as f:
                content = scrub_string(f.read())
            assert_no_secrets(content, local)
            with open(local, "w", encoding="utf-8") as f:
                f.write(content)
            fetched.append(sname)
    return fetched


def main():
    parser = argparse.ArgumentParser(description="Backup sanitizado de workflows n8n a GitHub")
    parser.add_argument("--local", action="store_true", help="Ejecutar exportación directamente en el servidor local donde corre n8n")
    parser.add_argument("--skip-pve-scripts", action="store_true", help="No descargar scripts de Proxmox por SCP")
    parser.add_argument("--push", action="store_true", help="Hacer git add, commit y push si hay cambios")
    args = parser.parse_args()

    os.makedirs(WORKFLOWS_DIR, exist_ok=True)
    workflows = fetch_workflows_json(local_mode=args.local)

    # Limpiar archivos antiguos de workflows eliminados en n8n
    for old_f in glob.glob(os.path.join(WORKFLOWS_DIR, "*.json")):
        os.remove(old_f)

    saved_files = []
    for wf in sorted(workflows, key=lambda w: str(w.get("id", ""))):
        wf_id = wf.get("id", "unknown")
        wf_name = wf.get("name", "workflow")
        clean_wf = sanitize_obj(wf)
        fname = f"{wf_id}__{slugify(wf_name)}.json"
        fpath = os.path.join(WORKFLOWS_DIR, fname)
        serialized = json.dumps(clean_wf, ensure_ascii=False, indent=2) + "\n"
        assert_no_secrets(serialized, fpath)
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(serialized)
        saved_files.append((wf_id, wf_name, fname))

    scripts = [] if (args.skip_pve_scripts or args.local) else fetch_proxmox_scripts()

    print(f"Exportados y sanitizados {len(saved_files)} workflows:")
    for wid, wname, fname in saved_files:
        print(f"  - [{wid}] {wname} -> workflows/{fname}")
    if scripts:
        print(f"Respaldados {len(scripts)} scripts de Proxmox: {', '.join(scripts)}")

    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=REPO_DIR, text=True).strip()
    if not status:
        print("Sin cambios respecto al último commit en Git.")
        return

    print("\nCambios detectados en Git:")
    print(status)

    if args.push:
        subprocess.run(["git", "add", "-A"], cwd=REPO_DIR, check=True)
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        msg = f"backup(n8n): sync {len(saved_files)} workflows ({ts})"
        subprocess.run(["git", "commit", "-m", msg], cwd=REPO_DIR, check=True)
        subprocess.run(["git", "push", "-u", "origin", "main"], cwd=REPO_DIR, check=True)
        print("\nBackup subido correctamente a origin/main en GitHub.")


if __name__ == "__main__":
    main()
