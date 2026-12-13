# n8n Workflows & Proxmox Security Automation Backup

Repositorio privado de respaldo y control de versiones de los workflows de **n8n** y los scripts auxiliares de **Proxmox VE**, con **redacción automática de secretos** antes de cada commit.

## Estructura del repositorio

```text
.
├── sync-n8n-backup.py        # Script de backup + limpieza automática de tokens/claves
├── workflows/                # Un archivo .json individual por cada workflow de n8n
└── proxmox-scripts/          # Scripts instalados en /usr/local/sbin/ del host Proxmox
    ├── pve-security-collect.py
    └── pve-security-patch.py
```

---

## 1. Cómo actualizar el backup desde tu Mac

```bash
cd /Users/cotarelo/.gemini/antigravity/scratch/n8n-backups
python3 sync-n8n-backup.py --push
```

> **Cuando reemplaces el servidor actual de n8n por el nuevo:**  
> Si el nuevo n8n corre directamente en otra máquina por SSH (sin pasar por `pct exec 100` en Proxmox), basta con exportar `N8N_DIRECT_SSH`:
> ```bash
> N8N_DIRECT_SSH="usuario@ip-nuevo-n8n" N8N_CONTAINER="n8n" python3 sync-n8n-backup.py --push
> ```

---

## 2. Guía rápida para migrar al nuevo servidor de n8n

Cuando tengas el nuevo servidor de n8n levantado:

### Paso A — Importar todos los workflows de golpe
Copia la carpeta `workflows/` al nuevo servidor (o dentro del contenedor de n8n) y ejecuta:

```bash
docker cp workflows n8n:/tmp/workflows
docker exec n8n n8n import:workflow --separate --input=/tmp/workflows --projectId=<TU_PROJECT_ID>
docker exec -u 0 n8n rm -rf /tmp/workflows
```

*(Para ver tu `projectId` o `userId` en el nuevo servidor puedes usar `n8n import:workflow --separate --input=/tmp/workflows --userId=<TU_USER_ID>`).*

### Paso B — Reconectar las 3 credenciales en la interfaz del nuevo n8n
Por seguridad, las claves privadas y tokens nunca se suben a Git (`__REDACTED__`). En el nuevo n8n solo tendrás que:

1. **Credencial SSH `Proxmox SSH Read-Only Audit` (`sshPrivateKey`):**
   - Host: `192.168.31.253`, Usuario: `root`, Clave privada: `/etc/pve-audit/n8n_audit_ed25519` (restringida en Proxmox a `/usr/local/sbin/pve-security-collect.py`).
2. **Credencial SSH `Proxmox SSH Security Patcher (Guests Only)` (`sshPrivateKey`):**
   - Host: `192.168.31.253`, Usuario: `root`, Clave privada: `/etc/pve-audit/n8n_patch_ed25519` (restringida en Proxmox a `/usr/local/sbin/pve-security-patch.py`).
3. **Credencial `Ollama Local Bearer (LXC 101)` (`httpHeaderAuth`):**
   - Header Name: `Authorization`, Value: `Bearer <token_en_/etc/caddy/Caddyfile_de_LXC_101>`.
4. **Token del Bot de Telegram:**
   - Rellenar `telegram_bot_token` (reemplazando `__REDACTED__`) en el nodo **`1. Ajustes`** de ambos workflows (`Proxmox Security, Logs & CVE Audit` y `Proxmox Telegram Patch Button Worker`), apagar el n8n antiguo para que no compitan ambos por `getUpdates` de Telegram, y pulsar **Publish / Active** en el nuevo servidor.
