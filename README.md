# n8n Workflows & Proxmox Security Automation Backup

Repositorio privado de respaldo, control de versiones y migración de los workflows de **n8n** y los scripts auxiliares de **Proxmox VE**, con **redacción automática de secretos** (`__REDACTED__`) antes de cada commit.

## Estructura del repositorio

```text
.
├── sync-n8n-backup.py                        # Script de backup + limpieza automática de tokens/claves
├── workflows/                                # Un archivo .json individual por cada workflow de n8n
│   ├── i1fqbCm88c8hKwNr__proxmox-ops-hybrid-ai-triage-hitl.json
│   ├── pveSecAuditFlow1__proxmox-security-logs-cve-audit-ollama-telegram.json
│   ├── pveSecPatchBot1__proxmox-telegram-patch-button-worker.json
│   └── qBHyASv02eVnEAY8__proxmox-host-temperature-monitor-every-3-days-rotating.json
└── proxmox-scripts/                          # Scripts instalados en /usr/local/sbin/ del host Proxmox
    ├── pve-n8n-readonly-dispatch.sh
    ├── pve-ops-events-collect.py
    ├── pve-security-collect.py
    ├── pve-security-patch.py
    └── pve-temp-collect.sh
```

---

## 1. Hacer backup bajo demanda desde tu Mac

```bash
cd /Users/cotarelo/.gemini/antigravity/scratch/n8n-backups
python3 sync-n8n-backup.py --push
```

Si ya has migrado al nuevo servidor y quieres lanzar un backup desde el Mac apuntando a la nueva IP:

```bash
N8N_DIRECT_SSH="usuario@ip-nuevo-n8n" N8N_CONTAINER="n8n" python3 sync-n8n-backup.py --push
```

---

## 2. Guía paso a paso: Restaurar este backup en el futuro servidor de n8n

Cuando levantes el nuevo servidor de n8n y hayas creado tu usuario inicial en su interfaz web:

### Paso 1 — Clonar este repositorio en el servidor nuevo (o copiar `workflows/`)

```bash
git clone git@github.com:cotarelo/n8n-backups.git /opt/n8n-backups
cd /opt/n8n-backups
```

*(Si aún no has configurado clave SSH de GitHub en el nuevo servidor, sigue antes los pasos de la **Sección 3.1** para crear su Deploy Key, o copia la carpeta `workflows/` por `scp` desde tu Mac).*

### Paso 2 — Obtener el `projectId` de tu usuario en el nuevo n8n

En n8n v1.50+ / v2.x los workflows pertenecen a un proyecto personal. Ejecuta este comando para ver el `id` de tu proyecto personal en el nuevo servidor:

```bash
# Si el nuevo n8n corre en Docker (nombre de contenedor: n8n):
docker exec n8n sh -c 'node -e "
const Database = require(\"/usr/local/lib/node_modules/n8n/node_modules/better-sqlite3\");
const db = new Database(process.env.HOME + \"/.n8n/database.sqlite\", { readonly: true });
console.log(db.prepare(\"SELECT id, name, type FROM project\").all());
"' 2>/dev/null || sqlite3 /var/lib/docker/volumes/*n8n*/_data/database.sqlite "SELECT id, name, type FROM project;"
```

*(Si tu nuevo n8n usa PostgreSQL o prefieres asignar por email/usuario, también puedes pasar `--userId=<UUID_DEL_USUARIO>` en el siguiente paso).*

### Paso 3 — Importar todos los workflows de golpe

```bash
# Con Docker:
docker cp /opt/n8n-backups/workflows n8n:/tmp/workflows
docker exec n8n n8n import:workflow --separate --input=/tmp/workflows --projectId=<TU_PROJECT_ID>
docker exec -u 0 n8n rm -rf /tmp/workflows

# Sin Docker (instalación nativa npm/systemd):
n8n import:workflow --separate --input=/opt/n8n-backups/workflows --projectId=<TU_PROJECT_ID>
```

Verifica que se hayan importado todos:

```bash
docker exec n8n n8n list:workflow
```

### Paso 4 — (Solo si también reinstalas Proxmox) Restaurar los scripts en Proxmox

Si el nodo Proxmox (`192.168.31.250`) sigue siendo el mismo, **no necesitas tocar nada en Proxmox** (los scripts `/usr/local/sbin/pve-*` y las claves SSH en `/etc/pve-audit/` ya están allí).  
Si algún día reinstalas Proxmox desde cero:

```bash
scp proxmox-scripts/pve-* root@192.168.31.250:/usr/local/sbin/
ssh root@192.168.31.250 "chmod 0755 /usr/local/sbin/pve-*"
```

Y genera las 2 claves SSH restringidas en `/root/.ssh/authorized_keys` de Proxmox:
- Clave de auditoría de solo lectura forzada a:
  `command="/usr/local/sbin/pve-n8n-readonly-dispatch.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty <PUBKEY_AUDIT>`
- Clave de parcheo de invitados (excluye `pve-host`) forzada a:
  `command="/usr/local/sbin/pve-security-patch.py",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty <PUBKEY_PATCH>`

### Paso 5 — Configurar credenciales y secretos redactados en el nuevo n8n

Por seguridad, el repositorio nunca almacena claves privadas ni tokens (`__REDACTED__`). En la interfaz web del nuevo n8n crea o vincula estas 3 credenciales:

1. **`Proxmox SSH Read-Only Audit`** (tipo *SSH Private Key*):
   - **Host:** `192.168.31.250` | **Port:** `22` | **Username:** `root`
   - **Private Key:** contenido de `/etc/pve-audit/n8n_audit_ed25519` en `pve`.
2. **`Proxmox SSH Security Patcher (Guests Only)`** (tipo *SSH Private Key*):
   - **Host:** `192.168.31.250` | **Port:** `22` | **Username:** `root`
   - **Private Key:** contenido de `/etc/pve-audit/n8n_patch_ed25519` en `pve`.
3. **`Ollama Local Bearer (LXC 101)`** (tipo *Header Auth*):
   - **Name:** `Authorization`
   - **Value:** `Bearer <token_configurado_en_/etc/caddy/Caddyfile_de_LXC_101>`
4. **Token del Bot de Telegram (`telegram_bot_token`):**
   - Abre **`Proxmox Security, Logs & CVE Audit (Ollama + Telegram)`** → nodo **`1. Ajustes (Telegram & Modelo)`** → reemplaza `__REDACTED__` por el token de tu bot de `@BotFather` y guarda.
   - Abre **`Proxmox & Ops Hybrid AI Triage (HITL)`** → nodo **`1. Ajustes (Telegram & Modelo)`** → reemplaza `__REDACTED__` por el mismo token y guarda.
   - Abre **`Proxmox Telegram Patch Button Worker`** → nodo **`1. Ajustes Bot Telegram`** → reemplaza `__REDACTED__` por el mismo token y guarda.
   - Abre **`Proxmox Host Temperature Monitor (Every 3 Days - Rotating)`** → nodo **`Config & Thresholds`** → reemplaza `__REDACTED__` por el mismo token y guarda.

### Paso 6 — Apagar el n8n antiguo y publicar los workflows en el nuevo

> **Importante:** Apaga o despublica primero el n8n antiguo antes de activar `Proxmox Telegram Patch Button Worker` en el nuevo, para que ambos servidores no compitan a la vez leyendo `getUpdates` del mismo bot de Telegram.

Finalmente, activa/publica los workflows desde el botón **Publish / Active** arriba a la derecha en la web del nuevo n8n, o por CLI:

```bash
docker exec n8n n8n publish:workflow --id=pveSecAuditFlow1
docker exec n8n n8n publish:workflow --id=pveSecPatchBot1
docker exec n8n n8n publish:workflow --id=i1fqbCm88c8hKwNr
docker exec n8n n8n publish:workflow --id=qBHyASv02eVnEAY8
```

---

## 3. Configurar backups automáticos 24/7 directamente desde el nuevo servidor n8n

Una vez estés en el servidor definitivo, tienes **dos formas** de que el propio servidor haga backup automático a `cotarelo/n8n-backups` sin depender de tu Mac.

### Opción A (Recomendada): Cron en el nuevo servidor + Deploy Key exclusiva en GitHub

Esta opción reutiliza directamente `sync-n8n-backup.py --local --push` (incluyendo la redacción automática de secretos) y limita el acceso SSH del servidor **únicamente a este repositorio** (no al resto de tu cuenta de GitHub).

#### 1. Generar una Deploy Key en el nuevo servidor

```bash
ssh-keygen -t ed25519 -N "" -C "n8n-server-auto-backup" -f ~/.ssh/github_n8n_backups
cat ~/.ssh/github_n8n_backups.pub
```

#### 2. Autorizar la Deploy Key solo en `cotarelo/n8n-backups`
1. Ve a **`https://github.com/cotarelo/n8n-backups/settings/keys`** → **Add deploy key**.
2. Pon un título (ej. `Nuevo Server n8n`), pega la clave pública `.pub`, marca **`Allow write access`** y guarda.

#### 3. Configurar SSH y clonar el repositorio en `/opt/n8n-backups`

```bash
cat << 'EOF' >> ~/.ssh/config
Host github-n8n-backups
    HostName github.com
    User git
    IdentityFile ~/.ssh/github_n8n_backups
    IdentitiesOnly yes
EOF
chmod 600 ~/.ssh/config

git clone git@github-n8n-backups:cotarelo/n8n-backups.git /opt/n8n-backups
cd /opt/n8n-backups
git config user.name "n8n Auto Backup"
git config user.email "cotarelo2@hotmail.com"
```

#### 4. Probar una ejecución manual en modo `--local`

```bash
# Si n8n corre en Docker (por defecto contenedor "n8n"):
python3 /opt/n8n-backups/sync-n8n-backup.py --local --push

# (Si n8n corre nativo sin Docker en el nuevo servidor):
N8N_USE_DOCKER=0 python3 /opt/n8n-backups/sync-n8n-backup.py --local --push
```

*(Si desde el nuevo servidor también tienes acceso SSH a Proxmox y quieres respaldar además `/usr/local/sbin/pve-*`, añade `PVE_SSH="root@192.168.31.250"` y quita `--skip-pve-scripts` o ejecuta sin `--local` apuntando por SSH).*

#### 5. Programar el backup automático diario en `crontab` (ej. cada madrugada a las 03:30)

```bash
(crontab -l 2>/dev/null; echo '30 3 * * * /usr/bin/python3 /opt/n8n-backups/sync-n8n-backup.py --local --push >> /var/log/n8n-git-backup.log 2>&1') | crontab -
```

Solo creará un commit nuevo los días en que realmente hayas modificado, creado o borrado algún workflow.

---

### Opción B (Alternativa 100% dentro de n8n): Workflow de auto-backup con API de GitHub

Si tu futuro n8n corre en un entorno gestionado o contenedor puro donde no quieras configurar `cron` en el host, puedes crear un workflow dentro del propio n8n:

1. **En n8n:** Ve a *Settings → n8n API* y genera una **Internal API Key** para la credencial del nodo `n8n`.
2. **En GitHub:** Ve a *Settings → Developer settings → Personal access tokens → Fine-grained tokens* y crea un token restringido **únicamente al repositorio `cotarelo/n8n-backups`** con permiso **`Contents: Read and write`**.
3. **Estructura del workflow en n8n:**
   - **`Schedule Trigger`** (diario a las `03:30`).
   - **`n8n` node** (*Resource: Workflow → Operation: Get Many*) para listar todos los workflows activos e inactivos.
   - **`Code` node** que aplica la misma limpieza de campos `*token*` / `*secret*` / `*password*` → `"__REDACTED__"` y formatea el JSON con `JSON.stringify(wf, null, 2)`.
   - **`GitHub` node** (*Resource: File → Operation: Edit / Create*) apuntando a `owner: cotarelo`, `repository: n8n-backups`, `filePath: workflows/{{ $json.filename }}` (comparando antes el SHA o contenido para subir solo si cambió).
