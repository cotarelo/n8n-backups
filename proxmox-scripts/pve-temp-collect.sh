#!/bin/sh
# Optional read-only collector script for /usr/local/sbin/pve-temp-collect.sh on Proxmox (192.168.31.250)
# Useful if you want to whitelist this single read-only script in your restricted SSH authorized_keys wrapper.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
echo "===META==="
echo "HOSTNAME=$(hostname -f 2>/dev/null || hostname)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime)"
read l1 l2 l3 _ < /proc/loadavg 2>/dev/null && echo "LOAD=$l1 $l2 $l3"
echo "===SENSORS_JSON==="
if command -v sensors >/dev/null 2>&1; then
  sensors -j 2>/dev/null || true
fi
echo "===HWMON==="
for h in /sys/class/hwmon/hwmon*; do
  [ -d "$h" ] || continue
  chip=$(cat "$h/name" 2>/dev/null || basename "$h")
  for f in "$h"/temp*_input; do
    [ -r "$f" ] || continue
    base=${f%_input}
    label=$(cat "${base}_label" 2>/dev/null || basename "$base")
    raw=$(cat "$f" 2>/dev/null)
    [ -n "$raw" ] && echo "${chip}|${label}|${raw}"
  done
done
echo "===THERMAL==="
for z in /sys/class/thermal/thermal_zone*; do
  [ -d "$z" ] || continue
  type=$(cat "$z/type" 2>/dev/null || basename "$z")
  raw=$(cat "$z/temp" 2>/dev/null)
  [ -n "$raw" ] && echo "${type}|${raw}"
done
echo "===DISKS==="
if command -v smartctl >/dev/null 2>&1; then
  for d in /dev/nvme[0-9]n1 /dev/sd[a-z]; do
    [ -b "$d" ] || continue
    temp=$(smartctl -n standby -A -j "$d" 2>/dev/null | tr '\n' ' ' | grep -oE '"temperature"[[:space:]]*:[[:space:]]*\{[^}]*"current"[[:space:]]*:[[:space:]]*[0-9]+' | grep -oE '[0-9]+$' | head -n1)
    if [ -z "$temp" ]; then
      temp=$(smartctl -n standby -A "$d" 2>/dev/null | awk '/Temperature_Celsius|Airflow_Temperature_Cel/ {gsub(/[^0-9]/,"",$10); if($10+0>0 && $10+0<120){print $10; exit}} /^Temperature:/ {if($2+0>0 && $2+0<120){print $2; exit}}')
    fi
    [ -n "$temp" ] && echo "${d}|${temp}"
  done
fi
echo "===END==="
