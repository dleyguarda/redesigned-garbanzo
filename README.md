# VPS Audit — read-only

Script de auditoría exhaustiva, **solo lectura**, para VPS Linux (Ubuntu/Debian principalmente; tolera RHEL-like).

## Qué hace

Recoge en un único informe de texto:

1. Identidad del sistema (kernel, OS, hardware, virtualización)
2. Paquetes y actualizaciones pendientes
3. Usuarios, grupos, sudo, PAM, contraseñas
4. Configuración SSH (sshd_config, keys, sesiones)
5. Firewall (ufw, iptables, nftables, firewalld, fail2ban, crowdsec)
6. Interfaces, rutas, DNS, IPs públicas
7. Puertos abiertos y conexiones
8. Servicios systemd (failed, enabled, timers, boot perf)
9. Procesos y recursos (CPU/RAM, OOM, pressure)
10. Almacenamiento, mounts, swap, archivos grandes
11. Hardening de kernel (sysctl, AppArmor/SELinux, SUID/SGID, capabilities, world-writable)
12. Cron y jobs programados
13. Web servers (nginx, apache, caddy, haproxy, traefik)
14. TLS / certificados (Let's Encrypt, expiraciones)
15. Bases de datos (Postgres, MySQL/MariaDB, Redis, Mongo, SQLite)
16. Contenedores (Docker, Podman, Kubernetes/k3s)
17. Mail / MTA saliente
18. Backups detectados
19. Logs y monitoring
20. Versiones de runtimes de desarrollo
21. Cambios recientes en /etc
22. Rutas comunes de persistencia
23. Resumen rápido de hallazgos

## Garantías de seguridad

- **Cero escritura** en el sistema (sin `apt install`, sin `systemctl restart`, sin tocar configs).
- Sin claves privadas, sin hashes de contraseñas, sin contenido de base de datos.
- Tolera la ausencia de cualquier herramienta — marca `[command not available]` y sigue.

## Uso

En tu VPS:

```bash
# Descargar (rama del repo)
wget -O audit.sh https://raw.githubusercontent.com/dleyguarda/redesigned-garbanzo/claude/vps-security-audit-80qj2/audit.sh

# (opcional) revisar el contenido antes de ejecutar
less audit.sh

# Ejecutar como root para máxima cobertura
sudo bash audit.sh

# Genera: vps-audit-<hostname>-<fecha>.txt en el directorio actual
```

Después comparte el archivo `.txt` resultante (revisa antes que no haya datos sensibles que no quieras compartir).

## Datos sensibles en el informe

El informe contiene IPs públicas, hostnames, usuarios, listas de paquetes, configs de servicios. Antes de pegarlo:

- Revisa la sección de SSH `authorized_keys` (solo muestra el comentario final, no la clave) — aún así, considera redactarla.
- IPs públicas y nombres internos pueden estar presentes — depende de tu modelo de amenazas.
- No contiene contraseñas ni claves privadas por diseño.
