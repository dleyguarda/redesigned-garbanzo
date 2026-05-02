#!/usr/bin/env bash
# vps-audit.sh — Read-only VPS audit script
# Covers: security, services, system/performance, network
# Safe to run: no writes, no installs, no service restarts, no config changes.
# Output: a single timestamped report file in the current directory.
#
# Usage:
#   sudo bash audit.sh
#   # report saved to ./vps-audit-<hostname>-<date>.txt

set -u
umask 077

OUT="vps-audit-$(hostname)-$(date +%Y%m%d-%H%M%S).txt"
exec > >(tee -a "$OUT") 2>&1

# ---------- helpers ----------
section() {
    printf '\n\n========================================================\n'
    printf '  %s\n' "$1"
    printf '========================================================\n'
}

sub() {
    printf '\n--- %s ---\n' "$1"
}

run() {
    # run a command label + show its output (or note unavailable)
    local label="$1"; shift
    printf '\n# %s\n$ %s\n' "$label" "$*"
    if command -v "$1" >/dev/null 2>&1 || [ -e "$1" ]; then
        "$@" 2>&1 || printf '[exit=%d]\n' "$?"
    else
        printf '[command not available: %s]\n' "$1"
    fi
}

cat_if() {
    local f="$1"
    printf '\n# %s\n$ cat %s\n' "$f" "$f"
    if [ -r "$f" ]; then
        cat -- "$f"
    elif [ -e "$f" ]; then
        printf '[exists but not readable as %s]\n' "$(id -un)"
    else
        printf '[not present]\n'
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }

if [ "$(id -u)" -ne 0 ]; then
    printf '[WARN] Not running as root. Many checks will be incomplete.\n'
    printf '       Re-run with: sudo bash %s\n\n' "$0"
fi

printf 'VPS audit — generated %s\n' "$(date -Is)"
printf 'Host: %s\n' "$(hostname -f 2>/dev/null || hostname)"
printf 'Script user: %s (uid=%s)\n' "$(id -un)" "$(id -u)"

# ============================================================
section "1. SYSTEM IDENTITY"
# ============================================================
run "Kernel"                        uname -a
cat_if /etc/os-release
cat_if /etc/lsb-release
run "Uptime"                        uptime
run "Last boot"                     who -b
run "Time/date/timezone"            timedatectl
run "Hardware"                      dmidecode -t system
run "Virtualization detection"      systemd-detect-virt -v
run "CPU info"                      lscpu
run "Memory info"                   free -h
run "Block devices"                 lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,RO,RM,MODEL
cat_if /proc/cpuinfo

# ============================================================
section "2. PACKAGES & UPDATES"
# ============================================================
if have apt; then
    run "APT sources"               grep -RhE "^[^#]" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null
    run "Upgradable packages"       apt list --upgradable
    run "Security updates pending"  bash -c "apt list --upgradable 2>/dev/null | grep -i security || echo 'none'"
    run "Held packages"             apt-mark showhold
    run "Manually installed pkgs"   bash -c "apt-mark showmanual | head -200"
    run "Last apt update"           stat -c '%y' /var/cache/apt/pkgcache.bin
    run "Last unattended-upgrade"   bash -c "ls -la /var/log/unattended-upgrades/ 2>/dev/null | tail -10"
    cat_if /etc/apt/apt.conf.d/50unattended-upgrades
    cat_if /etc/apt/apt.conf.d/20auto-upgrades
fi
if have rpm; then
    run "RPM list (top 200)"        bash -c "rpm -qa | sort | head -200"
fi
if have snap; then
    run "Snap list"                 snap list
fi
if have flatpak; then
    run "Flatpak list"              flatpak list
fi
run "Reboot required?"              bash -c "[ -f /var/run/reboot-required ] && cat /var/run/reboot-required* || echo 'no'"

# ============================================================
section "3. USERS, GROUPS, AUTHENTICATION"
# ============================================================
sub "Accounts"
cat_if /etc/passwd
cat_if /etc/group
run "Users with UID 0"              awk -F: '$3==0 {print}' /etc/passwd
run "Login-capable users"           awk -F: '$7 !~ /(false|nologin|sync|halt|shutdown)$/ {print $1":"$3":"$7}' /etc/passwd
run "Users with empty password"     bash -c "awk -F: '(\$2==\"\"){print \$1}' /etc/shadow 2>/dev/null || echo 'shadow not readable'"
run "Password aging policy"         cat_if /etc/login.defs
run "Sudoers main"                  cat_if /etc/sudoers
run "Sudoers.d listing"             ls -la /etc/sudoers.d/ 2>/dev/null
if [ -d /etc/sudoers.d ]; then
    for f in /etc/sudoers.d/*; do
        [ -f "$f" ] && cat_if "$f"
    done
fi
run "Members of sudo/wheel groups"  bash -c "getent group sudo; getent group wheel; getent group admin"
run "PAM configurations"            ls -la /etc/pam.d/ 2>/dev/null
cat_if /etc/pam.d/sshd
cat_if /etc/pam.d/common-auth
cat_if /etc/pam.d/common-password
cat_if /etc/security/pwquality.conf
run "Recent logins"                 last -20
run "Bad/failed logins"             lastb -20
run "Currently logged in"           who -a
run "Login records (wtmp size)"     ls -la /var/log/wtmp /var/log/btmp 2>/dev/null

# ============================================================
section "4. SSH CONFIGURATION"
# ============================================================
cat_if /etc/ssh/sshd_config
run "sshd_config.d"                 ls -la /etc/ssh/sshd_config.d/ 2>/dev/null
if [ -d /etc/ssh/sshd_config.d ]; then
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] && cat_if "$f"
    done
fi
run "Effective sshd config"         sshd -T 2>&1 | sort
run "SSH host keys"                 bash -c "ls -la /etc/ssh/ssh_host_*.pub 2>/dev/null"
run "SSH host key fingerprints"     bash -c "for k in /etc/ssh/ssh_host_*.pub; do [ -f \"\$k\" ] && ssh-keygen -lf \"\$k\"; done"
run "Authorized_keys per user"      bash -c "for h in /root /home/*; do u=\$(basename \$h); ak=\"\$h/.ssh/authorized_keys\"; if [ -f \"\$ak\" ]; then echo \"--- \$u (\$ak) ---\"; ls -la \"\$ak\"; awk '{print \$1, \$NF}' \"\$ak\"; fi; done"
run "SSH listening sockets"         bash -c "ss -tlnp 2>/dev/null | grep -i ssh || echo 'none with ss'"
run "Active SSH sessions"           bash -c "who | grep -i pts; ss -tnp state established 2>/dev/null | grep ':22 \\|:2222' || true"

# ============================================================
section "5. FIREWALL & NETWORK FILTERING"
# ============================================================
run "ufw status"                    ufw status verbose
run "ufw app list"                  ufw app list
run "iptables filter"               iptables -L -n -v --line-numbers
run "iptables nat"                  iptables -t nat -L -n -v --line-numbers
run "iptables mangle"               iptables -t mangle -L -n -v --line-numbers
run "ip6tables filter"              ip6tables -L -n -v --line-numbers
run "nftables ruleset"              nft list ruleset
run "firewalld zones"               firewall-cmd --list-all-zones
run "fail2ban status"               fail2ban-client status
run "fail2ban jails detail"         bash -c "fail2ban-client status 2>/dev/null | awk -F: '/Jail list/ {gsub(/[ \\t]/,\"\"); n=split(\$2,a,\",\"); for(i=1;i<=n;i++) print a[i]}' | while read j; do [ -n \"\$j\" ] && echo \"--- jail: \$j ---\" && fail2ban-client status \"\$j\"; done"
cat_if /etc/fail2ban/jail.local
cat_if /etc/fail2ban/jail.conf
run "crowdsec status"               cscli metrics
run "crowdsec decisions"            cscli decisions list

# ============================================================
section "6. NETWORK INTERFACES & ROUTING"
# ============================================================
run "IP addresses"                  ip -br addr
run "All addresses"                 ip addr
run "Routes IPv4"                   ip -4 route
run "Routes IPv6"                   ip -6 route
run "ARP/Neighbours"                ip neigh
run "Network namespaces"            ip netns list
run "DNS resolver"                  resolvectl status
cat_if /etc/resolv.conf
cat_if /etc/nsswitch.conf
cat_if /etc/hosts
cat_if /etc/hostname
run "Public IPv4 (curl)"            bash -c "curl -s -m 5 https://ifconfig.me/ip 2>/dev/null || echo 'no egress'"
run "Public IPv6 (curl)"            bash -c "curl -s -m 5 -6 https://ifconfig.me/ip 2>/dev/null || echo 'no egress'"
run "MTU per interface"             bash -c "for i in \$(ls /sys/class/net); do echo \"\$i: \$(cat /sys/class/net/\$i/mtu)\"; done"

# ============================================================
section "7. OPEN PORTS & LISTENING SERVICES"
# ============================================================
run "Listening TCP/UDP (ss)"        ss -tulnp
run "All sockets summary"           ss -s
run "netstat fallback"              netstat -tulnp
run "Established connections"       ss -tnp state established
run "Per-port count by remote IP"   bash -c "ss -tn state established 2>/dev/null | awk 'NR>1 {split(\$5,a,\":\"); print a[1]}' | sort | uniq -c | sort -rn | head -20"

# ============================================================
section "8. SYSTEMD SERVICES & UNITS"
# ============================================================
run "Failed units"                  systemctl --failed
run "Running services"              systemctl list-units --type=service --state=running
run "All enabled units"             systemctl list-unit-files --state=enabled
run "Timers"                        systemctl list-timers --all
run "Targets"                       systemctl list-units --type=target
run "Boot performance"              systemd-analyze
run "Slowest startup units"         systemd-analyze blame
run "Critical chain"                systemd-analyze critical-chain

# ============================================================
section "9. PROCESSES & RESOURCES"
# ============================================================
run "Top by CPU"                    bash -c "ps -eo pid,user,%cpu,%mem,start,time,cmd --sort=-%cpu | head -25"
run "Top by RAM"                    bash -c "ps -eo pid,user,%cpu,%mem,start,time,cmd --sort=-%mem | head -25"
run "Process tree"                  bash -c "ps -eo pid,ppid,user,cmd --forest | head -120"
run "Zombie processes"              bash -c "ps -eo pid,ppid,user,stat,cmd | awk '\$4 ~ /Z/'"
run "Open file descriptors total"   bash -c "lsof 2>/dev/null | wc -l"
run "Limits (root)"                 bash -c "ulimit -a"
cat_if /etc/security/limits.conf
run "limits.d"                      ls -la /etc/security/limits.d/ 2>/dev/null
run "Load 1/5/15"                   bash -c "cat /proc/loadavg"
run "Memory pressure"               bash -c "cat /proc/pressure/memory 2>/dev/null"
run "CPU pressure"                  bash -c "cat /proc/pressure/cpu 2>/dev/null"
run "IO pressure"                   bash -c "cat /proc/pressure/io 2>/dev/null"
run "vmstat"                        vmstat 1 3
run "OOM kills (recent)"            bash -c "dmesg -T 2>/dev/null | grep -i -E 'killed process|oom-killer' | tail -20"

# ============================================================
section "10. STORAGE, FILESYSTEMS, MOUNTS"
# ============================================================
run "Disk usage"                    df -hT
run "Inode usage"                   df -hi
run "Mounts"                        mount
cat_if /etc/fstab
run "Swap"                          swapon --show
cat_if /proc/swaps
run "Largest dirs in /var"          bash -c "du -hxd 1 /var 2>/dev/null | sort -h | tail -15"
run "Largest dirs in /home"         bash -c "du -hxd 1 /home 2>/dev/null | sort -h | tail -15"
run "Largest files (>200MB)"        bash -c "find / -xdev -type f -size +200M 2>/dev/null | head -30"
run "Old logs / journals size"      bash -c "journalctl --disk-usage 2>/dev/null; du -sh /var/log 2>/dev/null"
run "tmpfs"                         findmnt -t tmpfs

# ============================================================
section "11. KERNEL & SECURITY HARDENING"
# ============================================================
run "Kernel cmdline"                cat /proc/cmdline
run "Loaded modules (top 60)"       bash -c "lsmod | head -60"
run "Sysctl current important"      bash -c "sysctl -a 2>/dev/null | grep -E '^(net\\.ipv4\\.conf\\.all\\.(rp_filter|accept_source_route|accept_redirects|send_redirects|log_martians)|net\\.ipv4\\.tcp_syncookies|net\\.ipv4\\.icmp_echo_ignore_broadcasts|net\\.ipv4\\.ip_forward|net\\.ipv6\\.conf\\.all\\.forwarding|kernel\\.randomize_va_space|kernel\\.kptr_restrict|kernel\\.dmesg_restrict|kernel\\.yama\\.ptrace_scope|kernel\\.unprivileged_userns_clone|fs\\.protected_(fifos|hardlinks|symlinks|regular)|kernel\\.panic|vm\\.swappiness|vm\\.overcommit_memory)' | sort"
run "sysctl.d files"                ls -la /etc/sysctl.d/ /etc/sysctl.conf 2>/dev/null
run "AppArmor status"               aa-status
run "SELinux status"                bash -c "sestatus 2>/dev/null; getenforce 2>/dev/null"
run "Capabilities (CAP_*) on bins"  bash -c "getcap -r /usr /bin /sbin 2>/dev/null"
run "SUID files"                    bash -c "find / -xdev -type f -perm -4000 2>/dev/null"
run "SGID files"                    bash -c "find / -xdev -type f -perm -2000 2>/dev/null"
run "World-writable files"          bash -c "find / -xdev -type f -perm -0002 ! -path '/proc/*' ! -path '/sys/*' 2>/dev/null | head -50"
run "World-writable dirs (no +t)"   bash -c "find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | head -50"
run "No-owner files"                bash -c "find / -xdev \\( -nouser -o -nogroup \\) 2>/dev/null | head -50"
run "Files in /tmp world-writable"  bash -c "ls -la /tmp /var/tmp 2>/dev/null | head -50"
run "Coredumps recent"              bash -c "coredumpctl list 2>/dev/null | tail -20"

# ============================================================
section "12. CRON / SCHEDULED JOBS"
# ============================================================
run "Root crontab"                  crontab -l
run "Per-user crontabs"             bash -c "for u in \$(cut -d: -f1 /etc/passwd); do c=\$(crontab -u \$u -l 2>/dev/null); if [ -n \"\$c\" ]; then echo \"--- \$u ---\"; echo \"\$c\"; fi; done"
cat_if /etc/crontab
run "/etc/cron.d"                   ls -la /etc/cron.d/ 2>/dev/null
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    if [ -d "$d" ]; then
        for f in "$d"/*; do
            [ -f "$f" ] && cat_if "$f"
        done
    fi
done
run "at jobs"                       atq
run "systemd timers (see §8)"       echo "see section 8"

# ============================================================
section "13. WEB SERVERS / REVERSE PROXIES"
# ============================================================
sub "nginx"
run "nginx version"                 nginx -v
run "nginx -T (full effective)"     nginx -T
run "nginx test"                    nginx -t
run "nginx process"                 bash -c "ps aux | grep -E '[n]ginx'"
run "nginx access_log tail"         bash -c "find /var/log/nginx -name 'access*log' -type f 2>/dev/null | head -5 | xargs -I{} sh -c 'echo --- {} ---; tail -50 {}'"
run "nginx error_log tail"          bash -c "find /var/log/nginx -name 'error*log' -type f 2>/dev/null | head -5 | xargs -I{} sh -c 'echo --- {} ---; tail -100 {}'"

sub "apache"
run "apache version"                apache2 -v
run "apache modules"                apache2ctl -M
run "apache vhosts"                 apache2ctl -S
run "apache config dump"            apache2ctl -t -D DUMP_CONFIG
run "apache error log"              bash -c "tail -100 /var/log/apache2/error.log 2>/dev/null"

sub "caddy / traefik / haproxy"
run "caddy version"                 caddy version
cat_if /etc/caddy/Caddyfile
run "haproxy"                       haproxy -v
cat_if /etc/haproxy/haproxy.cfg
run "traefik"                       traefik version

# ============================================================
section "14. TLS / CERTIFICATES"
run "Certbot certs"                 certbot certificates
run "Let's Encrypt dir"             ls -la /etc/letsencrypt/live/ 2>/dev/null
run "Cert expirations"              bash -c "for c in /etc/letsencrypt/live/*/fullchain.pem /etc/ssl/certs/*.pem; do [ -f \"\$c\" ] && echo \"--- \$c ---\" && openssl x509 -enddate -subject -issuer -noout -in \"\$c\" 2>/dev/null; done | head -200"
run "System CA store"               bash -c "ls /etc/ssl/certs/ 2>/dev/null | wc -l; echo 'total CAs'"
run "Certbot renewal timer"         systemctl status certbot.timer

# ============================================================
section "15. DATABASES"
sub "PostgreSQL"
run "psql version"                  bash -c "psql --version 2>/dev/null"
run "pg_isready"                    pg_isready
run "pg config files"               bash -c "ls -la /etc/postgresql/*/main/ 2>/dev/null"
run "pg listen_addresses"           bash -c "grep -RhE '^[^#].*(listen_addresses|port|ssl)' /etc/postgresql/ 2>/dev/null"
run "pg_hba.conf"                   bash -c "find /etc/postgresql -name pg_hba.conf 2>/dev/null | xargs -I{} sh -c 'echo --- {} ---; grep -vE \"^#|^$\" {}'"

sub "MySQL / MariaDB"
run "mysql version"                 bash -c "mysql --version 2>/dev/null; mariadb --version 2>/dev/null"
run "mysql config"                  bash -c "ls -la /etc/mysql/ 2>/dev/null"
run "mysql conf scan"               bash -c "grep -RhE '^[^#].*(bind-address|port|skip-name|ssl|require_secure_transport)' /etc/mysql/ 2>/dev/null"

sub "Redis"
run "redis-cli ping"                bash -c "redis-cli ping 2>/dev/null"
cat_if /etc/redis/redis.conf
run "Redis bind/auth"               bash -c "grep -E '^(bind|protected-mode|requirepass|port|tls-port)' /etc/redis/redis.conf 2>/dev/null"

sub "MongoDB"
run "mongod version"                bash -c "mongod --version 2>/dev/null | head -3"
cat_if /etc/mongod.conf

sub "SQLite (just presence)"
run "find sqlite dbs"               bash -c "find /var /home /opt /srv -name '*.sqlite*' -type f 2>/dev/null | head -30"

# ============================================================
section "16. CONTAINERS (Docker / Podman / Kubernetes)"
run "Docker version"                docker version
run "Docker info"                   docker info
run "Docker daemon config"          cat_if /etc/docker/daemon.json
run "Docker rootless?"              bash -c "docker context ls 2>/dev/null"
run "Containers (all)"              docker ps -a
run "Images"                        docker images
run "Networks"                      docker network ls
run "Volumes"                       docker volume ls
run "Container ports published"     bash -c "docker ps --format '{{.Names}}\\t{{.Ports}}' 2>/dev/null"
run "Container privileged check"    bash -c "for c in \$(docker ps -q 2>/dev/null); do echo \"\$c: \$(docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} caps={{.HostConfig.CapAdd}} pid={{.HostConfig.PidMode}} netmode={{.HostConfig.NetworkMode}}' \$c)\"; done"
run "docker-compose files"          bash -c "find /root /home /opt /srv -maxdepth 5 -name 'docker-compose*.y*ml' 2>/dev/null | head -30"
run "Podman ps"                     podman ps -a
run "kubectl get nodes"             kubectl get nodes -o wide
run "k3s status"                    bash -c "systemctl status k3s --no-pager -l 2>/dev/null | head -20"

# ============================================================
section "17. MAIL / OUTBOUND"
run "Postfix status"                postconf -n
run "Mail queue"                    mailq
cat_if /etc/aliases
run "Exim"                          bash -c "exim -bV 2>/dev/null | head -3"
run "Default MTA listening"         bash -c "ss -tlnp | grep -E ':25 |:587 |:465 ' || echo 'no SMTP listener'"

# ============================================================
section "18. BACKUPS (best-effort detection)"
run "borg version"                  borg --version
run "restic version"                restic version
run "duplicity version"             duplicity --version
run "rsnapshot config"              cat_if /etc/rsnapshot.conf
run "Backup-like timers"            bash -c "systemctl list-timers --all 2>/dev/null | grep -iE 'backup|borg|restic|snap|duplic' || echo 'none detected'"
run "Backup-like crons"             bash -c "grep -RhiE 'borg|restic|duplic|rsnapshot|tar.*backup|rsync.*remote' /etc/cron* /var/spool/cron 2>/dev/null | head -30"

# ============================================================
section "19. LOGS & MONITORING"
run "journald config"               cat_if /etc/systemd/journald.conf
run "journal disk usage"            journalctl --disk-usage
run "journal recent errors"         bash -c "journalctl -p err -b --no-pager | tail -100"
run "journal last 50"               bash -c "journalctl -n 50 --no-pager"
run "auth.log tail"                 bash -c "tail -100 /var/log/auth.log 2>/dev/null"
run "syslog tail"                   bash -c "tail -100 /var/log/syslog 2>/dev/null"
run "kernel ring buffer (errors)"   bash -c "dmesg -T --level=err,crit,alert,emerg 2>/dev/null | tail -50"
run "logrotate.conf"                cat_if /etc/logrotate.conf
run "logrotate.d listing"           ls -la /etc/logrotate.d/ 2>/dev/null
run "Prometheus node_exporter"      bash -c "ss -tlnp | grep -E ':9100|:9090' || echo 'no prometheus ports'"
run "Netdata / Grafana / Zabbix"    bash -c "ss -tlnp | grep -E ':19999|:3000|:10050|:10051' || echo 'no monitoring ports'"

# ============================================================
section "20. DEVELOPMENT RUNTIMES (versions only)"
run "Python"                        python3 --version
run "Node"                          node --version
run "npm"                           npm --version
run "PHP"                           php --version
run "Ruby"                          ruby --version
run "Go"                            go version
run "Java"                          java -version
run "Rust"                          rustc --version
run "Perl"                          perl -v

# ============================================================
section "21. RECENTLY MODIFIED SENSITIVE PATHS"
run "/etc files modified < 30d"     bash -c "find /etc -type f -mtime -30 2>/dev/null | head -80"
run "Binaries in /usr/local/bin"    ls -la /usr/local/bin /usr/local/sbin 2>/dev/null
run "/root listing"                 ls -la /root 2>/dev/null
run "Recent /var/log files"         bash -c "ls -lat /var/log 2>/dev/null | head -20"

# ============================================================
section "22. USER-WRITABLE STARTUP / PERSISTENCE PATHS"
run "rc.local"                      cat_if /etc/rc.local
run "init.d listing"                ls -la /etc/init.d/ 2>/dev/null
run "systemd unit dirs"             bash -c "ls -la /etc/systemd/system/ /usr/local/lib/systemd/system/ /run/systemd/system/ 2>/dev/null"
run ".bashrc/.profile root"         bash -c "ls -la /root/.bashrc /root/.profile /root/.bash_profile 2>/dev/null"
run "ld.so.preload"                 cat_if /etc/ld.so.preload
run "ld.so.conf"                    cat_if /etc/ld.so.conf
run "/etc/profile.d"                ls -la /etc/profile.d/ 2>/dev/null

# ============================================================
section "23. SUMMARY OF QUICK FINDINGS"
# ============================================================
{
    echo "Quick automated checks (informational, manual review still needed)"
    echo
    echo -n "[ ] Root SSH login allowed: "
    sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2}'
    echo -n "[ ] SSH password auth allowed: "
    sshd -T 2>/dev/null | awk '/^passwordauthentication /{print $2}'
    echo -n "[ ] SSH port: "
    sshd -T 2>/dev/null | awk '/^port /{print $2}' | tr '\n' ' '; echo
    echo -n "[ ] Firewall (ufw) status: "
    ufw status 2>/dev/null | head -1
    echo -n "[ ] fail2ban running: "
    systemctl is-active fail2ban 2>/dev/null
    echo -n "[ ] Unattended upgrades active: "
    systemctl is-active unattended-upgrades 2>/dev/null
    echo -n "[ ] Reboot required: "
    [ -f /var/run/reboot-required ] && echo yes || echo no
    echo -n "[ ] Users with UID 0: "
    awk -F: '$3==0 {print $1}' /etc/passwd | tr '\n' ' '; echo
    echo -n "[ ] Empty-password accounts: "
    awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null | tr '\n' ' '; echo
    echo -n "[ ] Listening ports count: "
    ss -tlnH 2>/dev/null | wc -l
    echo -n "[ ] AppArmor profiles loaded: "
    aa-status --enabled 2>/dev/null && echo "yes" || echo "no/unknown"
}

printf '\n\n=== END OF AUDIT — file: %s ===\n' "$OUT"
printf 'Pages: send the full file back for analysis. Sensitive data review: \n'
printf '  • This report contains hostnames, IPs, package versions, partial configs.\n'
printf '  • It does NOT contain private keys, password hashes (only mention if /etc/shadow has empty entries), or DB data.\n'
printf '  • Review before sharing publicly.\n'
