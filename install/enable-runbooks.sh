#!/bin/sh
# Turns on Runbooks on a Linux server that already runs the EchoGard agent
# (installed without --actions), and installs a starter set of actions.
# It does the same as `install.sh --actions`, without a new enrollment code.
#
#   curl -fsSL https://HUB/enable-runbooks.sh | sudo sh                    # turn on + starter actions
#   curl -fsSL https://HUB/enable-runbooks.sh | sudo sh -s -- --no-examples
#   curl -fsSL https://HUB/enable-runbooks.sh | sudo sh -s -- --pair KEY --pair-name "My iPhone"
#
# --pair pairs the iPhone whose public key the app wrote into the command, so
# it can sign Runbook requests right away (it prints the name and fingerprint).
#
# Safe to run again: it never overwrites an action file you already have.
# Nothing runs until you pair your iPhone (the app shows the command), and
# every run needs Face ID on that iPhone.
set -eu

EXAMPLES=1
PAIR=""
PAIR_NAME="iPhone"
PAIR_EXPECT=""
while [ $# -gt 0 ]; do
	case "$1" in
	--no-examples) EXAMPLES=0; shift ;;
	--pair) PAIR="${2:-}"; shift 2 ;;
	--pair-name) PAIR_NAME="${2:-}"; shift 2 ;;
	--pair-expect) PAIR_EXPECT="${2:-}"; shift 2 ;;
	*) echo "enable-runbooks: unknown option $1" >&2; exit 2 ;;
	esac
done

die() { echo "enable-runbooks: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo)"
[ -x /usr/local/bin/monagent ] || die "the EchoGard agent is not installed (/usr/local/bin/monagent)"
[ -d /run/systemd/system ] || die "Runbooks need systemd"
id monagent >/dev/null 2>&1 || die "the monagent user is missing: reinstall the agent"

CONF=/etc/monagent
ACTIONS=$CONF/actions.d
SCRIPTS=/usr/local/sbin/echogard

echo "==> Folders: $ACTIONS (your action files) and $CONF/devices.d (paired iPhones)"
install -d -m 0755 -o root -g root "$ACTIONS" "$CONF/devices.d"

echo "==> Root runner for \"write\" actions (socket /run/monagent/actions.sock)"
cat >/etc/systemd/system/monagent-actions.socket <<'EOF'
[Unit]
Description=monagent root runner socket (Runbooks: signed requests only)

[Socket]
ListenStream=/run/monagent/actions.sock
SocketUser=root
SocketGroup=monagent
SocketMode=0660
DirectoryMode=0755
Accept=no

[Install]
WantedBy=sockets.target
EOF
cat >/etc/systemd/system/monagent-actions.service <<'EOF'
[Unit]
Description=monagent root runner (write actions from /etc/monagent/actions.d, signed requests only)
Requires=monagent-actions.socket
After=monagent-actions.socket

[Service]
# Runs as root on purpose: the write actions are your own admin scripts. The
# runner verifies every request again (it never trusts the agent) and keeps
# its own nonce store, which the agent cannot write.
Type=simple
ExecStart=/usr/local/bin/monagent actions-runner --dir /etc/monagent --nonces /var/lib/monagent-actions/nonces
StateDirectory=monagent-actions
StateDirectoryMode=0700
UMask=0022
# A daemon a script starts on its own is not killed when the runner exits.
KillMode=process
TimeoutStopSec=30
# Hardening that does not get in the way of admin scripts. No file system,
# network or capability restrictions: the scripts need them.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectClock=yes
ProtectKernelModules=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
EOF

# --- starter actions ---------------------------------------------------------

# put FILE: writes stdin to FILE unless it exists (your edits are kept).
put() {
	if [ -e "$1" ]; then
		echo "    kept $1 (already there)"
		cat >/dev/null
		return
	fi
	cat >"$1"
	chown root:root "$1"
	echo "    added $1"
}

# script NAME: an executable owned by root in $SCRIPTS.
script() {
	put "$SCRIPTS/$1"
	chmod 0755 "$SCRIPTS/$1"
}

if [ "$EXAMPLES" = 1 ]; then
	echo "==> Starter actions (scripts in $SCRIPTS, descriptions in $ACTIONS)"
	install -d -m 0755 -o root -g root "$SCRIPTS"

	# Which package tool this system has, for the update actions.
	if command -v apt-get >/dev/null 2>&1; then PKG=apt
	elif command -v dnf >/dev/null 2>&1; then PKG=dnf
	elif command -v yum >/dev/null 2>&1; then PKG=yum
	elif command -v zypper >/dev/null 2>&1; then PKG=zypper
	else PKG=none; fi

	# Services that exist here, for "Restart a service" (at most 20).
	SERVICES=""
	n=0
	for s in caddy monhub nginx apache2 httpd php8.4-fpm php8.3-fpm php8.2-fpm php-fpm mysql mariadb \
		postgresql redis-server redis docker containerd cron crond fail2ban postfix exim4 \
		named bind9 haproxy varnish memcached mongod elasticsearch rabbitmq-server; do
		[ "$n" -ge 20 ] && break
		if systemctl list-unit-files "$s.service" --no-legend 2>/dev/null | grep -q "^$s.service"; then
			SERVICES="$SERVICES${SERVICES:+, }$s"
			n=$((n + 1))
		fi
	done

	# 1. Disk space (read: runs as the monagent user, changes nothing).
	script disk-usage <<'EOF'
#!/bin/sh
df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null || df -h
EOF
	put "$ACTIONS/disk-usage.yml" <<EOF
name: disk-usage
title: Disk space
description: Free and used space on every disk.
mode: read
command: $SCRIPTS/disk-usage
timeout: 30
EOF

	# 2. What is using the CPU and RAM.
	# CPU now: two top samples one second apart. ps' %CPU is the average since
	# each process started, so this script's own ps (run as monagent, a few
	# milliseconds old) showed up as "monagent 100%". Its own processes are left out.
	script top-processes <<'EOF'
#!/bin/sh
echo "== Top 10 by CPU, right now =="
if out="$(top -b -n 2 -d 1 -o %CPU -w 200 2>/dev/null)"; then
	printf '%7s %-12s %6s %5s %s\n' PID USER %CPU %MEM COMMAND
	printf '%s\n' "$out" | awk -v me=$$ '/^top -/ { n++ } n == 2 && $1 ~ /^[0-9]+$/ && $1 != me && $12 != "top" {
		printf "%7s %-12s %6s %5s %s\n", $1, $2, $9, $10, $12; if (++c == 10) exit }'
else
	ps -N -p $$ --ppid $$ -o pid,user,pcpu,pmem,etime,comm --sort=-pcpu | head -n 11
fi
echo
echo "== Top 10 by RAM =="
ps -N -p $$ --ppid $$ -o pid,user,pcpu,pmem,rss,comm --sort=-rss | head -n 11
EOF
	put "$ACTIONS/top-processes.yml" <<EOF
name: top-processes
title: What is using CPU and RAM
description: The 10 processes using the most CPU and the 10 using the most memory.
mode: read
command: $SCRIPTS/top-processes
timeout: 30
EOF

	# 3. Services that failed.
	script failed-services <<'EOF'
#!/bin/sh
out="$(systemctl --failed --no-legend --plain --no-pager 2>&1)"
if [ -z "$out" ]; then echo "No failed services."; else echo "$out"; fi
EOF
	put "$ACTIONS/failed-services.yml" <<EOF
name: failed-services
title: Failed services
description: Services systemd reports as failed.
mode: read
command: $SCRIPTS/failed-services
timeout: 30
EOF

	# 4. Pending updates (read: lists, installs nothing).
	script pending-updates <<EOF
#!/bin/sh
case "$PKG" in
apt) apt list --upgradable 2>/dev/null | tail -n +2 ;;
dnf) dnf -C -q check-update ; [ \$? -eq 1 ] && exit 1 ; exit 0 ;;
yum) yum -C -q check-update ; [ \$? -eq 1 ] && exit 1 ; exit 0 ;;
zypper) zypper --no-refresh -q list-updates ;;
*) echo "No supported package tool found." ;;
esac
EOF
	put "$ACTIONS/pending-updates.yml" <<EOF
name: pending-updates
title: Pending updates
description: Packages with a newer version available (from the last refresh). Installs nothing.
mode: read
command: $SCRIPTS/pending-updates
timeout: 60
EOF

	# Memory and how long the server has been up.
	script memory-usage <<'EOF'
#!/bin/sh
free -h
echo
uptime
EOF
	put "$ACTIONS/memory-usage.yml" <<EOF
name: memory-usage
title: Memory and uptime
description: Used and free RAM and swap, load and time since the last restart.
mode: read
command: $SCRIPTS/memory-usage
timeout: 30
EOF

	# Ports the server listens on.
	script open-ports <<'EOF'
#!/bin/sh
if command -v ss >/dev/null 2>&1; then ss -tulnH | awk '{print $1, $5}' | sort -u
else netstat -tuln 2>/dev/null; fi
EOF
	put "$ACTIONS/open-ports.yml" <<EOF
name: open-ports
title: Open ports
description: TCP and UDP ports the server listens on.
mode: read
command: $SCRIPTS/open-ports
timeout: 30
EOF

	# Who signed in lately.
	script recent-logins <<'EOF'
#!/bin/sh
last -n 20 -w 2>/dev/null || echo "No login history on this system."
EOF
	put "$ACTIONS/recent-logins.yml" <<EOF
name: recent-logins
title: Recent logins
description: The last 20 sign-ins and restarts.
mode: read
command: $SCRIPTS/recent-logins
timeout: 30
EOF

	if [ -n "$SERVICES" ]; then
		# Last log lines of one service (write: the journal needs root).
		script service-logs <<'EOF'
#!/bin/sh
journalctl -u "$1" -n 50 --no-pager 2>&1
EOF
		put "$ACTIONS/service-logs.yml" <<EOF
name: service-logs
title: Service logs
description: The last 50 log lines of a service. Runs as root because the system log needs it; changes nothing.
mode: write
command: $SCRIPTS/service-logs
timeout: 30
args:
  - name: service
    values: [$SERVICES]
EOF

		# 5. Status of one service (read).
		script service-status <<'EOF'
#!/bin/sh
systemctl status "$1" --no-pager --lines=20 2>&1
exit 0
EOF
		put "$ACTIONS/service-status.yml" <<EOF
name: service-status
title: Service status
description: Is it running, since when, and its last log lines.
mode: read
command: $SCRIPTS/service-status
timeout: 30
args:
  - name: service
    values: [$SERVICES]
EOF

		# 6. Restart one service (write: runs as root after Face ID).
		script restart-service <<'EOF'
#!/bin/sh
set -e
echo "Restarting $1..."
systemctl restart "$1"
sleep 2
systemctl is-active "$1" && echo "$1 is running."
EOF
		put "$ACTIONS/restart-service.yml" <<EOF
name: restart-service
title: Restart a service
description: Restarts the service you pick and checks that it came back. Edit the list in /etc/monagent/actions.d/restart-service.yml.
mode: write
command: $SCRIPTS/restart-service
timeout: 120
args:
  - name: service
    values: [$SERVICES]
EOF
	fi

	# 7. Install updates (write).
	script install-updates <<EOF
#!/bin/sh
set -e
case "$PKG" in
apt)
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q
	apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
	;;
dnf) dnf -y -q upgrade ;;
yum) yum -y -q upgrade ;;
zypper) zypper --non-interactive -q update ;;
*) echo "No supported package tool found."; exit 1 ;;
esac
if [ -f /var/run/reboot-required ] || { command -v needs-restarting >/dev/null 2>&1 && ! needs-restarting -r >/dev/null 2>&1; }; then
	echo "A restart is needed to finish (use the \"Restart the server\" action)."
fi
echo "Updates installed."
EOF
	put "$ACTIONS/install-updates.yml" <<EOF
name: install-updates
title: Install updates
description: Installs every pending update (keeps your config files). Can take several minutes.
mode: write
command: $SCRIPTS/install-updates
timeout: 600
EOF

	# 8. Free disk space (write).
	script clean-disk <<EOF
#!/bin/sh
echo "Before:"; df -h / | tail -n 1
case "$PKG" in
apt) apt-get clean; apt-get -y -q autoremove --purge ;;
dnf) dnf -q clean all ;;
yum) yum -q clean all ;;
zypper) zypper -q clean --all ;;
esac
journalctl --vacuum-time=14d 2>&1 | tail -n 1
echo "After:"; df -h / | tail -n 1
EOF
	put "$ACTIONS/clean-disk.yml" <<EOF
name: clean-disk
title: Free disk space
description: Deletes downloaded package files, unused packages and system logs older than 14 days.
mode: write
command: $SCRIPTS/clean-disk
timeout: 300
EOF

	# 9. Restart the server (write), in 1 minute so the app gets the answer.
	script reboot-server <<'EOF'
#!/bin/sh
shutdown -r +1 "EchoGard: restart requested from the app" 2>&1
echo "The server restarts in 1 minute. To cancel: sudo shutdown -c"
EOF
	put "$ACTIONS/reboot-server.yml" <<EOF
name: reboot-server
title: Restart the server
description: Restarts the whole server in 1 minute. It is offline for 1-3 minutes.
mode: write
command: $SCRIPTS/reboot-server
timeout: 30
EOF

	# Only where the program exists.
	if command -v nginx >/dev/null 2>&1; then
		script reload-nginx <<'EOF'
#!/bin/sh
set -e
nginx -t 2>&1
systemctl reload nginx
echo "nginx reloaded."
EOF
		put "$ACTIONS/reload-nginx.yml" <<EOF
name: reload-nginx
title: Reload nginx
description: Checks the configuration and reloads nginx without dropping connections. Stops if the check fails.
mode: write
command: $SCRIPTS/reload-nginx
timeout: 60
EOF
	fi
	if command -v certbot >/dev/null 2>&1; then
		script renew-certificates <<'EOF'
#!/bin/sh
certbot renew --non-interactive 2>&1
EOF
		put "$ACTIONS/renew-certificates.yml" <<EOF
name: renew-certificates
title: Renew certificates
description: Renews the Let's Encrypt certificates that are close to expiring (certbot).
mode: write
command: $SCRIPTS/renew-certificates
timeout: 300
EOF
	fi
	if command -v resolvectl >/dev/null 2>&1; then
		script flush-dns <<'EOF'
#!/bin/sh
resolvectl flush-caches && echo "DNS cache cleared."
EOF
		put "$ACTIONS/flush-dns.yml" <<EOF
name: flush-dns
title: Clear the DNS cache
description: Forgets cached DNS answers (systemd-resolved), for when a name points to an old address.
mode: write
command: $SCRIPTS/flush-dns
timeout: 30
EOF
	fi
fi

echo "==> Starting the runner socket"
systemctl daemon-reload
systemctl enable monagent-actions.socket >/dev/null 2>&1
systemctl restart monagent-actions.socket
systemctl restart monagent

echo "==> Checking the action files"
/usr/local/bin/monagent actions check --dir "$CONF" || true

if [ -n "$PAIR" ]; then
	echo "==> Pairing your iPhone"
	if /usr/local/bin/monagent pair-device "$PAIR" --name "$PAIR_NAME" ${PAIR_EXPECT:+--expect "$PAIR_EXPECT"} --yes; then
		echo
		echo "Runbooks are on and your iPhone is paired. Open the server in the app: Runbooks."
		exit 0
	fi
	echo "Pairing failed; pair from the app instead (Runbooks > Pair this iPhone)."
fi

cat <<'EOF'

Runbooks are on.
Next, in the app: Servers > this server > Runbooks > pair this iPhone.
It shows a command like:
    sudo monagent pair-device <KEY> --name "<your iPhone>"
Run it here, compare the fingerprint with the app and answer y.
The actions appear in the app within 5 minutes (pull to refresh).
EOF
