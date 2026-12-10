#!/bin/sh
# monagent installer. Read it before running it: every step is printed and
# confirmed first. The agent only sends data out over HTTPS to one host,
# opens no ports and never runs commands sent from the network.
#
#   curl -fsSL https://HUB/install.sh | sudo sh -s -- --url https://HUB --code ABCD2345
#
# Options:
#   --url URL        hub URL (required)
#   --code CODE      one-time code from the app (required). F-XXXXXXXX is a fleet
#                    code: the same command enrolls many machines, each one
#                    becomes a server named after its host name
#   -y               do not ask for confirmation
#   --docker         show your Docker containers in the app (read-only, see below)
#   --journal        let the agent read the systemd journal (for journal Tripwires)
#   --actions        Runbooks: run scripts you place in /etc/monagent/actions.d, only for
#                    requests signed by an iPhone you pair (needs systemd; see the plan).
#                    Also adds the starter actions (disk, updates, restart a service...)
#   --pair KEY       with --actions: pair the iPhone whose public key the app put in this
#                    command, so it can sign Runbook requests (Face ID) right away
#   --pair-name NAME the name shown for that iPhone (default "iPhone")
#   --no-auto-update do not install the updater (monagent-update.timer, or a cron job
#                    without systemd); update by running this installer again
#
# Works on 64-bit and 32-bit x86 and ARM (ARMv6 and newer), kernel 3.2 or newer.
# Without systemd (Alpine, Devuan, older SysV systems) it installs an OpenRC or
# SysV init script; --docker, --journal and --actions still need systemd.
#   --binary PATH    use a local monagent binary instead of downloading
#   --download URL   where to download binaries (default: URL/download)
#   --allow-http     accept a plain http:// hub (local testing only)
set -eu

URL="" CODE="" YES=0 BINARY="" DOWNLOAD="" ALLOW_HTTP="" DOCKER=0 JOURNAL=0 ACTIONS=0 AUTOUPDATE=1 PAIR="" PAIR_NAME="iPhone" PAIR_EXPECT=""
# --docker runs this container; override to pin an image by digest.
PROXY_IMAGE="${MONAGENT_PROXY_IMAGE:-wollomatic/socket-proxy:1}"
PROXY_NAME="monagent-docker-proxy"
PROXY_PORT=2375
# Set at release time to the exact workflow identity that signs checksums.txt,
# e.g. https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/vX.Y.Z
# Empty means the signature check is skipped (checksums are still verified).
SIGNER_IDENTITY=""
while [ $# -gt 0 ]; do
	case "$1" in
	--url) URL="$2"; shift 2 ;;
	--code) CODE="$2"; shift 2 ;;
	-y|--yes) YES=1; shift ;;
	--docker) DOCKER=1; shift ;;
	--journal) JOURNAL=1; shift ;;
	--actions) ACTIONS=1; shift ;;
	--pair) PAIR="${2:-}"; ACTIONS=1; shift 2 ;;
	--pair-name) PAIR_NAME="${2:-}"; shift 2 ;;
	--pair-expect) PAIR_EXPECT="${2:-}"; shift 2 ;;
	--no-auto-update) AUTOUPDATE=0; shift ;;
	--binary) BINARY="$2"; shift 2 ;;
	--download) DOWNLOAD="$2"; shift 2 ;;
	--allow-http) ALLOW_HTTP="--allow-http"; shift ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
done

die() { echo "monagent install: $*" >&2; exit 1; }

[ -n "$URL" ] || die "--url is required"
[ -n "$CODE" ] || die "--code is required"
if [ -n "$PAIR" ]; then
	# A P-256 public key, base64url (the app writes it); checked again by the agent.
	printf '%s' "$PAIR" | grep -Eq '^[A-Za-z0-9_-]{60,120}$' || die "--pair is not a device key from the app"
	[ -n "$PAIR_NAME" ] && [ "${#PAIR_NAME}" -le 160 ] || die "--pair-name is too long"
	[ -z "$PAIR_EXPECT" ] || printf '%s' "$PAIR_EXPECT" | grep -Eq '^[0-9A-Fa-f]{16,64}$' || die "--pair-expect is not a fingerprint from the app"
fi
[ "$(id -u)" = "0" ] || die "run as root (sudo)"
[ "$(uname -s)" = "Linux" ] || die "this installer is for Linux"
case "$URL" in
https://*) ;;
http://*) [ -n "$ALLOW_HTTP" ] || die "the hub URL must use https:// (--allow-http is for local testing only)" ;;
*) die "the hub URL must start with https://" ;;
esac
[ -n "$DOWNLOAD" ] || DOWNLOAD="${URL%/}/download"
case "$DOWNLOAD" in
https://*) ;;
http://*) [ -n "$ALLOW_HTTP" ] || die "the download URL must use https:// (--allow-http is for local testing only)" ;;
*) die "the download URL must start with https://" ;;
esac

case "$(uname -m)" in
x86_64|amd64) ARCH=amd64 ;;
aarch64|arm64|armv8b|armv8l) ARCH=arm64 ;;
i386|i486|i586|i686|x86) ARCH=386 ;;
armv6l|armv6|armv7l|armv7|armhf) ARCH=arm ;;
*) die "unsupported architecture $(uname -m) (supported: x86_64, aarch64, i686, armv6/armv7)" ;;
esac
# armv8l is a 32-bit userland on a 64-bit ARM CPU: the 32-bit build fits it.
[ "$(uname -m)" = armv8l ] && ARCH=arm

HOST="$(echo "$URL" | sed -e 's#^[a-z]*://##' -e 's#/.*##')"
HAS_SYSTEMD=0
[ -d /run/systemd/system ] && HAS_SYSTEMD=1
# Without systemd: OpenRC (Alpine, Gentoo) or a SysV init script.
INIT=systemd
if [ "$HAS_SYSTEMD" != 1 ]; then
	if command -v openrc-run >/dev/null 2>&1 || [ -x /sbin/openrc-run ]; then INIT=openrc
	elif [ -d /etc/init.d ]; then INIT=sysv
	else INIT=none; fi
fi

if [ "$JOURNAL" = 1 ] || [ "$DOCKER" = 1 ] || [ "$ACTIONS" = 1 ]; then
	[ "$HAS_SYSTEMD" = 1 ] || die "--docker, --journal and --actions need systemd"
fi
if [ "$DOCKER" = 1 ]; then
	command -v docker >/dev/null 2>&1 || die "--docker needs Docker installed (the docker command was not found)"
	[ -S /var/run/docker.sock ] || die "--docker needs the Docker socket at /var/run/docker.sock"
	docker info >/dev/null 2>&1 || die "--docker: the Docker daemon does not answer"
fi
if [ "$JOURNAL" = 1 ]; then
	getent group systemd-journal >/dev/null 2>&1 || die "--journal: this machine has no systemd-journal group"
fi

N=5
cat <<EOF

monagent will:
  1. Install /usr/local/bin/monagent ($ARCH) and /usr/local/bin/monagent-uninstall
  2. Create the system user 'monagent' (no login, no home, no sudo)
  3. Store its config and token in /etc/monagent (token readable only by monagent)
  4. Keep a local log of everything it sends in /var/log/monagent/audit.log
EOF
case "$INIT" in
systemd) echo "  5. Run as a hardened systemd service (read-only system, no new privileges)" ;;
openrc) echo "  5. Run as the OpenRC service 'monagent' (user monagent, restarted if it stops)" ;;
sysv) echo "  5. Run from the init script /etc/init.d/monagent as the user monagent (started at boot)" ;;
*) echo "  5. Not start it by itself (no systemd, OpenRC or /etc/init.d): you start it" ;;
esac
if [ "$JOURNAL" = 1 ]; then
	N=$((N + 1))
	cat <<EOF
  $N. Add the user 'monagent' to the group 'systemd-journal' (--journal). This lets it
     read the system journal: it follows it only for the journal Tripwires you add
     in the app and sends only the lines that match (500 characters max). The
     journal can hold sensitive text, so add only what you need.
EOF
fi
if [ "$DOCKER" = 1 ]; then
	N=$((N + 1))
	cat <<EOF
  $N. Start a read-only Docker socket proxy (--docker): the container '$PROXY_NAME'
     ($PROXY_IMAGE), bound to 127.0.0.1:$PROXY_PORT only. It forwards just three
     GET calls to the Docker socket: list containers, inspect one, read its
     stats. Everything else (start, stop, exec, create, logs, images) is
     refused. monagent never gets the Docker socket itself.
     Trade-off: the proxy container itself must read /var/run/docker.sock, and
     whoever can reach 127.0.0.1:$PROXY_PORT on this machine can list your
     containers (names, images, state, restart counts, CPU and memory), but
     nothing else. "docker inspect" through the proxy also shows each
     container's environment variables; monagent never reads or sends them,
     but another local program could. Skip --docker if other users on this
     machine must not see that.
EOF
fi
if [ "$AUTOUPDATE" = 1 ] && [ "$HAS_SYSTEMD" = 1 ]; then
	N=$((N + 1))
	cat <<EOF
  $N. Keep the agent up to date (skip with --no-auto-update): monagent-update.timer runs
     "monagent self-update" as root about every 6 hours. It installs a new version only
     if the release is signed with the EchoGard release key built into the agent and
     the binary matches the signed hash; it keeps the old binary and puts it back if
     the new agent does not report within 150 s. It never installs anything else and
     never runs commands from the hub. "Update now" in the app starts it right away.
     Trade-off: the updater runs as root (it replaces /usr/local/bin/monagent); its
     service can write only that folder, its own state and the audit log.
EOF
fi
if [ "$AUTOUPDATE" = 1 ] && [ "$HAS_SYSTEMD" != 1 ] && [ "$INIT" != none ]; then
	N=$((N + 1))
	cat <<EOF
  $N. Keep the agent up to date (skip with --no-auto-update): a cron job runs
     "monagent self-update --if-due" as root every 15 minutes; it asks the hub about
     every 6 hours, or right away after "Update now" in the app. It installs a new
     version only if the release is signed with the EchoGard release key built into
     the agent, and puts the old binary back if the new one does not report in 150 s.
     Needs cron running (crond on Alpine).
EOF
fi
if [ "$ACTIONS" = 1 ]; then
	N=$((N + 1))
	cat <<EOF
  $N. Turn on Runbooks (--actions): create /etc/monagent/actions.d (your YAML files, one per
     script) and /etc/monagent/devices.d (the iPhones you pair), both owned by root and
     not writable by anyone else, and install the units monagent-actions.socket and
     monagent-actions.service (a socket on /run/monagent/actions.sock, owner root,
     group monagent, mode 0660), plus starter actions (scripts in /usr/local/sbin/echogard:
     disk and memory use, top processes, failed services, pending updates, install updates,
     restart a service, clean the disk, reboot; your own files are never overwritten).
     Nothing runs until an iPhone is paired$( [ -n "$PAIR" ] && printf ': this command pairs "%s"' "$PAIR_NAME" ). The agent and the
     service both check every request again (signature of a paired iPhone, this
     server, 2-minute expiry, nonce never seen, action and arguments from your file),
     so the hub alone can never run anything.
     Trade-off: "read" actions run as the user 'monagent' inside the agent's sandbox
     (read-only system, no new privileges). "write" actions run AS ROOT through the
     service, which is hardened only as far as running your own admin scripts allows:
     no new privileges, no SUID files, private /tmp, no kernel module or clock
     changes; it has NO file system, network or capability restrictions, because your
     scripts need them. So a script you list as "write" can do anything root can. List
     only scripts you trust, keep them and their folders owned by root and not
     writable by others (the agent refuses files that are not), and unpair phones you
     no longer use. Every run (accepted or rejected, never the output) is written to
     /var/log/monagent/audit.log.
EOF
fi
cat <<EOF

It connects only to:  $HOST (HTTPS, outbound)
It never:             opens a port, runs remote commands, reads files you did not pick
Check it any time:    monagent preview   |   monagent permissions

EOF

if [ "$YES" != 1 ]; then
	if [ -r /dev/tty ]; then
		printf "Continue? [y/N] "
		read -r answer </dev/tty || answer=""
		case "$answer" in y|Y|yes|YES) ;; *) die "cancelled" ;; esac
	else
		die "no terminal to confirm; re-run with -y to accept"
	fi
fi

fetch() { # url dest
	if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
	elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
	else die "need curl or wget"; fi
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
	else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -n "$BINARY" ]; then
	cp "$BINARY" "$TMP/monagent"
	echo "• Using local binary $BINARY"
else
	NAME="monagent-linux-$ARCH"
	echo "• Downloading $NAME"
	fetch "$DOWNLOAD/$NAME" "$TMP/monagent"
	fetch "$DOWNLOAD/checksums.txt" "$TMP/checksums.txt"
	WANT="$(grep " $NAME\$" "$TMP/checksums.txt" | cut -d' ' -f1)"
	[ -n "$WANT" ] || die "no checksum for $NAME"
	GOT="$(sha256 "$TMP/monagent")"
	[ "$WANT" = "$GOT" ] || die "checksum mismatch for $NAME (got $GOT)"
	echo "✓ Checksum verified"
	if [ -z "$SIGNER_IDENTITY" ]; then
		echo "  (signature check skipped: this build has no pinned signer identity)"
	elif command -v cosign >/dev/null 2>&1 && fetch "$DOWNLOAD/checksums.txt.sigstore.json" "$TMP/checksums.sig" 2>/dev/null; then
		cosign verify-blob --bundle "$TMP/checksums.sig" --certificate-identity "$SIGNER_IDENTITY" \
			--certificate-oidc-issuer https://token.actions.githubusercontent.com "$TMP/checksums.txt" >/dev/null 2>&1 \
			&& echo "✓ Signature verified (cosign)" || die "signature check failed"
	else
		echo "  (install cosign to also verify the release signature)"
	fi
fi

install -m 0755 "$TMP/monagent" /usr/local/bin/monagent

# useradd --system takes the highest free system UID, usually 999: the UID the
# mysql, postgres and redis container images run as. Their processes then show
# as "monagent" in ps and top. Start below that range.
free_uid() {
	command -v getent >/dev/null 2>&1 || return 0
	u=979
	while [ "$u" -ge 200 ]; do
		getent passwd "$u" >/dev/null 2>&1 || { echo "$u"; return 0; }
		u=$((u - 1))
	done
}
if ! id monagent >/dev/null 2>&1; then
	uid="$(free_uid)"
	if command -v useradd >/dev/null 2>&1; then
		useradd --system ${uid:+--uid "$uid"} --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin monagent 2>/dev/null \
			|| useradd --system ${uid:+--uid "$uid"} --no-create-home --home-dir /nonexistent --shell /sbin/nologin monagent
	else
		adduser -S -D -H ${uid:+-u "$uid"} -s /sbin/nologin monagent
	fi
	echo "✓ Created user monagent"
fi
# No extra groups unless --journal was given (and shown in the plan above).
if [ "$JOURNAL" = 1 ]; then
	if command -v usermod >/dev/null 2>&1; then usermod -aG systemd-journal monagent
	else gpasswd -a monagent systemd-journal >/dev/null; fi
	echo "✓ Added monagent to the systemd-journal group"
fi

if [ "$DOCKER" = 1 ]; then
	# Read-only proxy: GET list, inspect and stats of containers, nothing else.
	# Host networking + listen on 127.0.0.1 keeps it off the network; the
	# proxy accepts connections from 127.0.0.1 only (its default).
	DOCKER_GID="$(stat -c %g /var/run/docker.sock)"
	ALLOW_GET='^(/v[0-9.]+)?/containers/(json|[0-9a-f]{12,64}/(json|stats))$'
	docker rm -f "$PROXY_NAME" >/dev/null 2>&1 || true
	docker run -d --name "$PROXY_NAME" --restart unless-stopped \
		--network host --read-only --cap-drop ALL --security-opt no-new-privileges \
		--user "65534:$DOCKER_GID" -v /var/run/docker.sock:/var/run/docker.sock:ro \
		"$PROXY_IMAGE" -listenip=127.0.0.1 -port="$PROXY_PORT" -allowfrom=127.0.0.1/32 \
		-allowGET="$ALLOW_GET" >/dev/null \
		|| die "could not start the Docker proxy ($PROXY_IMAGE)"
	echo "✓ Docker proxy running on 127.0.0.1:$PROXY_PORT (read-only: list, inspect, stats)"
fi

mkdir -p /etc/monagent /var/log/monagent /var/lib/monagent
chown root:monagent /etc/monagent && chmod 0750 /etc/monagent
chown monagent:monagent /var/log/monagent /var/lib/monagent && chmod 0750 /var/log/monagent /var/lib/monagent

if [ "$ACTIONS" = 1 ]; then
	# root:root 0755 inside /etc/monagent (root:monagent 0750): the agent can read
	# them, only root can change them.
	install -d -m 0755 -o root -g root /etc/monagent/actions.d /etc/monagent/devices.d
	echo "✓ Created /etc/monagent/actions.d and /etc/monagent/devices.d"
fi

if [ -f /etc/monagent/config.json ]; then
	echo "  This computer already has the EchoGard agent: it stays the same server in your account."
fi
/usr/local/bin/monagent enroll --url "$URL" --code "$CODE" --dir /etc/monagent $ALLOW_HTTP
chown monagent:monagent /etc/monagent/token && chmod 0600 /etc/monagent/token
chown root:monagent /etc/monagent/config.json && chmod 0640 /etc/monagent/config.json
echo "✓ Enrolled"

cat >/usr/local/bin/monagent-uninstall <<'EOF'
#!/bin/sh
set -e
[ "$(id -u)" = "0" ] || { echo "run as root (sudo)" >&2; exit 1; }
if [ -d /run/systemd/system ]; then
	systemctl disable --now monagent 2>/dev/null || true
	systemctl disable --now monagent-actions.socket monagent-actions.service 2>/dev/null || true
	systemctl disable --now monagent-update.timer monagent-update.path monagent-update.service 2>/dev/null || true
	rm -f /etc/systemd/system/monagent.service /etc/systemd/system/monagent-actions.socket /etc/systemd/system/monagent-actions.service
	rm -f /etc/systemd/system/monagent-update.service /etc/systemd/system/monagent-update.timer /etc/systemd/system/monagent-update.path
	rm -rf /etc/systemd/system/monagent.service.d
	systemctl daemon-reload
fi
if [ -f /etc/init.d/monagent ]; then
	if command -v rc-service >/dev/null 2>&1; then
		rc-service monagent stop >/dev/null 2>&1 || true
		rc-update del monagent default >/dev/null 2>&1 || true
	else
		/etc/init.d/monagent stop >/dev/null 2>&1 || true
		if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f monagent remove >/dev/null 2>&1 || true
		elif command -v chkconfig >/dev/null 2>&1; then chkconfig --del monagent >/dev/null 2>&1 || true; fi
	fi
	rm -f /etc/init.d/monagent
fi
rm -f /etc/cron.d/monagent-update /etc/periodic/15min/monagent-update
if command -v docker >/dev/null 2>&1; then
	docker rm -f monagent-docker-proxy >/dev/null 2>&1 || true
fi
rm -rf /var/lib/monagent-actions /var/lib/monagent-update /run/monagent
# Your action files are yours: keep them if there are any.
if [ -n "$(ls -A /etc/monagent/actions.d 2>/dev/null)" ]; then
	find /etc/monagent -mindepth 1 -maxdepth 1 ! -name actions.d -exec rm -rf {} +
	echo "kept your action files in /etc/monagent/actions.d (delete that folder if you do not need it)"
else
	rm -rf /etc/monagent
fi
rm -rf /var/lib/monagent /var/log/monagent /usr/local/bin/monagent
userdel monagent 2>/dev/null || deluser monagent 2>/dev/null || true
rm -f /usr/local/bin/monagent-uninstall
echo "monagent removed"
EOF
chmod 0755 /usr/local/bin/monagent-uninstall

if [ "$HAS_SYSTEMD" = 1 ]; then
	cat >/etc/systemd/system/monagent.service <<'EOF'
[Unit]
Description=monagent server monitor (outbound HTTPS only)
After=network-online.target
Wants=network-online.target

[Service]
User=monagent
Group=monagent
ExecStart=/usr/local/bin/monagent run --dir /etc/monagent --audit /var/log/monagent/audit.log
Restart=on-failure
RestartSec=10
# Exit code 3 = token revoked in the app: stay stopped.
RestartPreventExitStatus=3
NoNewPrivileges=yes
ProtectSystem=strict
# read-only (not "yes") so disk usage of a /home mount is still visible;
# the agent never reads files there.
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallArchitectures=native
ReadWritePaths=/var/log/monagent /var/lib/monagent

[Install]
WantedBy=multi-user.target
EOF
	if [ "$DOCKER" = 1 ]; then
		mkdir -p /etc/systemd/system/monagent.service.d
		cat >/etc/systemd/system/monagent.service.d/docker.conf <<EOF
[Service]
Environment=MONAGENT_DOCKER=tcp://127.0.0.1:$PROXY_PORT
EOF
	fi
	if [ "$ACTIONS" = 1 ]; then
		# Socket activation: systemd owns /run/monagent/actions.sock and starts the
		# runner on the first connection; the runner exits again when idle.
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
	fi
	if [ "$AUTOUPDATE" = 1 ]; then
		cat >/etc/systemd/system/monagent-update.service <<'EOF'
[Unit]
Description=monagent self-update (installs releases signed with the EchoGard key only)
After=network-online.target
Wants=network-online.target

[Service]
# Root on purpose: it replaces /usr/local/bin/monagent and restarts the agent.
# It verifies the release signature itself and never trusts the agent or the hub.
Type=oneshot
ExecStart=/usr/local/bin/monagent self-update --dir /etc/monagent
TimeoutStartSec=15min
StateDirectory=monagent-update
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/usr/local/bin /var/log/monagent
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
EOF
		cat >/etc/systemd/system/monagent-update.timer <<'EOF'
[Unit]
Description=Check for a signed monagent release about every 6 hours

[Timer]
OnBootSec=15min
OnUnitActiveSec=6h
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF
		cat >/etc/systemd/system/monagent-update.path <<'EOF'
[Unit]
Description=Start the monagent updater when the owner presses Update now

[Path]
PathModified=/var/lib/monagent/update-now
Unit=monagent-update.service

[Install]
WantedBy=paths.target
EOF
	else
		systemctl disable --now monagent-update.timer monagent-update.path >/dev/null 2>&1 || true
		rm -f /etc/systemd/system/monagent-update.service /etc/systemd/system/monagent-update.timer /etc/systemd/system/monagent-update.path
	fi
	systemctl daemon-reload
	systemctl enable monagent >/dev/null 2>&1
	systemctl restart monagent >/dev/null 2>&1
	if [ "$AUTOUPDATE" = 1 ]; then
		systemctl enable --now monagent-update.timer monagent-update.path >/dev/null 2>&1
		echo "✓ Automatic updates on (signed releases only; turn off per server in the app)"
	fi
	if [ "$ACTIONS" = 1 ]; then
		systemctl enable monagent-actions.socket >/dev/null 2>&1
		systemctl restart monagent-actions.socket >/dev/null 2>&1
		echo "✓ Runbooks on: socket /run/monagent/actions.sock"
		# Starter actions and pairing: the same script the app uses for a server
		# installed without --actions, from the same hub.
		if fetch "${URL%/}/enable-runbooks.sh" "$TMP/enable-runbooks.sh" 2>/dev/null; then
			if [ -n "$PAIR" ]; then
				sh "$TMP/enable-runbooks.sh" --pair "$PAIR" --pair-name "$PAIR_NAME" --pair-expect "$PAIR_EXPECT" || echo "  (starter actions or pairing failed; the app shows how to finish)"
			else
				sh "$TMP/enable-runbooks.sh" || echo "  (starter actions failed; the app shows how to finish)"
			fi
		else
			echo "  Starter actions: could not download them; in the app, Runbooks shows the command."
		fi
	fi
	echo "✓ Service started"
	echo
	echo "Done. Check your phone: the server appears within 30 seconds."
elif [ "$INIT" = openrc ]; then
	cat >/etc/init.d/monagent <<'EOF'
#!/sbin/openrc-run
# EchoGard agent (outbound HTTPS only), written by install.sh.
name="monagent"
description="EchoGard server monitor (outbound HTTPS only)"
command="/usr/local/bin/monagent"
command_args="run --dir /etc/monagent --audit /var/log/monagent/audit.log"
command_user="monagent:monagent"
supervisor=supervise-daemon
respawn_delay=10
respawn_max=10
respawn_period=3600
output_log="/var/log/monagent/agent.log"
error_log="/var/log/monagent/agent.log"

depend() {
	need net
	after firewall
}
EOF
	chmod 0755 /etc/init.d/monagent
	rc-update add monagent default >/dev/null 2>&1
	rc-service monagent restart >/dev/null 2>&1 || rc-service monagent start >/dev/null 2>&1
	echo "✓ OpenRC service started (rc-service monagent status)"
elif [ "$INIT" = sysv ]; then
	cat >/etc/init.d/monagent <<'EOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          monagent
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: EchoGard server monitor (outbound HTTPS only)
### END INIT INFO
# chkconfig: 2345 90 10
# description: EchoGard server monitor (outbound HTTPS only)
PIDFILE=/var/run/monagent.pid
LOG=/var/log/monagent/agent.log
CMD="/usr/local/bin/monagent run --dir /etc/monagent --audit /var/log/monagent/audit.log"

running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }
start() {
	running && return 0
	su -s /bin/sh monagent -c "nohup $CMD >>$LOG 2>&1 </dev/null & echo \$!" >"$PIDFILE"
}
stop() {
	if running; then
		kill "$(cat "$PIDFILE")"
		i=0
		while running && [ $i -lt 30 ]; do sleep 1; i=$((i + 1)); done
	fi
	rm -f "$PIDFILE"
}
case "$1" in
start) start ;;
stop) stop ;;
restart) stop; start ;;
status) if running; then echo "monagent is running"; else echo "monagent is stopped"; exit 3; fi ;;
*) echo "usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
EOF
	chmod 0755 /etc/init.d/monagent
	if command -v update-rc.d >/dev/null 2>&1; then update-rc.d monagent defaults >/dev/null 2>&1
	elif command -v chkconfig >/dev/null 2>&1; then chkconfig --add monagent >/dev/null 2>&1
	else echo "  (no update-rc.d or chkconfig: add /etc/init.d/monagent start to your boot scripts)"; fi
	/etc/init.d/monagent restart
	echo "✓ Started with /etc/init.d/monagent (status: /etc/init.d/monagent status)"
else
	echo
	echo "No systemd, OpenRC or /etc/init.d found. Start the agent with:"
	echo "  su -s /bin/sh monagent -c '/usr/local/bin/monagent run --dir /etc/monagent --audit /var/log/monagent/audit.log'"
fi
if [ "$HAS_SYSTEMD" != 1 ] && [ "$INIT" != none ]; then
	UPDATE_CMD="/usr/local/bin/monagent self-update --dir /etc/monagent --if-due"
	rm -f /etc/cron.d/monagent-update /etc/periodic/15min/monagent-update
	if [ "$AUTOUPDATE" != 1 ]; then
		:
	elif [ -d /etc/periodic/15min ]; then
		printf '#!/bin/sh\n# EchoGard agent updates (signed releases only), written by install.sh.\n%s >/dev/null 2>&1\n' "$UPDATE_CMD" >/etc/periodic/15min/monagent-update
		chmod 0755 /etc/periodic/15min/monagent-update
		echo "✓ Automatic updates on (/etc/periodic/15min; crond must be running)"
	elif [ -d /etc/cron.d ]; then
		printf '# EchoGard agent updates (signed releases only), written by install.sh.\n*/15 * * * * root %s >/dev/null 2>&1\n' "$UPDATE_CMD" >/etc/cron.d/monagent-update
		chmod 0644 /etc/cron.d/monagent-update
		echo "✓ Automatic updates on (/etc/cron.d/monagent-update)"
	else
		echo "  (no cron found: update by running this installer again)"
	fi
	echo
	echo "Done. Check your phone: the server appears within 30 seconds."
fi
echo "Remove it any time with: sudo monagent-uninstall"
