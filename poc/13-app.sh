#!/usr/bin/env bash
# T2.17 slice 1: can a vhost run one program behind the front Apache, as safely as a PHP site?
# Standalone, to run as root on a fresh, disposable AlmaLinux 9 VM. It refuses a server with
# Paddock on it. It installs packages and removes everything else it made.
# Usage: 13-app.sh [--port 8000] [--program DIR/NAME]
# --program also runs a real program, after the checks with the stand-in. Its whole folder DIR
# is copied, so leave out credentials it must not use from a test VM.
set -uo pipefail

FAILS=0
pass() { printf 'PASS %s\n' "$*"; }
fail() {
	printf 'FAIL %s\n' "$*"
	FAILS=$((FAILS + 1))
}
info() { printf '.... %s\n' "$*"; }
check() {
	local desc=$1
	shift
	if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}
refute() {
	local desc=$1
	shift
	if "$@" >/dev/null 2>&1; then fail "$desc"; else pass "$desc"; fi
}
# same DESCRIPTION WANT GOT
same() {
	if [[ $2 == "$3" ]]; then pass "$1"; else fail "$1 (want '$2', got '$3')"; fi
}
die() {
	echo "STOP $*" >&2
	exit 2
}
wait_for() {
	local tries=$1
	shift
	while ((tries-- > 0)); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 0.5
	done
	return 1
}

PORT=8000
PROGRAM=
while [[ $# -gt 0 ]]; do
	case $1 in
	--port) PORT=${2:?--port needs a number} && shift 2 ;;
	--program) PROGRAM=${2:?--program needs a path} && shift 2 ;;
	*) die "unknown argument: $1" ;;
	esac
done

WWW=/srv/www
APP=v65531
OTHER=v65532
APP_UID=1000065531
OTHER_UID=1000065532
HOME_DIR=$WWW/$APP
UNIT=apptrial.service
SLICE=apptrial.slice
DOMAIN=app.test
TABLE=apptrial
MODULE=apptrial
LIB=/usr/local/lib/apptrial
CONF=/etc/httpd/conf.d/apptrial.conf
IMG=/var/lib/apptrial.img
NETNS=apptrial
VETH=apptrial0
HOST_IP=192.0.2.1
PEER_IP=192.0.2.2
FCONTEXT="$WWW(/.*)?"

[[ $EUID -eq 0 ]] || die "run as root"
if [[ ! $PORT =~ ^[0-9]{4,5}$ ]] || ((PORT < 1024 || PORT > 32767)); then
	die "the port must be 1024 to 32767"
fi
# shellcheck source=/dev/null
source /etc/os-release
[[ ${ID:-} == almalinux && ${VERSION_ID%%.*} == 9 ]] || die "this needs AlmaLinux 9, found ${PRETTY_NAME:-unknown}"
[[ $(getenforce) == Enforcing ]] || die "SELinux must be enforcing"
if rpm -q paddock >/dev/null 2>&1 || [[ -e /etc/paddock || -e /var/lib/paddock ]]; then
	die "Paddock is on this server; run this on a disposable VM only"
fi
[[ ! -e $WWW ]] || die "$WWW exists; run this on a fresh VM"
for name in "$APP" "$OTHER"; do
	getent passwd "$name" >/dev/null && die "user $name exists"
done
if [[ -n $PROGRAM ]]; then
	[[ -f $PROGRAM ]] || die "$PROGRAM is not a file"
	PROGRAM=$(realpath "$PROGRAM")
fi

info "installing packages"
packages=(httpd mod_ssl firewalld nftables policycoreutils-python-utils xfsprogs iproute curl
	python3 audit util-linux procps-ng libatomic)
dnf -y -q install "${packages[@]}" >/dev/null || die "installing packages failed"
[[ -z $(ss -Hltn "sport = :$PORT") ]] || die "port $PORT is in use"

TMP=$(mktemp -d)
TOKEN=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
START=("$(date '+%x')" "$(date '+%T')")
OLD_NS=$(sysctl -n user.max_user_namespaces)
MARKER=/tmp/apptrial-marker

cleanup() {
	systemctl disable --now "$UNIT" 2>/dev/null
	systemctl stop apptrial-hijack apptrial-backend apptrial-other apptrial-mail25 \
		apptrial-mail587 apptrial-epp "$SLICE" 2>/dev/null
	systemctl reset-failed 'apptrial*' 2>/dev/null
	rm -f "/etc/systemd/system/$UNIT" "/etc/systemd/system/$SLICE" "$CONF" "$MARKER"
	systemctl daemon-reload
	systemctl reload httpd 2>/dev/null
	nft delete table inet "$TABLE" 2>/dev/null
	firewall-cmd -q --zone=trusted --remove-interface="$VETH" 2>/dev/null
	ip link delete "$VETH" 2>/dev/null
	ip netns delete "$NETNS" 2>/dev/null
	semanage port -d -p tcp "$PORT" 2>/dev/null
	semanage fcontext -d "$FCONTEXT" 2>/dev/null
	semodule -r "$MODULE" 2>/dev/null
	pkill -KILL -u "$APP_UID" 2>/dev/null
	pkill -KILL -u "$OTHER_UID" 2>/dev/null
	if mountpoint -q "$WWW"; then umount "$WWW"; fi
	rmdir "$WWW" 2>/dev/null
	rm -rf "$IMG" "$LIB" "$TMP" "/run/systemd/system.control/$SLICE.d"
	for name in "$APP" "$OTHER"; do
		getent passwd "$name" >/dev/null && userdel "$name"
		getent group "$name" >/dev/null && groupdel "$name"
		rm -f "/var/spool/mail/$name"
	done
	sysctl -q -w "user.max_user_namespaces=$OLD_NS"
}

# denials DATE TIME: what the app's domain was denied since then, one line per kind.
denials() {
	ausearch --input-logs -m avc -ts "$1" "$2" 2>/dev/null | grep 'scontext=[^ ]*:paddock_app_t:' |
		sed -nE 's/.*denied +\{ ([^}]*) \}.* tcontext=[^:]*:[^:]*:([^: ]*).* tclass=([^ ]*).*/\3 \2 { \1 }/p' |
		sort | uniq -c | sed 's/^/     /'
}

finish() {
	local rc=$?
	trap - EXIT
	if [[ $FAILS -gt 0 || $rc -ne 0 ]]; then
		info "SELinux denials of other domains since the start:"
		ausearch --input-logs -m avc -ts "${START[@]}" 2>/dev/null | grep '^type=AVC' |
			grep -v ':paddock_app_t:s0 tcontext' | tail -20 | sed 's/^/     /'
		info "last lines of the app's log:"
		journalctl -u "$UNIT" -n 15 --no-pager -o cat | sed 's/^/     /'
	fi
	cleanup
	if [[ $rc -ne 0 ]]; then
		echo "RESULT FAIL (stopped with exit code $rc, $FAILS failed)"
		exit 1
	fi
	if [[ $FAILS -eq 0 ]]; then echo "RESULT PASS"; else echo "RESULT FAIL ($FAILS failed)"; fi
	exit $((FAILS > 0))
}
trap finish EXIT
trap 'exit 130' INT TERM

abort() {
	fail "$*"
	exit 1
}

info "$PRETTY_NAME, kernel $(uname -r)"
info "$(rpm -q systemd httpd nftables selinux-policy | tr '\n' ' ')"

# --- the vhost: user, folder with a disk limit, label -----------------------------------------
{
	systemctl enable -q --now firewalld auditd && systemctl enable -q httpd && systemctl restart httpd
} || abort "starting firewalld, httpd and auditd"
sysctl -q -w user.max_user_namespaces=0

{
	truncate -s 1G "$IMG" && mkfs.xfs -q "$IMG" && install -d -m 0711 "$WWW" &&
		mount -o loop,prjquota "$IMG" "$WWW" && chmod 0711 "$WWW"
} || abort "making $WWW"
semanage fcontext -a -t httpd_sys_rw_content_t "$FCONTEXT" || abort "labelling $WWW"
for name in "$APP:$APP_UID" "$OTHER:$OTHER_UID"; do
	id=${name%:*}
	uid=${name#*:}
	{
		groupadd -g "$uid" "$id" &&
			useradd -u "$uid" -g "$uid" -M -d "$WWW/$id" -s /sbin/nologin -K SUB_UID_COUNT=0 \
				-K SUB_GID_COUNT=0 "$id" &&
			install -d -o "$id" -g "$id" -m 0700 "$WWW/$id" "$WWW/$id/app"
	} || abort "making $id"
done
{
	xfs_quota -x -c "project -s -p $HOME_DIR 65531" "$WWW" >/dev/null &&
		xfs_quota -x -c "limit -p bhard=64m 65531" "$WWW"
} || abort "setting the disk limit"
echo secret >"$WWW/$OTHER/secret.txt"
chown "$OTHER:$OTHER" "$WWW/$OTHER/secret.txt"

# The stand-in listens on every address, as the real program probably does. /run executes a
# command as the app, for the checks below; it needs the token of this run.
cat >"$HOME_DIR/app/server" <<'EOF'
#!/usr/bin/python3
import base64
import http.server
import os
import subprocess
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"app-ok"
        if self.path == "/run":
            if self.headers.get("X-Token") != os.environ["APP_TOKEN"]:
                self.send_error(403)
                return
            command = base64.b64decode(self.headers["X-Command"]).decode()
            p = subprocess.run(["/bin/bash", "-c", command], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=25)
            body = p.stdout + b"\nexit=%d" % p.returncode
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


print("app started on port", sys.argv[1], flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
EOF
chown "$APP:$APP" "$HOME_DIR/app/server"
chmod 0700 "$HOME_DIR/app/server"
restorecon -RF "$WWW"

# Answers every request with one word; stands for other sites, a hijacker and mail servers.
install -d -m 0755 "$LIB"
cat >"$LIB/say.py" <<'EOF'
import http.server
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(sys.argv[3].encode())

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
EOF

# --- SELinux ----------------------------------------------------------------------------------
# paddock_app_t is permissive: what it would be denied is logged, and becomes its rules.
cat >"$TMP/$MODULE.cil" <<'EOF'
(type paddock_app_t)
(roletype system_r paddock_app_t)
(typeattributeset domain (paddock_app_t))
(typepermissive paddock_app_t)
(allow init_t paddock_app_t (process (transition siginh rlimitinh noatsecure)))
(allow init_t paddock_app_t (process2 (nnp_transition nosuid_transition)))
(allow init_t httpd_sys_rw_content_t (dir (write add_name create mounton)))
(allow init_t httpd_sys_rw_content_t (file (getattr open read map execute)))
(type paddock_app_port_t)
(roletype object_r paddock_app_port_t)
(typeattributeset port_type (paddock_app_port_t))
(allow httpd_t paddock_app_port_t (tcp_socket (name_connect)))
EOF
semodule -i "$TMP/$MODULE.cil" || abort "loading the SELinux module"

# --- the service, in the sandbox sites have (§7.1) --------------------------------------------
cat >"/etc/systemd/system/$SLICE" <<'EOF'
[Slice]
MemoryMax=300M
MemorySwapMax=0
CPUQuota=50%
TasksMax=64
EOF

# write_unit CONTEXT WORKDIR COMMAND...
write_unit() {
	local context=$1 workdir=$2
	shift 2
	cat >"/etc/systemd/system/$UNIT" <<EOF
[Unit]
Description=Paddock app trial
After=network.target
StartLimitIntervalSec=0

[Service]
Type=exec
User=$APP
Group=$APP
WorkingDirectory=$workdir
Environment=HOME=$HOME_DIR APP_TOKEN=$TOKEN
ExecStart=$*
Restart=always
RestartSec=1
CapabilityBoundingSet=
${context:+SELinuxContext=system_u:system_r:$context:s0}

Slice=$SLICE
TemporaryFileSystem=$WWW
BindPaths=$HOME_DIR
ReadWritePaths=$HOME_DIR
ProtectProc=invisible
ProcSubset=pid
PrivateTmp=yes
PrivateIPC=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes

[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
}

main_pid() { systemctl show -p MainPID --value "$UNIT"; }
# as_user UID COMMAND...: a process in no sandbox, so only the firewall and file modes decide.
as_user() {
	local uid=$1
	shift
	setpriv --reuid="$uid" --regid="$uid" --clear-groups -- "$@"
}
APACHE_UID=$(id -u apache)
# body UID URL: the page, or nothing when it cannot be had.
body() { as_user "$1" curl -s -m 4 "$2"; }
front() { curl -sk -m 12 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/"; }
front_code() { curl -sk -m 12 -o /dev/null -w '%{http_code}' --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/"; }
direct_is() { [[ $(body "$APACHE_UID" "http://127.0.0.1:$PORT/") == "$1" ]]; }
front_is() { [[ $(front) == "$1" ]]; }
# in_app COMMAND: runs a shell command as the app, in its sandbox, and prints what it printed.
IN_APP=
in_app() {
	IN_APP=$(as_user "$APACHE_UID" curl -s -m 28 -H "X-Token: $TOKEN" \
		-H "X-Command: $(printf '%s' "$1" | base64 -w0)" "http://127.0.0.1:$PORT/run")
	[[ $IN_APP == *exit=0 ]]
}
# The command must have run: no answer from the app is a failure, not a refusal.
app_can() { if in_app "$2"; then pass "$1"; else fail "$1: ${IN_APP:-no answer}"; fi; }
app_cannot() {
	if in_app "$2"; then
		fail "$1"
	elif [[ $IN_APP == *exit=* ]]; then
		pass "$1"
	else
		fail "$1: the app gave no answer"
	fi
}

write_unit "" "$HOME_DIR/app" "$HOME_DIR/app/server" "$PORT"
if systemctl start "$UNIT" 2>/dev/null && wait_for 10 direct_is app-ok; then
	info "without a context of its own the app runs as $(ps -o label= -p "$(main_pid)")"
else
	info "without a context of its own the app does not start: $(systemctl show -p Result -p ExecMainStatus "$UNIT" | tr '\n' ' ')"
fi
systemctl stop "$UNIT"

MARK=("$(date '+%x')" "$(date '+%T')")
write_unit paddock_app_t "$HOME_DIR/app" "$HOME_DIR/app/server" "$PORT"
systemctl enable -q --now "$UNIT"
wait_for 20 direct_is app-ok || abort "the app does not answer"
pass "the app runs in the sandbox sites have"

# --- the front --------------------------------------------------------------------------------
# retry=0: Apache otherwise answers 503 for a minute after one failed connection.
cat >"$CONF" <<EOF
<VirtualHost *:443>
    ServerName $DOMAIN
    SSLEngine on
    SSLCertificateFile /etc/pki/tls/certs/localhost.crt
    SSLCertificateKeyFile /etc/pki/tls/private/localhost.key
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto https
    ProxyPass        / http://127.0.0.1:$PORT/ retry=0 connectiontimeout=3 timeout=310
    ProxyPassReverse / http://127.0.0.1:$PORT/
</VirtualHost>
EOF
apachectl configtest >/dev/null 2>&1 || abort "the front configuration is invalid"
systemctl reload httpd
sleep 1
info "the front before port $PORT is labelled: $(front_code) (httpd_can_network_connect: $(getsebool httpd_can_network_connect | awk '{print $3}'))"
semanage port -a -t paddock_app_port_t -p tcp "$PORT" 2>/dev/null ||
	semanage port -m -t paddock_app_port_t -p tcp "$PORT" || abort "labelling port $PORT"
check "the front Apache reaches the app over HTTPS" wait_for 10 front_is app-ok

# --- running ----------------------------------------------------------------------------------
pid=$(main_pid)
same "the app runs as its own user" "$APP_UID" "$(ps -o uid= -p "$pid" | tr -d ' ')"
same "the app runs in its own SELinux domain" paddock_app_t "$(ps -o label= -p "$pid" | cut -d: -f3)"
same "the app has no capabilities" 0000000000000000 "$(awk '/^CapEff/ {print $2}' "/proc/$pid/status")"
check "its log is in the journal" bash -c "journalctl -u $UNIT --no-pager -o cat | grep -q 'app started on port'"
check "it starts at boot" systemctl is-enabled "$UNIT"
kill -KILL "$pid"
check "it is back after a crash" wait_for 20 front_is app-ok
refute "as a new process" test "$(main_pid)" = "$pid"
echo
info "What the stand-in needs from SELinux (send this part back):"
denials "${MARK[@]}"
echo

# --- an outside host, in a network namespace --------------------------------------------------
# The trusted zone lets everything in, so what refuses the host below is Paddock's rule.
{
	ip netns add "$NETNS" && ip link add "$VETH" type veth peer name apptrial1 netns "$NETNS" &&
		ip addr add "$HOST_IP/30" dev "$VETH" && ip link set "$VETH" up &&
		ip -n "$NETNS" addr add "$PEER_IP/30" dev apptrial1 &&
		ip -n "$NETNS" link set apptrial1 up && ip -n "$NETNS" link set lo up
} || abort "making the outside host"
firewall-cmd -q --zone=trusted --add-interface="$VETH"
# nsenter, since ip netns exec may run the command in the SELinux domain of ip.
outside() { nsenter --net="/run/netns/$NETNS" curl -s -m 4 "http://$HOST_IP:$PORT/"; }
for service in 25:mail25 587:mail587 700:epp; do
	systemd-run -q --unit="apptrial-${service#*:}" nsenter --net="/run/netns/$NETNS" \
		python3 "$LIB/say.py" "$PEER_IP" "${service%:*}" "${service#*:}"
done
systemd-run -q --unit=apptrial-other --uid="$OTHER" sleep 600
systemd-run -q --unit=apptrial-backend python3 "$LIB/say.py" 127.64.255.252 81 backend
sleep 2
other_pid=$(systemctl show -p MainPID --value apptrial-other)
[[ -d /proc/$other_pid && $other_pid != 0 ]] || abort "the other site's process is not running"

# --- before the firewall rules: proves that the checks after them can fail ---------------------
same "before the rules another site reaches the app" app-ok "$(body "$OTHER_UID" "http://127.0.0.1:$PORT/")"
same "before the rules an outside host reaches the app" app-ok "$(outside)"
app_can "before the rules the app reaches a mail server on port 25" "curl -sf -m 4 http://$PEER_IP:25/"
app_can "before the rules the app reaches another site's backend" "curl -sf -m 4 http://127.64.255.252:81/"

# The second output rule lets only the app's user answer on its port, so another site that takes
# the port while the app is down gets no visitors.
write_rules() {
	cat <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname != "lo" tcp dport $PORT ct state new drop
    }
    chain output {
        type filter hook output priority 0; policy accept;
        fib daddr type local tcp dport $PORT meta skuid != $APACHE_UID reject with tcp reset
        fib saddr type local tcp sport $PORT meta skuid != $APP_UID drop
        ip daddr 127.64.0.0/16 tcp dport 81 meta skuid != $APACHE_UID reject
        meta skuid $APP_UID tcp dport { 25$1 } reject with tcp reset
    }
}
EOF
}
load_rules() { write_rules "${1:-}" | nft -f -; }
load_rules || abort "loading the firewall rules"

# --- who reaches the app ----------------------------------------------------------------------
same "the front still reaches the app" app-ok "$(front)"
same "another site cannot reach it on 127.0.0.1" "" "$(body "$OTHER_UID" "http://127.0.0.1:$PORT/")"
same "another site cannot reach it on the server's own address" "" "$(body "$OTHER_UID" "http://$HOST_IP:$PORT/")"
same "an outside host cannot reach it" "" "$(outside)"
firewall-cmd -q --reload
firewall-cmd -q --zone=trusted --add-interface="$VETH"
same "nor after firewalld reloads" "" "$(outside)"

systemctl stop "$UNIT"
same "while the app is stopped the front answers 503" 503 "$(front_code)"
hijack() {
	systemd-run -q --unit=apptrial-hijack --uid="$OTHER" python3 "$LIB/say.py" 0.0.0.0 "$PORT" hijacked
	wait_for 10 bash -c "ss -Hltn 'sport = :$PORT' | grep -q LISTEN"
}
if hijack; then
	nft delete table inet "$TABLE"
	same "without the rules the front sends visitors to a hijacker" hijacked "$(front)"
	load_rules
	same "with the rules a hijacker gets no visitors" 503 "$(front_code)"
else
	fail "the hijacker did not start, so the port rule is not proven"
fi
systemctl stop apptrial-hijack
systemctl start "$UNIT"
check "the app is back once the port is free" wait_for 20 front_is app-ok

# --- what the app reaches ---------------------------------------------------------------------
app_can "the app writes its own folder" "echo x >$HOME_DIR/app/own.txt"
app_can "the app reaches an outside service on port 700" "curl -sf -m 4 http://$PEER_IP:700/"
app_cannot "the app cannot send mail on port 25" "curl -sf -m 4 http://$PEER_IP:25/"
app_can "outside mail services on port 587 are open" "curl -sf -m 4 http://$PEER_IP:587/"
load_rules ", 465, 587"
app_cannot "and closed once an admin blocks them" "curl -sf -m 4 http://$PEER_IP:587/"
load_rules
app_cannot "the app cannot reach another site's backend" "curl -sf -m 4 http://127.64.255.252:81/"
in_app "ls $WWW"
same "the app sees only its own folder in $WWW" "$APP" "$(head -1 <<<"$IN_APP")"
app_cannot "the app cannot read another site's file" "cat $WWW/$OTHER/secret.txt"
app_cannot "the app cannot see another site's process" "test -d /proc/$other_pid"
touch "$MARKER"
app_cannot "the app has a /tmp of its own" "test -e $MARKER"
app_cannot "the app cannot read /etc/shadow" "cat /etc/shadow"
app_cannot "the app cannot write /etc" "touch /etc/apptrial"
app_cannot "the app cannot make a user namespace" "unshare --user true"

# --- limits -----------------------------------------------------------------------------------
app_cannot "the disk limit holds" "head -c 100M /dev/zero >$HOME_DIR/app/big"
in_app "rm -f $HOME_DIR/app/big"
CG=/sys/fs/cgroup/$SLICE
same "the CPU limit is set" "50000 100000" "$(cat "$CG/cpu.max")"
in_app "python3 -c '
import os, time
n = 0
try:
    while n < 300:
        if os.fork() == 0:
            time.sleep(2)
            os._exit(0)
        n += 1
except OSError:
    pass
print(n)'"
forks=$(head -1 <<<"$IN_APP")
check "the process limit holds (stopped at ${forks:-?})" test "${forks:-300}" -lt 64
sleep 3
kills() { awk '$1 == "oom_kill" {print $2}' "$CG/memory.events"; }
before=$(kills)
in_app "python3 -c 'x = b\"x\" * (600 << 20)'"
check "the memory limit holds" test "$(kills)" -gt "${before:-0}"
check "the app runs again after it" wait_for 30 front_is app-ok
check "the front stayed up" systemctl is-active httpd

# --- the real program -------------------------------------------------------------------------
if [[ -n $PROGRAM ]]; then
	folder=$(dirname "$PROGRAM")
	name=$(basename "$folder")
	systemctl stop "$UNIT"
	xfs_quota -x -c "limit -p bhard=900m 65531" "$WWW"
	systemctl set-property --runtime "$SLICE" MemoryMax=2G TasksMax=512 CPUQuota=200%
	{
		cp -r "$folder" "$HOME_DIR/app/$name" && chown -R "$APP:$APP" "$HOME_DIR/app/$name" &&
			chmod u+x "$HOME_DIR/app/$name/$(basename "$PROGRAM")" && restorecon -RF "$HOME_DIR"
	} || abort "copying $folder"
	same "every library $(basename "$PROGRAM") needs is installed" "" "$(ldd "$PROGRAM" 2>&1 | grep 'not found')"
	sleep 1
	MARK=("$(date '+%x')" "$(date '+%T')")
	write_unit paddock_app_t "$HOME_DIR/app" "\"$HOME_DIR/app/$name/$(basename "$PROGRAM")\""
	systemctl start "$UNIT"
	answers() { [[ $(front_code) =~ ^[1-4][0-9][0-9]$ ]]; }
	check "$(basename "$PROGRAM") answers through the front on port $PORT" wait_for 60 answers
	info "it answered $(front_code) and runs as $(ps -o user=,label= -p "$(main_pid)")"
	info "it listens on: $(ss -Hltnp | grep "pid=$(main_pid)," | awk '{print $4}' | tr '\n' ' ')"
	info "last lines of its log:"
	journalctl -u "$UNIT" -n 10 --no-pager -o cat | sed 's/^/     /'
	info "What it needs from SELinux (send this part back):"
	denials "${MARK[@]}"
fi
