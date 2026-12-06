#!/usr/bin/env bash
# T2.14 slice 1 (§19.2): an owner SFTP account reaches its vhosts through ID-mapped mounts.
# Standalone, to paste as root on an EL9 server where bootstrap.sh has run (Paddock 0.20.0 or
# later, for RestrictNamespaces in tenant units). It uses unused IDs (vhosts 65531 and 65532,
# owner 99999), touches no real vhost, opens the user namespace limit only for a moment, and
# removes what it made. EL9's util-linux cannot make ID-mapped mounts, so python3 (always
# present, dnf needs it) calls open_tree, mount_setattr and move_mount.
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
die() {
	fail "$*"
	exit 1
}

WWW=/srv/www
JAIL=/srv/jail
N1=65531
N2=65532
V1=v$N1
V2=v$N2
U1=$((1000000000 + N1))
U2=$((1000000000 + N2))
OWNER=o99999
OUID=1000199999
OJAIL=$JAIL/$OWNER
NS_LIMIT=user.max_user_namespaces

[[ $EUID -eq 0 ]] || die "run as root"
for cmd in python3 unshare xfs_quota xfs_io restorecon sftp ssh-keygen setpriv; do
	command -v "$cmd" >/dev/null || die "$cmd is missing"
done
xfs_quota -x -c state "$WWW" 2>/dev/null | grep -A2 '^Project quota state' | grep -q 'Accounting: ON' ||
	die "$WWW has no XFS project quota; run this where bootstrap.sh has run"
[[ -d $JAIL ]] || die "$JAIL is missing"
getent group paddock-sftp >/dev/null || die "group paddock-sftp is missing"
grep -qs 'ChrootDirectory /srv/jail/%u' /etc/ssh/sshd_config.d/50-paddock.conf || die "Paddock's sshd drop-in is missing"
for name in "$V1" "$V2" "$OWNER"; do
	getent passwd "$name" >/dev/null && die "user $name exists; this check needs it unused"
done
for dir in "$WWW/$V1" "$WWW/$V2" "$OJAIL"; do
	[[ -e $dir ]] && die "$dir exists; this check needs it unused"
done

TMP=$(mktemp -d)
START=("$(date '+%x')" "$(date '+%T')")
OLD_LIMIT=$(sysctl -n "$NS_LIMIT")
HOLDERS=()
cleanup() {
	local pid
	for pid in "${HOLDERS[@]}"; do kill "$pid" 2>/dev/null; done
	pkill -KILL -u "$OUID" 2>/dev/null
	umount "$OJAIL/$V1.test" 2>/dev/null
	umount "$OJAIL/$V2.test" 2>/dev/null
	[[ -d $OJAIL ]] && ! findmnt -rn -o TARGET | grep -q "^$OJAIL/" && rm -rf --one-file-system "$OJAIL"
	for n in "$N1" "$N2"; do
		[[ -d $WWW/v$n ]] && xfs_quota -x -c "project -C -p $WWW/v$n $n" "$WWW" >/dev/null 2>&1
		rm -rf --one-file-system "${WWW:?}/v$n"
		getent passwd "v$n" >/dev/null && userdel "v$n"
		getent group "v$n" >/dev/null && groupdel "v$n"
	done
	getent passwd "$OWNER" >/dev/null && userdel "$OWNER"
	getent group "$OWNER" >/dev/null && groupdel "$OWNER"
	# useradd makes a mail spool that userdel leaves behind.
	rm -f "/etc/ssh/authorized_keys/$OWNER" "/var/spool/mail/$V1" "/var/spool/mail/$V2" "/var/spool/mail/$OWNER"
	sysctl -q -w "$NS_LIMIT=$OLD_LIMIT"
	rm -rf "$TMP"
}
finish() {
	cleanup
	if [[ $FAILS -gt 0 ]] && command -v ausearch >/dev/null; then
		info "SELinux denials since ${START[*]}:"
		ausearch -m avc -ts "${START[@]}" 2>/dev/null | grep '^type=AVC' | sed 's/^/     /'
	fi
	if [[ $FAILS -eq 0 ]]; then echo "RESULT PASS"; else echo "RESULT FAIL ($FAILS failed)"; fi
}
trap finish EXIT

# new_ns LIMIT MAP: starts a holder process in a new user namespace with the uid and gid map
# MAP ("inside outside count", or empty for none), raising the limit to LIMIT only until the
# namespace exists. Sets NS_PID, or returns 1 when the limit refused it.
new_ns() {
	local limit=$1 map=$2 self ns='' pid i
	NS_PID=
	self=$(readlink /proc/self/ns/user)
	sysctl -q -w "$NS_LIMIT=$limit"
	unshare --user -- sleep 600 </dev/null >/dev/null 2>"$TMP/unshare.err" &
	pid=$!
	# A failed unshare leaves a zombie in the old namespace, so only a new link counts.
	for ((i = 0; i < 50; i++)); do
		ns=$(readlink "/proc/$pid/ns/user" 2>/dev/null) || ns=
		[[ -n $ns && $ns != "$self" ]] && break
		ns=
		sleep 0.1
	done
	sysctl -q -w "$NS_LIMIT=0"
	if [[ -z $ns ]]; then
		kill "$pid" 2>/dev/null
		wait "$pid" 2>/dev/null
		info "unshare: $(cat "$TMP/unshare.err")"
		return 1
	fi
	HOLDERS+=("$pid")
	if [[ -n $map ]]; then
		echo "$map" >"/proc/$pid/uid_map" && echo "$map" >"/proc/$pid/gid_map" || return 1
	fi
	NS_PID=$pid
}

end_ns() {
	kill "$1" 2>/dev/null
	wait "$1" 2>/dev/null
}

# idmap_mount SRC DST NS: clones SRC, maps it through the user namespace at NS and attaches it
# at DST. The syscall numbers are the same on x86_64 and aarch64.
idmap_mount() {
	python3 - "$@" <<'PY'
import ctypes, os, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
L = ctypes.c_long
AT_FDCWD, AT_EMPTY_PATH = -100, 0x1000
OPEN_TREE_CLONE, MOUNT_ATTR_IDMAP, MOVE_MOUNT_F_EMPTY_PATH = 1, 0x100000, 4
SYS_OPEN_TREE, SYS_MOVE_MOUNT, SYS_MOUNT_SETATTR = 428, 429, 442


class MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]


def call(name, nr, *args):
    r = libc.syscall(L(nr), *args)
    if r < 0:
        e = ctypes.get_errno()
        sys.exit(f"{name}: {os.strerror(e)}")
    return r


src, dst, ns_path = sys.argv[1:4]
ns = os.open(ns_path, os.O_RDONLY | os.O_CLOEXEC)
tree = call("open_tree", SYS_OPEN_TREE, L(AT_FDCWD), ctypes.c_char_p(src.encode()), L(OPEN_TREE_CLONE | os.O_CLOEXEC))
attr = MountAttr(MOUNT_ATTR_IDMAP, 0, 0, ns)
call("mount_setattr", SYS_MOUNT_SETATTR, L(tree), ctypes.c_char_p(b""), L(AT_EMPTY_PATH), ctypes.byref(attr), L(ctypes.sizeof(attr)))
call("move_mount", SYS_MOVE_MOUNT, L(tree), ctypes.c_char_p(b""), L(AT_FDCWD), ctypes.c_char_p(dst.encode()), L(MOVE_MOUNT_F_EMPTY_PATH))
PY
}

limit_is_zero() { test "$(sysctl -n "$NS_LIMIT")" = 0; }

# new_ns_retry LIMIT MAP: new_ns, retried for up to 5 s. The kernel frees a released namespace
# from a workqueue, so it counts against the limit for a moment after its last user goes.
new_ns_retry() {
	local i
	for ((i = 1; i <= 20; i++)); do
		if new_ns "$1" "$2" >/dev/null; then
			[[ $i -gt 1 ]] && info "the window refused $((i - 1)) time(s) before a released namespace was freed"
			return 0
		fi
		sleep 0.25
	done
	new_ns "$1" "$2"
}

KERNEL=$(uname -r)
info "kernel $KERNEL; $(rpm -q openssh-server util-linux selinux-policy python3 | tr '\n' ' ')"
info "$NS_LIMIT was $OLD_LIMIT"

# The window (§19.2).
sysctl -q -w "$NS_LIMIT=0"
refute "the limit at 0 refuses root a user namespace" unshare --user true
if new_ns 1 ""; then pass "raising the limit to 1 lets root create one"; else
	fail "raising the limit to 1 lets root create one"
	info "root already holds user namespaces, so a window sized to the agent's own mounts is too small"
fi
[[ -n $NS_PID ]] && end_ns "$NS_PID"
check "the limit is back at 0" limit_is_zero

# Two vhosts of one owner, laid out as the agent makes them.
for n in "$N1" "$N2"; do
	id=v$n
	uid=$((1000000000 + n))
	{
		groupadd -g "$uid" "$id" &&
			useradd -u "$uid" -g "$uid" -M -d "$WWW/$id" -s /sbin/nologin -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "$id" &&
			install -d -o "$id" -g "$id" -m 0700 "$WWW/$id" &&
			install -d -o "$id" -g "$id" -m 0750 "$WWW/$id/public" &&
			install -d -o "$id" -g "$id" -m 0700 "$WWW/$id/private" &&
			xfs_quota -x -c "project -s -p $WWW/$id $n" "$WWW" >/dev/null &&
			restorecon -RF "$WWW/$id"
	} || die "setting up test vhost $id"
done
echo "served by $V1" >"$TMP/index.html"
if ! install -o "$V1" -g "$V1" -m 0644 "$TMP/index.html" "$WWW/$V1/public/index.html" ||
	! restorecon -F "$WWW/$V1/public/index.html"; then
	die "writing $V1's index.html"
fi

# The owner account and its jail (§19.1).
{
	groupadd -g "$OUID" "$OWNER" &&
		useradd -u "$OUID" -g "$OUID" -G paddock-sftp -M -d "$OJAIL" -s /sbin/nologin \
			-K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "$OWNER" &&
		ssh-keygen -q -t ed25519 -N '' -f "$TMP/key" &&
		install -d -m 0755 /etc/ssh/authorized_keys &&
		install -m 0644 "$TMP/key.pub" "/etc/ssh/authorized_keys/$OWNER" &&
		restorecon -RF /etc/ssh/authorized_keys &&
		install -d -o root -g root -m 0755 "$OJAIL" "$OJAIL/$V1.test" "$OJAIL/$V2.test" &&
		restorecon -RF "$OJAIL"
} || die "setting up the owner account $OWNER"

# On kernels from RHEL 9.6 (5.14.0-570) a mount copies its map and lets the namespace go;
# older ones keep one namespace per mount, which the next window must count.
build=${KERNEL#5.14.0-}
build=${build%%.*}
copies=no
[[ $KERNEL == 5.14.0-* && $build =~ ^[0-9]+$ && $build -ge 570 ]] && copies=yes
info "by its release, this kernel copies the map into the mount: $copies"

if new_ns_retry 1 "$U1 $OUID 1" && idmap_mount "$WWW/$V1" "$OJAIL/$V1.test" "/proc/$NS_PID/ns/user"; then
	pass "ID-mapped mount of $V1"
else
	fail "ID-mapped mount of $V1"
fi
[[ -n $NS_PID ]] && end_ns "$NS_PID"
check "the limit is back at 0 after the mount" limit_is_zero

held=yes
for ((i = 0; i < 20; i++)); do
	if new_ns 1 "" >/dev/null; then
		end_ns "$NS_PID"
		held=no
		break
	fi
	sleep 0.25
done
info "the first mount still holds its namespace: $held"
if [[ $copies == yes ]]; then
	check "the namespace is freed once its holder ends" test "$held" = no
else
	check "the mount keeps its namespace, as before RHEL 9.6" test "$held" = yes
fi
limit=1
[[ $held == yes ]] && limit=2
if new_ns_retry "$limit" "$U2 $OUID 1" && idmap_mount "$WWW/$V2" "$OJAIL/$V2.test" "/proc/$NS_PID/ns/user"; then
	pass "ID-mapped mount of $V2 with the limit at $limit"
else
	fail "ID-mapped mount of $V2 with the limit at $limit"
fi
[[ -n $NS_PID ]] && end_ns "$NS_PID"
check "the limit is back at 0 after both mounts" limit_is_zero

check "a file of $V1 shows as the owner's through the mount" \
	test "$(stat -c %u "$OJAIL/$V1.test/public/index.html")" = "$OUID"
check "and as $V1's on disk" test "$(stat -c %u "$WWW/$V1/public/index.html")" = "$U1"

# SFTP as the owner (§7.5 drop-in: chroot /srv/jail/%u, internal-sftp only).
PORT=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
info "sshd: $(sshd -T 2>/dev/null | grep -E '^(port|listenaddress|allowusers|allowgroups|denygroups|denyusers) ' | tr '\n' ' ')"
sftp_batch() {
	sftp -i "$TMP/key" -P "${PORT:-22}" -o BatchMode=yes -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -b - "$OWNER@127.0.0.1"
}
listing=$(printf 'ls -1 /\n' | sftp_batch 2>&1 | grep -v '^sftp>' | tr '\n' ' ')
info "the owner's jail lists: $listing"
check "SFTP as $OWNER lists both vhosts and nothing else" grep -qE "^/?$V1\.test /?$V2\.test $" <<<"$listing"

echo "uploaded by the owner" >"$TMP/upload.txt"
out=$(sftp_batch 2>&1 <<EOF
-get /$V1.test/public/index.html $TMP/fetched.html
-put $TMP/upload.txt /$V1.test/public/upload.txt
-rename /$V1.test/public/upload.txt /$V1.test/public/renamed.txt
-mkdir /$V1.test/public/newdir
-put $TMP/upload.txt /$V1.test/public/newdir/nested.txt
-put $TMP/upload.txt /$V2.test/private/upload.txt
EOF
)
info "sftp: $(tr '\n' ' ' <<<"$out")"
check "SFTP reads $V1's file" cmp -s "$TMP/index.html" "$TMP/fetched.html"

lsproj() { xfs_io -c lsproj "$1" 2>/dev/null; }
for f in public/renamed.txt public/newdir public/newdir/nested.txt; do
	p=$WWW/$V1/$f
	check "$V1/$f exists" test -e "$p"
	check "$V1/$f belongs to $V1 on disk" test "$(stat -c %u:%g "$p" 2>/dev/null)" = "$U1:$U1"
	check "$V1/$f has the label policy expects" test -z "$(restorecon -nv "$p" 2>&1)"
	check "$V1/$f is in XFS project $N1" grep -qE "projid = $N1\$" <<<"$(lsproj "$p")"
done
p=$WWW/$V2/private/upload.txt
check "$V2/private/upload.txt belongs to $V2 on disk" test "$(stat -c %u "$p" 2>/dev/null)" = "$U2"
check "$V2/private/upload.txt is in XFS project $N2" grep -qE "projid = $N2\$" <<<"$(lsproj "$p")"
check "$V1 reads the owner's upload" setpriv --reuid="$U1" --regid="$U1" --clear-groups -- cat "$WWW/$V1/public/renamed.txt"

out=$(ssh -i "$TMP/key" -p "${PORT:-22}" -o BatchMode=yes -o StrictHostKeyChecking=no \
	-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 "$OWNER@127.0.0.1" id 2>&1)
refute "no shell for the owner account" grep -q uid= <<<"$out"
check "the limit is at 0 at the end" limit_is_zero

pkill -KILL -u "$OUID" 2>/dev/null
check "the mounts unmount" umount "$OJAIL/$V1.test" "$OJAIL/$V2.test"
