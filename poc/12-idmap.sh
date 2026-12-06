#!/usr/bin/env bash
# T2.14 slice 1 (§19.2): an owner SFTP account reaches its vhosts through ID-mapped mounts.
# Through the mount the owner works as the vhost user, and what it writes keeps the vhost's
# owner, SELinux label and XFS project. The namespace window leaves the sysctl at 0.
source "$(dirname "$0")/lib.sh"
poc_start

helper=$POC_DIR/bin/paddock-idmap
if [[ ! -x $helper ]] && command -v go >/dev/null; then
	(cd "$POC_DIR/.." && CGO_ENABLED=0 go build -o "$helper" ./poc/idmap)
fi
if [[ ! -x $helper ]]; then
	fail "no $helper: build it on the host first (see poc/README.md)"
	exit 1
fi

owner_uid=1000100001
owner=o00001
jail=$JAIL/$owner
kernel=$(uname -r)
info "kernel $kernel, $(rpm -q openssh-server util-linux selinux-policy | tr '\n' ' ')"

old_ns=$(sysctl -n user.max_user_namespaces)
on_cleanup "sysctl -q -w user.max_user_namespaces=$old_ns"
sysctl -q -w user.max_user_namespaces=0

rc=0
"$helper" probe 2>/dev/null || rc=$?
check "user.max_user_namespaces = 0 refuses root a user namespace" test "$rc" = 3
rc=0
"$helper" probe --limit 1 || rc=$?
check "raising the limit to 1 lets root create one" test "$rc" = 0
[[ $rc == 3 ]] && info "root already holds user namespaces, so a window sized to the agent's own mounts is too small"
check "the limit is back at 0 afterwards" test "$(sysctl -n user.max_user_namespaces)" = 0

# Two vhosts of owner 1, without their units: only the files matter here.
vh_create 1 1 8.3 "" 1024 no
vh_create 2 1 8.3 "" 1024 no
on_cleanup "remove_owner_slice 1"
v1=$(vh_id 1)
v2=$(vh_id 2)
install -o "$v1" -g "$v1" -m 0644 /etc/hostname "$WWW/$v1/public/index.html"
restorecon -F "$WWW/$v1/public/index.html"

getent group paddock-sftp >/dev/null || groupadd -r paddock-sftp
on_cleanup "rm -f /etc/ssh/sshd_config.d/50-paddock.conf; systemctl reload sshd"
install -m 0644 "$POC_DIR/../deploy/etc/ssh/sshd_config.d/50-paddock.conf" /etc/ssh/sshd_config.d/50-paddock.conf
sshd -t
systemctl reload sshd

on_cleanup "pkill -KILL -u $owner_uid 2>/dev/null; userdel $owner 2>/dev/null; groupdel $owner 2>/dev/null; rm -f /etc/ssh/authorized_keys/$owner"
getent group "$owner" >/dev/null || groupadd -g "$owner_uid" "$owner"
getent passwd "$owner" >/dev/null || useradd -u "$owner_uid" -g "$owner_uid" -G paddock-sftp -M -d "$jail" \
	-s /sbin/nologin -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "$owner"
key=$POC_TMP/key-$owner
ssh-keygen -q -t ed25519 -N '' -f "$key"
install -d -m 0755 /etc/ssh/authorized_keys
install -m 0644 "$key.pub" "/etc/ssh/authorized_keys/$owner"
restorecon -RF /etc/ssh/authorized_keys

on_cleanup "umount -l '$jail/$v1.test' '$jail/$v2.test' 2>/dev/null; rm -rf --one-file-system '$jail'"
install -d -o root -g root -m 0755 "$jail" "$jail/$v1.test" "$jail/$v2.test"
restorecon -RF "$jail"

# On kernels from RHEL 9.6 (5.14.0-570) a mount copies its map and lets the namespace go;
# older ones keep one namespace per mount, which the next window's limit must count.
build=${kernel#5.14.0-}
build=${build%%.*}
copies=no
[[ $kernel == 5.14.0-* && $build =~ ^[0-9]+$ && $build -ge 570 ]] && copies=yes
info "this kernel copies the map into the mount: $copies (by its release)"

rc=0
"$helper" mount --from "$WWW/$v1" --to "$jail/$v1.test" --map "$(vh_uid 1):$owner_uid" --limit 1 || rc=$?
check "ID-mapped mount of $v1 with the limit at 1" test "$rc" = 0
check "the limit is back at 0 after the mount" test "$(sysctl -n user.max_user_namespaces)" = 0
if wait_for 10 "$helper" probe --limit 1; then held=no; else held=yes; fi
info "the first mount still holds its namespace: $held"
if [[ $copies == yes ]]; then
	check "the namespace is freed once the helper exits" test "$held" = no
else
	check "the mount keeps its namespace, as before RHEL 9.6" test "$held" = yes
fi
limit=1
[[ $held == yes ]] && limit=2
rc=0
"$helper" mount --from "$WWW/$v2" --to "$jail/$v2.test" --map "$(vh_uid 2):$owner_uid" --limit "$limit" || rc=$?
check "ID-mapped mount of $v2 with the limit at $limit" test "$rc" = 0
check "the limit is back at 0 after both mounts" test "$(sysctl -n user.max_user_namespaces)" = 0

check "the vhost's file shows as the owner's through the mount" \
	test "$(stat -c %u "$jail/$v1.test/public/index.html")" = "$owner_uid"
check "and as the vhost's on disk" test "$(stat -c %u "$WWW/$v1/public/index.html")" = "$(vh_uid 1)"

sftp_batch() {
	sftp -i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR -b - "$owner@127.0.0.1"
}
listing=$(printf 'ls -1 /\n' | sftp_batch 2>&1 | grep -v '^sftp>' | tr '\n' ' ') || true
info "owner jail lists: $listing"
check "SFTP as $owner lists both vhosts and nothing else" grep -qE "^/?$v1\.test /?$v2\.test $" <<<"$listing"

printf 'owner upload\n' >"$POC_TMP/upload.txt"
out=$(sftp_batch 2>&1 <<EOF
-get /$v1.test/public/index.html $POC_TMP/fetched.html
-put $POC_TMP/upload.txt /$v1.test/public/upload.txt
-rename /$v1.test/public/upload.txt /$v1.test/public/renamed.txt
-mkdir /$v1.test/public/newdir
-put $POC_TMP/upload.txt /$v1.test/public/newdir/nested.txt
-put $POC_TMP/upload.txt /$v2.test/private/upload.txt
EOF
) || true
info "sftp output: $(tr '\n' ' ' <<<"$out")"
check "SFTP reads the vhost's file" cmp -s /etc/hostname "$POC_TMP/fetched.html"

for f in public/renamed.txt public/newdir public/newdir/nested.txt; do
	p=$WWW/$v1/$f
	check "$v1/$f exists after upload and rename" test -e "$p"
	check "$v1/$f belongs to $v1 on disk" test "$(stat -c %u:%g "$p" 2>/dev/null)" = "$(vh_uid 1):$(vh_uid 1)"
	check "$v1/$f has the label policy expects" test -z "$(restorecon -nv "$p" 2>&1)"
	check "$v1/$f is in XFS project 1" grep -qE 'projid = 1$' <<<"$(xfs_io -c lsproj "$p" 2>/dev/null)"
done
p=$WWW/$v2/private/upload.txt
check "$v2/private/upload.txt belongs to $v2 on disk" test "$(stat -c %u "$p" 2>/dev/null)" = "$(vh_uid 2)"
check "$v2/private/upload.txt is in XFS project 2" grep -qE 'projid = 2$' <<<"$(xfs_io -c lsproj "$p" 2>/dev/null)"
check "$v1 itself can read the owner's upload" as_uid 1 cat "$WWW/$v1/public/renamed.txt"

out=$(ssh -i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	-o LogLevel=ERROR -o ConnectTimeout=10 "$owner@127.0.0.1" id 2>&1) || true
refute "no shell for the owner account" grep -q uid= <<<"$out"
check "user.max_user_namespaces is 0 at the end" test "$(sysctl -n user.max_user_namespaces)" = 0

# Before the vhosts go: the cleanup removes vhost trees ahead of other hooks.
pkill -KILL -u "$owner_uid" 2>/dev/null || true
check "the mounts unmount" umount "$jail/$v1.test" "$jail/$v2.test"
