# Phase 0 results

Fill in each row after running the script on a fresh VM (see `poc/README.md`). Paste the `FAIL` lines and SELinux denials under the task, and update `docs/plan.md` part 1 where a result changes the design.

## Environment

| Item | Value |
| --- | --- |
| Date | |
| AlmaLinux version | |
| Kernel | |
| systemd | |
| httpd | |
| MariaDB | |
| PHP 8.3 / 8.4 (Remi) | |
| VM provider, CPUs, memory | |

## Results

| Task | Script | Result | Notes |
| --- | --- | --- | --- |
| T0.1 VM baseline | `00-setup.sh` | not run | |
| T0.2 Sandbox visibility | `02-sandbox.sh` | not run | |
| T0.3 Backend Apache | `03-backend.sh` | not run | |
| T0.4 Remi FPM label and switch | `04-fpm-switch.sh` | not run | |
| T0.5 MariaDB from the sandbox | `05-mariadb.sh` | not run | |
| T0.6 Loopback rule | `06-loopback.sh` | not run | |
| T0.7 SFTP jail | `07-sftp.sh` | not run | |
| T0.8 Shell jail | dropped | | access accounts are SFTP only |
| T0.9 Kernel settings | `09-sysctl.sh` | not run | |
| T0.10 PHP application | `10-php-app.sh` | not run | |
| T0.11 Scale | `11-scale.sh` | not run | |
| T0.12 Red team | `90-redteam.sh` | not run | |
| T2.14 slice 1 ID-mapped owner jail | `12-idmap.sh` | PASS on the VM, 2026-12-06 | AlmaLinux 9.9, kernel `5.14.0-741.29.1.el9_9`, OpenSSH 9.9p1, util-linux 2.37.4, selinux-policy 38.1.86. See below. |
| T2.17 slice 1 App vhost | `13-app.sh` | not run | |

## T0.11 measurements

| Measurement | Value |
| --- | --- |
| Vhosts | |
| Memory per idle vhost | |
| Time to start all units | |
| Boot to all units active | |
| `systemctl daemon-reload` with all vhosts | |

## T2.14 slice 1: ID-mapped owner jail

Run on the VM, a Paddock server rather than a fresh install, with the standalone `poc/12-idmap.sh`; 9.4 was not tested.

- Through an ID-mapped mount of each vhost's tree, owner account `o99999` listed only its two vhost folders over `internal-sftp`, read a vhost file, and uploaded, renamed and made folders in both. Every new file and folder belonged to the vhost user on disk, had the label policy expects (`restorecon -n` silent) and sat in the vhost's XFS project; the vhost user read the owner's upload; no SELinux denials.
- `user.max_user_namespaces = 0` refused root; at 1 root created one namespace, and the limit was back at 0 after each window.
- On this kernel a mount copies its map: the namespace was freed once its holder ended, so each window needs the limit at 1.
- The first run failed the second mount with `ENOSPC`: the kernel frees a released namespace from a workqueue (`__put_user_ns` schedules `free_user_ns`, which drops the count), so a namespace dropped a moment before still counted. With a retry of up to 5 s the window succeeded after one refusal. §19.2 now has the agent retry the same way.
- `useradd` created mail spools that `userdel` left behind (`Creating mailbox file: File exists` on the rerun); the script now removes them, and the agent has the same leak on vhost delete.

## Open design questions

Raised while writing the scripts; each needs a VM result before part 1 changes.

1. **Backend runtime directory (§7.2).** The backend config sets no `DefaultRuntimeDir`, so httpd would keep mutexes and sockets under `/run/httpd`, which the vhost user cannot write. The PoC adds `DefaultRuntimeDir /run/paddock-httpd/<id>`; T0.3 shows whether the spec needs it.
2. **`combined` log format (§7.2).** `CustomLog ... combined` refers to a nickname that `httpd.conf` defines. The backend config loads no `httpd.conf`, so the PoC defines the format itself.
3. **Subordinate ID ranges (§5, §7.7).** EL 9 gives each regular user a subordinate range starting at 100000, the same range as vhost UIDs. A user holding such a range (for example `vagrant`) could map vhost UIDs inside a user namespace; `user.max_user_namespaces = 0` blocks that today. The PoC creates vhost users without ranges; `90-redteam.sh` fails while any range overlaps the vhost IDs. Decided: vhost UIDs and GIDs are 1000000000 + N (§5), above `SUB_UID_MAX` and `SUB_GID_MAX` (600100000 by default), so `useradd` never hands out a range that reaches them and existing users' ranges stay untouched. `bootstrap.sh` still refuses a range overlapping 1000000001 to 1000065535 and a pool ceiling raised past it (§14.3 step 1). An earlier fix kept the base at 100000 and moved users' ranges by hand, which failed on servers whose first users already held the ranges above 100000.
4. **Owner slice hierarchy (§5, §7.1).** systemd reads dashes in slice names as nesting, so `paddock-owner-3.slice` sits under `paddock.slice/paddock-owner.slice/`. That works and gives a single `paddock.slice` to measure, but should be stated in the spec.
5. **PHP switch and the shared socket path (§8).** Observed on a real AlmaLinux 9 host: the new master refused to start, "Another FPM instance seems to already listen on /run/paddock/fpm/v00006/php.sock", so a shared path cannot work. Decided: one socket per PHP version (`phpNN.sock`); the switch starts the new master, reloads the backend onto its socket, then stops the old one. The PoC scripts still use one shared path; T0.4 checks that no request fails during the panel's switch.
6. **`php-fpm -t` as root (invariant 6).** The config has no pool `user`, so `php-fpm -t` refuses to run as root; the agent must run it as the vhost user.
7. **SFTP account names (§4, §5, §7.5).** `ChrootDirectory /srv/jail/%u` ties the login name to the vhost ID, yet `max_access_accounts` allows several accounts. The PoC logs in as the vhost user. Several accounts per vhost need either names that map to the jail (for example `ChrootDirectory` per `Match User`) or one jail per account.
8. **nftables restarts (§7.6).** `nft -f` on the original §7.6 file appended a second rule on every load. The file now declares and deletes its table before defining it, so each load replaces the table in one transaction; a load that fails leaves the old rule in force. 06-loopback.sh checks both.
9. **Shell jail `php` (§7.5).** Dropped with shell access: access accounts are SFTP only.
10. **Long requests behind two proxies.** Front and backend Apache both defaulted to a 60 s proxy timeout, so a slow request could time out while PHP kept running. Decided: the timeouts nest, 300 s in PHP-FPM, 305 s in the backend, 310 s in the front (§7.4); a render test keeps them in order. The PoC scripts keep the defaults.
11. **`MDNotifyCmd` user (§10, T1.12).** Observed on a real AlmaLinux 9 host: mod_md runs `MDNotifyCmd` as `apache`, so `paddock agent-notify` exited 1 and new certificates stayed staged until Apache reloaded. Decided: no `MDNotifyCmd`; the agent's usage scan activates finished renewals from `md-status`, so the agent accepts no new caller.
12. **`md-status` layout and exposure (§10, T1.12).** The reader looks fields up leniently because the JSON layout varies between mod_md releases; record the VM's actual output. `Require local` also let tenant PHP read `md-status` on loopback, which lists every managed domain on the server. Decided: the page moved to its own front listener on `127.0.0.1:81` (privileged, so no tenant can squat it, and already an HTTP port for SELinux), and the §7.6 rule rejects any UID but root there. `TestRedTeam` checks that tenant PHP reaches neither that port nor `/md-status` on the vhost ports.
