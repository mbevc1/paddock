# Phase 0 proof of concept

Throwaway scripts that check the design in `docs/plan.md` part 1 on a real AlmaLinux 9.4+ VM. They change the host as root: run them only on a disposable VM, never on a workstation.

Each script prints one `PASS`/`FAIL` line per check, ends with `RESULT PASS` or `RESULT FAIL`, exits non-zero on failure, and removes what it created. On failure it also prints the SELinux denials logged during the run. Record results in `docs/poc-results.md`.

## VM

```bash
cd poc
vagrant up                      # box almalinux/9, second disk at /dev/vdb (libvirt) or /dev/sdb (VirtualBox)
vagrant ssh -c 'sudo /vagrant/poc/00-setup.sh --device /dev/vdb --format'
vagrant snapshot save clean
```

`POC_MEMORY`, `POC_CPUS`, and `POC_WWW_DISK_GB` size the VM. Without `--device`, `00-setup.sh` puts `/srv/www` on an XFS loop file instead.

## Scripts

| Script | Task | Checks |
| --- | --- | --- |
| `00-setup.sh` | T0.1 | packages from BaseOS/AppStream, EPEL, Remi; `/srv/www` with project quotas; MariaDB `unix_socket` for root |
| `02-sandbox.sh` | T0.2 | §7.1 drop-in: private `/srv/www`, `/run/paddock`, `/tmp`, `/dev/shm`, process list |
| `03-backend.sh` | T0.3 | §7.2 backend Apache as the vhost user in `httpd_t`; module file names |
| `04-fpm-switch.sh` | T0.4 | Remi FPM label; §8 PHP switch under a 1 req/s loop |
| `05-mariadb.sh` | T0.5 | §9 `unix_socket` login from the sandbox; grant escaping |
| `06-loopback.sh` | T0.6 | §7.6 nftables rule, including after `firewall-cmd --reload` |
| `07-sftp.sh` | T0.7 | §7.5 SFTP chroot and forwarding limited to `127.0.0.1:3306` |
| `09-sysctl.sh` | T0.9 | §7.6 kernel settings, then reruns 02 to 08 |
| `10-php-app.sh` | T0.10 | PHP application writing its own files, `open_basedir`, sessions, HTTPS detection |
| `11-scale.sh` | T0.11 | `create [COUNT]`, reboot, `report`, `cleanup` |
| `90-redteam.sh` | T0.12 | every attempt from §7.7 |
| `12-idmap.sh` | T2.14 slice 1 | §19.2 owner SFTP account over ID-mapped mounts: files keep the vhost user, SELinux label and XFS project; the `user.max_user_namespaces` window ends at 0. Standalone: see below |
| `13-app.sh` | T2.17 slice 1 | one program behind the front Apache in the sandbox sites have: who reaches its port, a port hijack, mail ports, limits, and the SELinux rules it needs. Standalone: see below |

Run them in order after `00-setup.sh`, for example `sudo /vagrant/poc/02-sandbox.sh`. Revert to the `clean` snapshot between runs when a script aborts halfway.

`12-idmap.sh` stands alone, without `lib.sh`, so it can be pasted as root on an EL9 server where `bootstrap.sh` has run (Paddock 0.20.0 or later). It uses unused IDs (vhosts 65531 and 65532, owner 99999), touches no real vhost and removes what it made. EL9's util-linux cannot make ID-mapped mounts, so the script calls `open_tree`, `mount_setattr` and `move_mount` through `python3`, which every EL9 host has. Kernels from RHEL 9.6 free a mount's user namespace and older ones keep it; the script checks the behaviour the running kernel's release calls for.

`13-app.sh` also stands alone: copy the one file to a fresh AlmaLinux 9 VM, without `00-setup.sh`, and run it as root. It refuses a server with Paddock on it. `--program DIR/NAME` also runs a real program from a copy of `DIR`, so leave out credentials it must not use from a test VM. The program's SELinux domain is permissive in this check: the denials it prints become the domain's rules.

## Where the PoC departs from part 1

- The backend Apache config adds `DefaultRuntimeDir` and the `combined` `LogFormat`; it loads no `httpd.conf`, which otherwise defines both.
- Front vhosts use the `mod_ssl` self-signed certificate instead of `MDomain`: test VMs have no public DNS for ACME.
- `useradd` runs with `-K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0` and an explicit group, so vhost users get no subordinate ID ranges and their GID equals their UID.
- The nftables file declares and deletes its table before defining it, so `nft -f` replaces the table atomically; `paddock-nft.service` reloads it without a gap.
- Unit templates are written to `/etc/systemd/system`; the RPM installs the backend template to `/usr/lib/systemd/system` later.
