# Installing Paddock

Paddock installs on a fresh AlmaLinux server with one script, `bootstrap.sh`, which prepares the host, installs the `paddock` RPM from the project's dnf repository, and creates the first admin.

Packages are not signed yet (planned as task T2.9), so install Paddock on disposable test machines only.

## Requirements

- **Operating system:** AlmaLinux 9.4 or later, x86_64 or aarch64, freshly installed, with root access.
- **SELinux:** enforcing (the AlmaLinux default).
- **Disk for sites:** `/srv/www` must be its own XFS file system with project quotas, which enforce each vhost's disk limit. Any of these works:
  - a spare disk, partition or LVM volume (`--www-device`), which bootstrap formats when empty;
  - a disk image on the root file system (`--www-file`), loop-mounted; simplest on test machines, with some I/O overhead;
  - a `/srv/www` that is already XFS and mounted with `prjquota`.
- **Free ports:** 80 and 443 for sites and 81 on loopback for internal use, which only Apache or Paddock may hold, and 8443 for the panel and 8080 for its redirect, which only Paddock may hold. Another panel's interface on 8080, such as ISPConfig's, has to go.
- **Panel hostname:** a DNS name that resolves to the server. With a public name, the panel obtains a Let's Encrypt certificate on its own; otherwise it keeps a self-signed one.
- **Network:** outbound HTTPS to GitHub, the AlmaLinux mirrors, EPEL and Remi's repository.

## Install

Fetch the bootstrap script of the latest release, check it and run it:

```bash
BASE=https://github.com/mbevc1/paddock/releases/latest/download
curl -fsSLO $BASE/bootstrap.sh
curl -fsSLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo bash bootstrap.sh --hostname panel.example.com --email ops@example.com --www-device /dev/vdb --format
```

At the end it prints the first admin's username, password and TOTP setup (the link, the key in groups of four and, in a terminal, a QR code to scan), the panel URL and the panel certificate's fingerprint. The password and TOTP setup are shown only once, so store them before closing the terminal.

To install a particular release from the [Releases page](https://github.com/mbevc1/paddock/releases) instead, set `BASE=https://github.com/mbevc1/paddock/releases/download/vX.Y.Z`, replacing `vX.Y.Z` with its tag. Bootstrap always installs the newest `paddock` package from the repository.

Without a spare disk, keep `/srv/www` in a disk image instead, for example 20 GB:

```bash
sudo bash bootstrap.sh --hostname panel.example.com --email ops@example.com --www-file 20G
```

### Options

| Option | Meaning |
| --- | --- |
| `--hostname NAME` | Panel hostname (required). |
| `--www-device DEV` | Block device for `/srv/www`; needed until `/srv/www` is mounted. |
| `--format` | Create XFS on `--www-device` when it is empty. A device holding a file system is never formatted. |
| `--www-file SIZE` | Keep `/srv/www` in an XFS image of that size, such as `20G`, at `/var/lib/paddock/www.img`, instead of on its own device. Reruns reuse the image. |
| `--email ADDR` | Contact address for Let's Encrypt certificates (required). Use a real domain: without one, Apache falls back to `root@localhost`, which Let's Encrypt refuses, and vhosts get no certificates. |
| `--admin NAME` | Username of the first admin (default `admin`). |
| `--rpm FILE` | Install a local `paddock` RPM instead of the one from the repository. |

### What bootstrap changes

1. Checks the OS, SELinux and root, that no subordinate ID range overlaps the vhost IDs, and that an Apache already installed has a valid configuration.
2. Adds EPEL, Remi's repository (its signing key is pinned in the script) and Paddock's repository, enables MariaDB 10.11, and installs `paddock` and `firewalld`.
3. Checks that the ports above are free.
4. Prepares `/srv/www` with project quotas, on the device or in the image, adds it to `/etc/fstab`, and creates `/srv/jail` for SFTP accounts.
5. Installs host configuration: sshd, sysctl, fail2ban (jails for sshd and for panel sign-ins, which block an address from the panel for an hour after 10 failures in 10 minutes), MariaDB and front Apache settings. Files containing the line `# paddock: keep` are left alone.
6. Starts MariaDB, opens the firewall ports, and enables `httpd`, `mariadb`, `fail2ban` and `paddock-nft`.
7. Runs `paddock setup`, which creates Paddock's databases and the first admin, then starts `paddock-agent` and `paddock-web`. At its first start the agent writes Paddock's firewall rules to `/etc/paddock/nftables.conf` and loads them: no site may reach another site's backend, and sites' connections to port 25 are refused, since their mail goes through the gateway.

Bootstrap is safe to rerun: it changes only what differs and prints no secrets again.

## First steps

1. **Open the panel** at `https://<hostname>:8443/`. Until the panel has a trusted certificate, compare the certificate's SHA-256 fingerprint with the one bootstrap printed.
2. **Log in as the admin** with the printed password and a code from your authenticator app, after scanning the printed QR code or typing in the printed key. Admin login asks for that code, and admin actions ask for it again. If the URI is lost, `paddock admin totp-reset` gives a new one.
3. **Install PHP** under Admin → PHP, for example 8.3 and 8.4. New vhosts default to 8.3.
4. **Create an owner** under Admin → Owners. The panel shows the owner's password once; pass it on securely. Set the owner's limits there, and require two-factor sign-in if you want it.
5. **As the owner,** change the password and set up two-factor sign-in under Security, then create a vhost under Vhosts with its domain, PHP version and, optionally, an empty database.
6. **Point the domain's DNS** at the server. The front Apache obtains a Let's Encrypt certificate for it once the name resolves.
7. **Upload the site** through an SFTP account added on the vhost's page, into `public/`, or through the owner's SFTP page, whose one account reaches every vhost of the owner as a folder named after its primary domain. SCP clients work too, since they use the SFTP protocol; there is no shell or FTP access.

## phpMyAdmin

Owners can open phpMyAdmin from a vhost's Databases section once an admin enables it. It is off after install, and the server contacts phpmyadmin.net only when an admin clicks Check now or Enable, and daily once it is installed.

1. **Install a PHP version phpMyAdmin supports.** Click Check now under Admin → phpMyAdmin: the page then shows the PHP range the newest release publishes and warns when no installed version is in it. phpMyAdmin 5.2.3, for example, supports PHP below 8.4, so it needs 8.3, which you install under Admin → PHP.
2. **Choose a hostname** under Admin → phpMyAdmin; the default is `db.<panel hostname>`. It must not be a vhost's domain.
3. **Add a DNS record** for it. The page shows the record and checks it, for example:

   ```
   db.panel.example.com.  CNAME  panel.example.com.
   ```

   A and AAAA records with the panel's addresses work too. If the domain has a CAA record, it must allow `letsencrypt.org`.
4. **Enable it.** The server downloads the newest phpMyAdmin 5 release, checks its signature, and serves it at the hostname; the front Apache obtains its certificate once the name resolves. The page shows the certificate's state.

Each sign-in uses a MariaDB account with that vhost's databases only, which the server drops after two hours, or at once when the vhost is suspended or deleted. The server checks for new releases daily and notifies admins; an admin installs one with Update and can roll back to the previous release. Disabling stops the site and drops every sign-in account but keeps the release and hostname.

## Upgrade

```bash
sudo dnf upgrade paddock
```

The upgrade restarts `paddock-agent`, `paddock-web` and `paddock-mailgw`, and database migrations run at start.

**Panel memory.** `paddock-web.service` caps the panel at `MemoryMax=768M`, with `MemoryHigh=512M` (above which the kernel reclaims its memory hard) and `TasksMax=512`. To change them, add a drop-in, which upgrades leave alone, then restart the panel and check the value:

```bash
sudo systemctl edit paddock-web
```

```ini
[Service]
MemoryHigh=768M
MemoryMax=1G
```

```bash
sudo systemctl restart paddock-web
```

```bash
systemctl show paddock-web -p MemoryMax
```

The package does not update host configuration such as the Apache, SSH and MariaDB files; the bootstrap script does. To apply what a new release changes there, fetch that release's script, check it and rerun it with the arguments you installed with. A copy kept from an earlier install runs the checks and steps of the release it came from, which may refuse what a newer release created, so fetch it again each time:

```bash
BASE=https://github.com/mbevc1/paddock/releases/latest/download
curl -fsSLO $BASE/bootstrap.sh
curl -fsSLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo bash bootstrap.sh --hostname panel.example.com --email ops@example.com --www-device /dev/vdb --format
```

Rerunning it keeps the existing data: `--format` only formats an empty device, nothing is formatted or mounted while `/srv/www` is mounted, and with an admin in place it prints no new credentials. For a particular release, set `BASE` to its download URL as under Install.

## Uninstall

```bash
sudo dnf remove paddock
```

This stops and removes Paddock's services and its SELinux module but keeps vhosts, their files under `/srv/www`, the databases, `/var/lib/paddock`, backups and the host configuration. Delete vhosts in the panel first if they should go too. A `paddock teardown` command that removes everything is planned but not available yet.

## Backups

Paddock backs up each vhost's files and databases, and its own data, into hard-linked folders: a file unchanged since the previous backup costs no space. Nothing is backed up until you add a plan. Run these as root; `paddock backup -h` lists them all.

```bash
sudo paddock backup location                     # where backups go, default /var/backups/paddock
sudo paddock backup location -floor 10 /mnt/b    # move them, and leave 10 % of that disk free
sudo paddock backup plan add nightly -schedule "daily at 03:00" -keep 7 -server
sudo paddock backup plan list
sudo paddock backup run v00012                   # one vhost now
sudo paddock backup run server                   # Paddock's own data now
sudo paddock backup list                         # each vhost's and the server's newest backup
sudo paddock backup list v00012                  # every backup of one vhost
```

Admins do the same on the panel's Backups page: add, edit and remove plans, run one now, back up a vhost or the server now, and change the location and floor. It shows the location's free space, each plan's next run, and each vhost's and the server's newest backup.

- **Runs:** a backup runs in the agent, so it carries on if the command that started it is interrupted. Each vhost and the server keep their last 7 backups made by hand.
- **Plans:** a plan covers all vhosts, chosen owners' (`-owners acme,beta`) or chosen vhosts (`-vhosts v00012`), runs on `every Nm`, `hourly at :MM`, `daily at HH:MM` or `weekly on Day at HH:MM` in the server's time zone, and keeps its last `-keep` backups of each. `-files=false` or `-databases=false` narrows what it takes, and `-server` adds Paddock's own data. `plan edit NAME` changes only the flags you give; `plan remove NAME` keeps the plan's backups.
- **Where:** `<location>/<vhost>/<time>/` holds `files/`, `db/<database>.sql.gz`, `settings.json` and `manifest.json`; `<location>/server/<time>/` holds `state.db`, `web.db`, `web.env`, certificates, mod_md's store and password hashes. Both are readable by root only. A backup that would take the disk below the floor (15 % by default) stops and notifies the owner and the admins.
- **Off the server:** backups on the server's own disk do not survive losing it. Use a location on another disk or a mount, or copy `<location>` away as root, for example with `rsync -aH`, which keeps the hard links.
- **Restoring Paddock's own data:** `paddock backup restore-server FOLDER` shows what it would replace; add `-yes` to stop Paddock, put the backup back, keep each replaced path as `*.before-restore-<time>`, and start Paddock again. It repairs this server, whose vhosts must still exist; it does not rebuild a new one.
- **Restoring a vhost's files or a database:** `paddock backup restore v00012 20261204-030000 -files public` (or `private`, or `all`) replaces those folders with the backup's copy, and `-db v00012_app` replaces one database, which must still exist. `paddock backup list v00012` shows the backup names. Files are unpacked as the vhost's user, as an archive extract is, and the vhost may not be over its disk limit. Owners do the same from the vhost page's Backups section, which also copies a backup into `transfer/` for download.
- **Exporting a vhost:** `paddock export v00012` backs the vhost up by hand and packs that backup into `<location>/exports/v00012-<time>.tar.gz`; `--from 20261204-030000` packs an existing backup of files and databases instead, and `--out FILE` moves the archive elsewhere. Besides the backup's files, dumps and settings, it holds the SFTP and DB users' password hashes and any uploaded certificate key, so it is root's alone (0600) and the panel never offers it: copy it off as root and delete it once imported. Import it on the other server with `paddock import`.
- **Importing a vhost:** `paddock import /root/v00012-20261205-030000.tar.gz --owner acme` creates the vhost under an existing owner with its number, domains, PHP version and settings, files, databases with their DB users and passwords, SFTP account with its keys and password, cron jobs and an uploaded certificate. It refuses an export whose domains this server already uses, a PHP version it lacks or the owner may not use, and anything malformed, and undoes everything if a step fails. Database names carry the vhost number, so keeping it keeps the site's configuration valid. A vhost on Let's Encrypt gets its certificate once its domains point at the new server; try it before that with a hosts-file entry. If this server already has a vhost with the export's number, add `--renumber`: the vhost gets the next free number, its databases, DB users and SFTP account are renamed to match, and the dumps' definers and view names follow; the import then lists what the site's configuration must change, such as the database name and DB user in `wp-config.php`, and the files that name the old number.

## Administration

Run these as root on the server:

| Command | Purpose |
| --- | --- |
| `paddock admin add NAME` | Add another admin; prints a password and TOTP setup (link, key and QR code) once. |
| `paddock admin remove NAME` | Remove an admin: their admin rights end at once, and their panel user and sessions are deleted. The last enabled admin cannot be removed. |
| `paddock admin disable NAME` | Lock an admin out without deleting them: admin actions and sign-in are refused and their sessions end; password and TOTP setup stay. The last enabled admin cannot be disabled. |
| `paddock admin enable NAME` | Let a disabled admin sign in again with their existing password and TOTP. |
| `paddock admin totp-reset NAME` | Give an admin a new TOTP secret, for example after losing the phone. |
| `paddock admin login-totp-off NAME` | Let an admin log in with the password alone. Admin actions still ask for a TOTP code, which opens a 10-minute admin window. |
| `paddock admin login-totp-on NAME` | Ask for a TOTP code at the admin's login again, and end the admin's sessions. |
| `paddock admin unlock -for DURATION NAME` | Let an admin run admin actions without a TOTP code for up to 24 hours, for example `-for 8h`. Anyone with the admin's password can act as that admin meanwhile. |
| `paddock admin lock NAME` | End that window early; the next admin action asks for a TOTP code. |
| `paddock admin reset-password NAME` | Set a new password for a panel user and end their sessions. |
| `paddock owner-account create OWNER [--key FILE]` | Give the owner named OWNER an SFTP account, as the owner's SFTP page in the panel does, `o` plus the owner's ID in five digits, with the public keys in FILE. It is locked while the owner is disabled. Its jail holds a folder per vhost of the owner, named after the vhost's primary domain, in which files appear owned by the account and are stored as the vhost's user. |
| `paddock owner-defaults [set NAME VALUE]` | Show the limits a new owner starts with, or change one, such as `paddock owner-defaults set max_vhosts 3`; `php_versions` takes a comma-separated list or `all`. Admins change them on Users › Owners › default limits too. Existing owners keep their limits. |
| `paddock owner-account remove OWNER` | Remove the owner's SFTP account: its sessions end and its jail and keys are deleted. |
| `paddock reconcile -all` | Re-render and re-apply every vhost from Paddock's state. |
| `paddock backup …` | Back up and restore; see [Backups](#backups). |
| `paddock export VHOST` | Pack a vhost into one archive to move it to another server; see [Backups](#backups). |
| `paddock import FILE --owner NAME [--renumber]` | Create a vhost from another server's export; see [Backups](#backups). |
| `paddock db status` | Show MariaDB's health, load, and each vhost's databases and connections; the panel's Server › Database page shows the same with its journal. |
| `paddock db restart -yes` | Restart MariaDB, or start it when stopped, and wait for it to answer. Every vhost's database connections drop meanwhile. |
| `paddock db settings`, `paddock db set [-restart] NAME VALUE` | List and change the MariaDB settings the panel manages, such as `paddock db set innodb_buffer_pool_size 2G`; `default` returns one to MariaDB's own value, and `-restart` restarts MariaDB afterwards. |
| `paddock db slowlog` | Print the slow query log's last entries once `slow_query_log` is on; the Database page lists them too. |
| `paddock db upgrade` | Run `mariadb-upgrade` when MariaDB's system tables are older than the server, as after a `dnf` update of MariaDB. |
| `paddock version [-agent \| -all]` | Print the installed version, the commit it was built from and its Go toolchain. As root, `-agent` prints the running agent's instead and `-all` both; either warns when the agent still runs an older build after an upgrade and needs `systemctl restart paddock-agent`. |

## Troubleshooting

**Subordinate ID ranges overlap Paddock's IDs.** Vhost users get UIDs and GIDs from 1000000001 to 1000065535 and owner accounts from 1000100001 to 1000199999, above the range `useradd` hands out for rootless containers, so this does not happen on a stock system. Bootstrap stops if a user was given a range overlapping those IDs by hand, or if `SUB_UID_MAX` or `SUB_GID_MAX` in `/etc/login.defs` was raised past 1000000000, because such a user could map those IDs inside a user namespace. Move the listed ranges below 1000000001 with `usermod --del-subuids`/`--add-subuids` (and the `subgids` equivalents), or lower the setting, then rerun bootstrap.

**The existing Apache configuration is invalid.** Bootstrap runs `apachectl configtest` before changing anything and stops if it fails, for example on a site file that points at a deleted certificate. Fix or remove the file Apache names; it loads only `*.conf` files from `/etc/httpd/conf.d`, so renaming one to `.conf.disabled` turns it off. Then rerun bootstrap.

**A port is in use.** Bootstrap names the port and the program holding it. Stop or reconfigure that program, then rerun bootstrap.

**Logs:**

- Paddock's agent and panel: `journalctl -u paddock-agent -u paddock-web`
- The mail gateway: `journalctl -u paddock-mailgw`
- Sites trying to reach a mail server on port 25 directly: each site's Mail log page, or `journalctl -k -g paddock-smtp-blocked`, where `UID=` less 1000000000 is the vhost number (1000100000 for an owner account); `nft list chain inet paddock output` counts every attempt
- Front Apache: `journalctl -u httpd` and `/var/log/httpd/`
- One vhost's Apache and PHP: `/srv/www/<vhost>/logs/`
- phpMyAdmin's Apache and PHP: `/var/lib/paddock/phpmyadmin/logs/`
- SELinux denials: `ausearch -m avc -ts recent`

## Installing a local build

To install a package built from source instead of a release, build it on an AlmaLinux 9 machine with Go 1.27 and `rpm-build`, then pass it to bootstrap:

```bash
make rpm RPM_VERSION=0.0.1
```

```bash
sudo bash packaging/bootstrap.sh --hostname panel.example.com --email ops@example.com --www-device /dev/vdb --format --rpm dist/paddock-0.0.1-1.el9.x86_64.rpm
```
