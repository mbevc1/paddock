# Architecture

Paddock is one Go binary, `paddock`, that runs as two processes. `paddock web` serves the panel without privileges. `paddock agent` runs as root and makes every change to the host. Each vhost gets its own Linux user, backend Apache, PHP-FPM master and files, sandboxed by systemd so that no vhost can see another's files or processes.

![Paddock architecture: the front Apache proxies to per-vhost sandboxes on 127.64 loopback addresses, and the panel changes the host only through the root agent](assets/architecture.svg)

This page is an overview. [`plan.md`](plan.md) is the specification and has the detail behind each section.

## Processes

| Process | Runs as | Listens on | Confined by |
| --- | --- | --- | --- |
| Front Apache | `apache` | `:80`, `:443`; `127.0.0.1:81` for root only | Proxies only and reads no tenant files. The one user allowed to connect to backend ports. |
| Backend Apache, `paddock-httpd@vNNNNN` | the vhost user | `127.64.X.Y:81` | systemd sandbox: sees only `/srv/www/vNNNNN` and its FPM socket, private `/tmp`, other processes hidden. |
| PHP-FPM, `paddock-phpNN-fpm@vNNNNN` | the vhost user | `/run/paddock/fpm/vNNNNN/phpNN.sock`, `0600` | Same sandbox, in the owner's slice with CPU, memory and task caps. With the vhost's Library setting on, it also sees the owner's library, read-only. |
| Cron job | the vhost user | nothing | A systemd timer and service with the vhost's sandbox, the library included when the pool has it. |
| Archive and backup helper, `paddock transfer` | the vhost user | nothing; a backup's stream goes to the agent | Run by the agent through `systemd-run` in the vhost's sandbox and owner slice, at nice 10 and idle IO. |
| `paddock web` | `paddock` | `:8443` TLS, `:8080` redirect, ACME and phpMyAdmin sign-on sockets | No root. Keeps `web.db`; every host change goes to the agent. systemd caps its memory at 768 MB, and it runs at most two password checks at once. |
| `paddock agent` | root | `/run/paddock/agent.sock`, `root:paddock`, `0660` | Accepts only root and the `paddock` user (`SO_PEERCRED`), and runs a fixed set of typed operations. |
| Mail gateway, `paddock mailgw` | `paddock-mail` | `/run/paddock/mail/gateway.sock` | No root. Takes mail only from site users the agent lists with mail on (`SO_PEERCRED`), checks and queues it, and sends it through the relay within the owner's limits. Answers sites' mail logs to root, the agent, alone. Sites' PHP reaches it through `/usr/libexec/paddock/sendmail`. |
| sshd | root, then the access account | `:22` | `internal-sftp` chrooted in `/srv/jail/vNNNNN` for a vhost's account or `/srv/jail/oNNNNN` for an owner's; port forwarding only to MariaDB. A disabled owner's accounts are refused (`DenyGroups paddock-locked`). |
| phpMyAdmin | `paddock-pma` | `127.64.0.0:81` | The same sandboxed units as a vhost, read-only apart from its temp, session and log directories. |
| MariaDB | `mysql` | `/var/lib/mysql/mysql.sock`, `127.0.0.1:3306`, and any IPv4 listen addresses an admin adds, each open in the firewall to its own source networks | Grants per vhost user; `unix_socket` checks the caller's UID. |

## A request to a site

1. The visitor's browser connects to the front Apache on port 443. The front Apache terminates TLS with a certificate from `mod_md`, or one the owner uploaded.
2. It picks the vhost by the `Host` header and proxies to that vhost's backend Apache on `127.64.X.Y:81`, where X and Y encode the vhost number. A suspended vhost gets a 503 instead.
3. An nftables rule rejects connections to `127.64.0.0/16` port 81 from any user but `apache`, so no vhost can reach another vhost's backend directly. Port 81 is below 1024, so a vhost cannot bind another vhost's address while that vhost restarts.
4. The backend Apache serves static files and `.htaccess`, and passes PHP over FastCGI to the vhost's FPM socket, which only the vhost user can open.
5. PHP reaches MariaDB over its socket, as a database user that holds grants on the vhost's own databases only.

## A change from the panel

1. The owner submits a form. The web checks the session, the CSRF token and the route's permission. For risky actions it asks for the password or a TOTP code when the last check is older than 5 minutes.
2. The web sends a typed request, one line of JSON, to `/run/paddock/agent.sock`.
3. The agent checks the caller's UID, refuses calls made as a disabled owner, checks the owner's limits in `state.db`, and for admin operations a fresh admin TOTP code or an open admin window: 10 minutes after an accepted code, or up to 24 hours when root opens it from the command line. After a wrong code it waits before it checks another for that admin, from 1 second doubling to 15 minutes, so codes cannot be guessed at speed through the panel or by a compromised web process. An admin working on an owner's resources must be an enabled admin in `state.db`, and needs the same code or window for anything that changes them or hands out their files.
4. The agent validates every name and path, renders the config to a temp file in the target directory, and tests it with `apachectl configtest`, `php-fpm -t` or `systemd-analyze verify`.
5. The agent renames the file into place and reloads. If the reload fails, it restores the previous file and reloads again.
6. The agent writes an audit entry. Long work runs as a job, and the panel polls it with `job.get`.

The web holds no root privileges and writes no host config. A compromised web process can act as any owner within that owner's limits, but it cannot run admin operations without an admin's TOTP code or an open admin window, and it cannot change the host outside the agent's operations.

No vhost may use the panel's hostname, which the agent reads from `PADDOCK_HOSTNAME` in `/etc/paddock/web.env`, a file only root writes. Browsers send a host's cookies to every port of it, so a site on the panel's hostname would be sent the panel's session cookies.

## Isolation between vhosts

| Vhost A tries to | Blocked by |
| --- | --- |
| Read B's files | `0700` trees owned by B, absent from A's mount namespace |
| Run code as B | B's FPM socket is `0600`, owned by B, and hidden from A |
| Connect to B's backend | the nftables rule on `127.64.0.0/16` port 81 |
| See or signal B's processes | `ProtectProc=invisible`, `ProcSubset=pid` |
| Read B's temp files or IPC | `PrivateTmp`, `PrivateDevices`, `PrivateIPC` |
| Read B's databases | MariaDB grants per vhost user |
| Browse B over SFTP | a chroot that holds only A's files |
| Send mail around the gateway's checks and limits | the nftables rule refusing port 25 to every vhost and owner account UID |
| Starve B | owner slices, XFS project quotas |
| Change library code that B also runs | the library is bound read-only into FPM pools and cron jobs that turn it on; only the owner account writes it |
| Read another owner's library | each sandbox binds its own owner's library alone, and `/srv/www` stays hidden |
| Map B's UID in a user namespace | `RestrictNamespaces=yes` in every tenant unit, and `user.max_user_namespaces = 0` |

[Plan section 7.7](plan.md#77-isolation-guarantees) lists every case, and the integration suite tries each one.

## Owner account and library

An owner can have one SFTP account, `oNNNNN`, that reaches all of their vhosts. Its jail holds a folder per vhost, named after the primary domain, which is an ID-mapped mount of `/srv/www/vNNNNN`: the owner sees the files as their own, and what they write is stored as the vhost's user, with its SELinux label and XFS project. Creating the mounts needs a user namespace, so the agent raises `user.max_user_namespaces` from 0 only for the moment it makes one, and rebuilds the mounts at every start.

The account can also hold a library at `lib/`: PHP code that several of the owner's vhosts share, stored in `/srv/www/lib/oNNNNN` with its own XFS project counted against the owner's disk limit. A vhost that turns its Library setting on sees it read-only at `/srv/lib/oNNNNN`, in its PHP pool and cron jobs only, so no site can change code the others run.

## Certificates

- **Vhosts:** `mod_md` in the front Apache issues and renews certificates from Let's Encrypt. It stages a renewal until the front reloads, so the agent reads `md-status` every minute and reloads once for each staged certificate.
- **Panel:** the web starts with a self-signed certificate and then gets one from Let's Encrypt over HTTP-01. The front Apache passes challenge requests on port 80 to the web's ACME socket.

## phpMyAdmin

An admin enables phpMyAdmin at a hostname of its own, `db.<panel host>` by default. It runs like a vhost, as user `paddock-pma` on `127.64.0.0:81`. When an owner opens it from a vhost, the agent creates a temporary MariaDB account, `pma_<12 hex>`, that holds grants on that vhost's databases only and expires after 2 hours. The panel hands the browser a single-use token, and phpMyAdmin redeems it over the web's sign-on socket, so the password never reaches the browser. The sign-on script takes a token only from a request whose `Origin` is the panel's hostname, so a page elsewhere cannot sign a visitor in to an account of its choosing.

The agent downloads phpMyAdmin releases from phpmyadmin.net and checks each tarball's signature with `gpgv` against the keyring in the RPM.

## Backups

The agent backs up on the schedules of admin-defined plans, or when root asks; nothing runs until a plan exists.

1. **Files:** `paddock transfer tar` runs as the vhost's user in its sandbox and streams the vhost's `public` and `private` folders to the agent, so tenant files are only ever read as the tenant.
2. **Writing:** the agent writes the stream into `<location>/<vhost>/<time>/files/` with the same checks as an archive extract. A file unchanged since the previous backup is hard-linked to it, so each backup is complete yet costs only what changed.
3. **Databases:** `mariadb-dump` runs as the vhost's user, so it reads only that vhost's databases.
4. **The rest:** `settings.json` comes from `state.db`, and `manifest.json` is written last; a folder without it is never restored from.

A backup stops before it takes its disk below a free-space floor (15 % by default). The server backup copies `state.db` and `web.db` while in use, `web.env`, certificates, mod_md's store, and the SFTP and DB password hashes, with each path's owner and mode by name. `paddock backup restore-server` puts it back on a server whose vhosts still exist: it checks the backup first, keeps every path it replaces, and rolls back on failure. Backups are root-only and hold password hashes, so the panel never offers a server backup for download.

## State

- **`state.db`:** kept by the agent and readable only by root. It holds vhosts, owners, limits and the default limits for new owners, domains, databases, access accounts, certificates, admins and their TOTP secrets, jobs, the audit log, and backup plans, settings and records.
- **`web.db`:** kept by the web as user `paddock`. It holds panel users, owners' TOTP secrets, sessions, API tokens and notifications. An admin's TOTP secret is never in it.

## Outbound connections

- **Let's Encrypt:** the front Apache's `mod_md` for vhost certificates, and the web for the panel certificate.
- **phpmyadmin.net:** the agent, and only after an admin checks for or enables phpMyAdmin.
