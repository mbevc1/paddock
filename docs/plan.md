# Paddock plan

Part 1 is the specification; part 2 is the task list. Where the specification states exact paths, names, or settings, use them as written. Where it says "verify on the VM", confirm the detail during phase 0 and update part 1.

Work through the tasks in part 2 in order. Tick a task's checkbox when every acceptance criterion passes and note deferred items under it. Section numbers (§) refer to part 1.

# Part 1: Specification


## 1. Scope

**In scope:** isolated vhosts, owners with limits, PHP version per vhost (switchable in place), MariaDB databases, SFTP access (no shell), TLS per vhost, one web panel for admins and owners, in-app notifications, one-script install.

**Out of scope:** DNS, email hosting, reseller accounts, containers.

**Target workload:** custom PHP applications (Laravel, Symfony, plain PHP). Paddock provides isolated hosting environments; it installs no application.

**Sources:** AlmaLinux BaseOS/AppStream (including dnf modules), EPEL, and Remi for parallel PHP versions. Nothing else.

## 2. Host stack

| Component | Source | Use |
| --- | --- | --- |
| Apache httpd 2.4, `event` MPM | AppStream | front instance (TLS, `mod_md`, proxy) plus one backend instance per vhost |
| `mod_md` | AppStream | ACME for customer vhosts, front only |
| PHP-FPM, versions in `validate.PHPVersions` | Remi (`phpNN-php-fpm`) | one FPM master per vhost |
| MariaDB 10.11 | AppStream module `mariadb:10.11` | databases |
| OpenSSH | BaseOS | SFTP jails |
| fail2ban | EPEL | sshd and panel sign-in bans |
| SELinux | BaseOS | enforcing |
| firewalld, nftables | BaseOS | ports and loopback rule |
| XFS project quotas | BaseOS | disk limits per vhost |
| systemd 252 | BaseOS | sandboxed units, owner slices |

## 3. Processes and sockets

| Process | User | Listens on | Purpose |
| --- | --- | --- | --- |
| `paddock agent` | root | `/run/paddock/agent.sock` (`root:paddock`, `0660`) | all host changes |
| `paddock web` | `paddock` | `:8443` TLS, `:8080` redirect, `/run/paddock/acme/acme.sock` | panel, API, ACME challenge responses |
| front `httpd` | `apache` | `:80`, `:443`, `127.0.0.1:81` (root only) | TLS for vhosts, proxy to backends; `md-status` for the agent on port 81 |
| `paddock-httpd@vNNNNN` | vhost user | `127.64.X.Y:81` | static files, `.htaccess`, PHP via FastCGI |
| `paddock-phpNN-fpm@vNNNNN` | vhost user | `/run/paddock/fpm/vNNNNN/phpNN.sock` (`0600`), one per PHP version | PHP |

The agent accepts connections only from UID 0 and the UID of user `paddock` (checked with `SO_PEERCRED`).

## 4. Agent protocol

Newline-delimited JSON over the Unix socket, one request and one response per line.

```json
{"id":"r1","op":"vhost.create","actor":{"user_id":7,"role":"owner","owner_id":12},"admin_totp":"","args":{...}}
{"id":"r1","ok":true,"result":{...}}
{"id":"r1","ok":false,"error":{"code":"limit_exceeded","message":"vhost limit reached (5)"}}
```

- `actor` is recorded in the audit log. The agent re-checks ownership and limits itself; it never trusts `role` or `owner_id` for authorization beyond scoping.
- Every operation leaves an audit entry except those marked **quiet**: the reads a log stream repeats every two seconds. Each stream's first read goes through an audited `.start` operation, so every stream leaves one entry whether the page opened it or not. A quiet operation checks the caller like any other, only reads, and never runs as a job.
- Operations marked **admin** require `admin_totp`. The agent verifies it against the admin's TOTP secret in `state.db`, rejects reuse of a code, and then opens a 10-minute admin window for that admin user ID. After a wrong code it checks no other code for that admin for 1 s, doubling with each wrong code to 15 minutes; only an accepted, unused code resets the wait. This holds against a compromised web process and against the panel's unlock form alike. Root can also open a window of up to 24 hours without a code (`paddock admin unlock -for DURATION NAME`, root operation `admin.window.open`) and close one early (`paddock admin lock NAME`); both go to the audit log. While such a window is open, anyone holding the admin's password, or a compromised web process, can act as that admin.
- **Admin identity lives in the agent.** `state.db` holds the list of admin user IDs and their TOTP secrets; `web.db` never stores an admin's TOTP secret. Admins are created, removed, disabled, and their TOTP reset only with root CLI commands (`paddock admin add`, `remove`, `disable`, `enable`, `totp-reset`); the agent refuses an admin operation from a disabled admin, and refuses to remove or disable the last enabled admin. A web process that marks an owner as admin in `web.db` gains nothing, because the agent does not know that user as an admin.
- An admin who is not acting as an owner reaches every owner's resources, so the agent treats such an actor on an owner operation like an admin operation: it must be an enabled admin in `state.db`, and anything but a **read** (one that changes nothing and hands out no file, such as `vhost.list` or `cert.status`) needs a fresh code or an open admin window. The panel passes the form's code with such calls and, when the agent asks for one on an owner's page, shows the unlock form, which returns to the page; impersonation and the owner page need the open window too.
- Operations marked **gate** verify a credential and open a window; they are callable by the web process for any user ID.
- Operations marked **system** are callable only by the web process itself, not on behalf of a user.
- Error codes: `invalid_argument`, `not_found`, `forbidden`, `limit_exceeded`, `conflict`, `totp_required`, `totp_invalid`, `apply_failed`, `internal`.
- Long-running operations return `{"job_id":...}`; progress is polled with `job.get`.
- A response with `"fd":true` carries one open file descriptor (`SCM_RIGHTS`), sent with its first byte. Only `db.dumps.open` sends one: a dump the agent checked and opened read-only, so the web process can serve it as a download while still holding no access of its own to vhost files.

### Operations

| Op | Class | Arguments |
| --- | --- | --- |
| `owner.create`, `owner.update`, `owner.delete` | admin | name, limits |
| `owner.limits.set` | admin | owner_id, limits |
| `owner.user.rename`, `owner.user.password.reset`, `owner.user.mfa.reset` | admin | owner_id, user_id, username; plus new_username for a rename, and for a password reset whether the panel generated it and whether the user must change it (never the password). They change nothing in `state.db`: owner users live in `web.db`, so the panel calls one before it changes the user there, and the change needs the admin gate and is in the audit log |
| `owner.users.sync` | system | owners, each with primary_user_id and users (id, disabled); the panel's owner users, sent at the panel's start and after every change to them, so the agent can tell the primary user from collaborators. A user left out loses their grants and the SSH keys they added |
| `owner.grants`, `owner.user.grants.set` | admin | owner_id; plus user_id, username and vhost_ids to set: the vhosts granted to each collaborator. Taking a vhost back removes the SSH keys the collaborator added to its account |
| `owner.mfa.require` | admin | owner_id, required; as above, before the panel sets whether the owner's users require MFA |
| `owner.user.create` | admin | owner_id, username, whether the panel generated the password and whether the user must change it (never the password); as above, before the panel adds a user to the owner |
| `owner.user.disable`, `owner.user.enable`, `owner.user.remove`, `owner.user.primary` | admin | owner_id, user_id, username; as above, before the panel disables, enables or removes one of the owner's users, or makes one the owner's primary user |
| `owner.disable`, `owner.enable` | admin | owner_id; a disabled owner's users cannot sign in, the agent refuses calls made as the owner, and their SFTP accounts are locked (§7.5). Their vhosts keep serving |
| `php.version.install`, `php.version.remove` | admin | version, one of `validate.PHPVersions` |
| `php.sqlsrv.get`, `php.sqlsrv.set` | admin | enabled, accept_eula: SQL Server support for every installed PHP version. On needs Microsoft's ODBC driver license accepted; it adds Microsoft's repository with Microsoft's key as Paddock ships it (`/etc/yum.repos.d/paddock-microsoft.repo`, `gpgcheck` and `repo_gpgcheck` on), installs `msodbcsql18` with `ACCEPT_EULA=Y`, and Remi's `php<NN>-php-sqlsrv` for each version Remi has one for, reloading those versions' FPM masters; a version installed later gets it too, and running on again installs what is missing. Off removes them, the driver and the repository (Microsoft's key stays in rpm's keyring). `state.db` records the switch, who accepted the license and when (`sqlsrv`), and per version whether it has the package (`php_versions.sqlsrv`) |
| `db.listen.get`, `db.listen.set` | admin | addresses, each with its source networks and whether it is disabled: extra IPv4 addresses MariaDB listens on besides 127.0.0.1 (a disabled one stays saved but is neither listened on nor open), at most 8, each with 1 to 16 IPv4 networks no wider than /8 (a bare address is taken as /32). Opening the first one is refused while MariaDB has an account for another host or with an empty name. Set closes obsolete firewalld rich rules first, then writes `/etc/my.cnf.d/paddock.listen.cnf` and restarts MariaDB when the addresses change, then opens the new rules, in both the running and the permanent configuration; a failed step undoes the earlier ones. A job. |
| `dbuser.remote.set` | admin | vhost_id, suffix, remote: let an extra DB user sign in from every network of every enabled listen address. The agent keeps one account per network, `'name'@'10.8.0.0/255.255.255.0'`, with the local account's password hash, privileges and connection limit, and without writes while the owner is over the disk limit; it brings them in line after any change to the user, its password, the listen addresses, the owner's limits or quota, and drops them with the user or its vhost. MariaDB counts connections per account, so each network allows the connection limit again. |
| `vhost.create` | owner | owner_id, primary domain, aliases, php version |
| `vhost.app.set` | admin | vhost_id, program, port, args, env, networks (§22); `vhost.create` takes the same under `app`, from an admin only |
| `vhost.app.restart`, `vhost.app.log` | owner | vhost_id; start or restart an app, read what it printed |
| `vhost.update` | owner | vhost_id, aliases |
| `vhost.php.settings` | owner class, admin only | vhost_id, memory limit (32 MB to the owner's memory limit), upload size (1 to 512 MB), max execution time (1 to 300 s); rewrites the FPM pool, checks it, reloads a running master; only an admin acting as no owner, through the admin gate, changes them, and owners see them read-only |
| `vhost.php.switch` | owner | vhost_id, version |
| `vhost.delete` | owner | vhost_id, confirm |
| `vhost.suspend`, `vhost.resume` | admin | vhost_id |
| `vhost.disable`, `vhost.enable` | owner | vhost_id; the owner's own suspension (front answers 503, units stopped). `state.db` records who suspended a vhost; an owner cannot enable a vhost an admin suspended, and an admin suspending an owner-disabled vhost takes the suspension over |
| `db.create`, `db.delete` | owner | vhost_id, suffix |
| `dbuser.create`, `dbuser.delete`, `dbuser.password.reset` | owner | vhost_id, name suffix, grants |
| `dbuser.connections` | owner | vhost_id; open connections and limit per DB user |
| `db.dumps.open`, `db.dumps.delete` | owner | vhost_id, file in the vhost's `dumps/` directory |
| `files.archives.list`, `files.archives.open`, `files.archives.delete` | owner | vhost_id, file in the vhost's `transfer/` directory (not list) |
| `files.extract` | owner | vhost_id, file, target (`public` or `private`, or a folder in them), replace (a whole `public` or `private` swaps its contents in place; a folder in them is staged beside itself) |
| `files.export` | owner | vhost_id, scope (`public` or `site`) |
| `cron.create`, `cron.update` | owner | vhost_id, job_id (update), schedule, script, args, enabled |
| `cron.list`, `cron.delete`, `cron.run`, `cron.log` | owner | vhost_id, job_id (not list) |
| `cron.log.follow.start`, `cron.log.follow` (quiet) | owner | vhost_id, job_id, cursor from `cron.log` or the previous follow; up to 200 journal lines after it and the next cursor. A stream's first read uses `.start`, its later reads the quiet one |
| `access.create`, `access.delete` | owner | vhost_id, password or keys |
| `access.key.add`, `access.key.remove` | owner | account, public key |
| `access.password` | owner | vhost_id, password |
| `cert.status`, `cert.upload` | owner | vhost_id, PEM chain and key |
| `cert.acme` | owner | vhost_id; moves a vhost from an uploaded certificate back to `mod_md` and deletes the uploaded files |
| `cert.log` | owner | vhost_id; the last mod_md lines of the front error log that name the vhost's domains |
| `vhost.log.tail` | owner | vhost_id, log (`access`, `error`, `php`, `fpm`), lines (1 to 1000); the end of that log, at most 256 KiB, and a cursor |
| `vhost.log.follow.start`, `vhost.log.follow` (quiet) | owner | vhost_id, log, cursor (`inode:offset`) from `vhost.log.tail` or the previous follow; the whole lines written after it, at most 256 KiB, and the next cursor. A stream's first read uses `.start`, its later reads the quiet one |
| `pma.session.create` | owner | vhost_id, database |
| `usage.get` | owner | vhost_id or owner_id |
| `job.get` | owner | job_id |
| `events.list` | system | since cursor; returns agent events (applies, failures, quota, certificates) for the web process to turn into notifications |
| `reconcile.all` | admin | none |
| `admin.totp.verify` | gate | user_id, code; also used as the admin's second factor at login |

## 5. Identifiers

| Thing | Rule | Example |
| --- | --- | --- |
| Vhost number N | 1 to 65535, allocated sequentially, never reused | 12 |
| Vhost ID and Linux user | `v` + N zero-padded to 5 digits | `v00012` |
| UID and GID | 1000000000 + N | 1000000012 |
| Backend address | `127.64.(N >> 8).(N & 255)`, port 81 | `127.64.0.12:81` |
| XFS project ID | N | 12 |
| Owner slice | `paddock-owner-<owner_id>.slice` | `paddock-owner-3.slice` |
| Database name | `<vhost id>_<suffix>`, suffix `^[a-z0-9]{1,20}$`, total ≤ 32 | `v00012_app` |
| Primary DB user | the vhost ID | `v00012` |
| Extra DB user | `<vhost id>_<suffix>`, suffix `^[a-z0-9]{1,8}$` | `v00012_ro` |

Usernames are never derived from domains.

**Owner limits** (stored in `limits`, enforced by the agent). A new owner starts with the default limits below, which an admin changes on the panel's default limits page or with `paddock owner-defaults set NAME VALUE` (`owner.defaults.get` and `owner.defaults.set`, admin operations root may call too). They are kept in `agent_meta`; a limit missing from what was saved, such as one added later, keeps its default from this table, and owners that exist keep their own limits:

| Limit | Applies to | Default |
| --- | --- | --- |
| `max_vhosts` | number of vhosts | 1 |
| `disk_mb` | XFS usage of all vhosts plus database sizes | 10240 |
| `max_databases` | databases across all vhosts | 1 |
| `max_db_users` | extra DB users across all vhosts | 1 |
| `max_access_accounts` | SFTP accounts | 1 |
| `php_versions` | versions the owner may choose | all installed |
| `memory_max_mb`, `cpu_quota_pct`, `tasks_max` | owner slice | 2048, 200, 512 |
| `pm_max_children` | per vhost FPM pool | 10 |
| `max_user_connections` | per DB user | 20 |
| `max_cron_jobs` | cron jobs across all vhosts | 5 |
| `max_mail_per_hour`, `max_mail_per_day` | messages the owner's sites send through the mail gateway | 100, 500 |
| `max_collaborators` | users besides the owner's primary user, disabled ones included | 3 |

## 6. Filesystem layout

```
/srv/www/                       root:root        0711   own LV, XFS, mounted prjquota
/srv/www/v00012/                root:v00012      0750   vhost home, XFS project 12
  public/  private/  logs/  tmp/  sessions/  dumps/  transfer/
                                                         all v00012:v00012 0700 (public 0750)
/srv/jail/v00012/               root:root        0755   SFTP chroot
  site/                         bind mount of /srv/www/v00012
/run/paddock/                   root:root        0755   agent.sock
/run/paddock/acme/              paddock:paddock  0755   acme.sock (panel ACME challenges)
/run/paddock/fpm/v00012/        v00012:v00012    0700   php83.sock, one socket per PHP version
/etc/paddock/httpd/v00012.conf  root:root        0644   backend Apache config
/etc/paddock/fpm/v00012.conf    root:root        0644   FPM config
/etc/httpd/conf.d/paddock-v00012.conf                   front vhost
/var/lib/paddock/               root:root        0755
/var/lib/paddock/agent/         root:root        0700   state.db, archive/
/var/lib/paddock/web/           paddock:paddock  0700   web.db, acme/ (panel certificate cache), panel key
/var/backups/paddock/           root:root        0700   default backup location (§17.2)
```

SELinux: `semanage fcontext -a -t httpd_sys_rw_content_t '/srv/www(/.*)?'`, then `restorecon`. The `paddock` module (`deploy/selinux/paddock.cil`) labels `/run/paddock/acme` `httpd_var_run_t`, lets `httpd_t` connect to the challenge socket, lets systemd (`init_t`) create and mount on each vhost's directory in the tmpfs that its units see over `/srv/www`, which carries `/srv/www`'s label, and lets `httpd_t` connect to HTTP ports (`http_port_t`): mod_md reaches Let's Encrypt on 443 and the front proxies to each backend on port 81, whatever `httpd_graceful_shutdown` or `httpd_can_network_relay` are set to.

## 7. Rendered files

Templates live in `internal/render/templates/`. The values below are the reference output for vhost `v00012`, owner 3, PHP 8.3, domain `shop.example.com`.

### 7.1 Unit templates

`/usr/lib/systemd/system/paddock-httpd@.service` (shipped in the RPM):

```ini
[Unit]
Description=Paddock backend Apache for %i
After=network.target

[Service]
Type=notify
User=%i
Group=%i
ExecStart=/usr/sbin/httpd -DFOREGROUND -f /etc/paddock/httpd/%i.conf
ExecReload=/usr/sbin/httpd -f /etc/paddock/httpd/%i.conf -k graceful
RuntimeDirectory=paddock-httpd/%i
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/paddock-php83-fpm@.service` (written by the agent, one per installed PHP version):

```ini
[Unit]
Description=Paddock PHP 8.3 FPM for %i

[Service]
Type=notify
User=%i
Group=%i
ExecStart=/opt/remi/php83/root/usr/sbin/php-fpm --nodaemonize --fpm-config /etc/paddock/fpm/%i.conf
ExecReload=/bin/kill -USR2 $MAINPID
CapabilityBoundingSet=
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Shared sandbox drop-in, written for each unit instance of the vhost (`paddock-httpd@v00012.service.d/10-sandbox.conf`, `paddock-php83-fpm@v00012.service.d/10-sandbox.conf`); each cron job's service carries the same section inline. The backend Apache's leaves out the mail gateway's socket directory, since only PHP sends mail:

```ini
[Service]
Slice=paddock-owner-3.slice
TemporaryFileSystem=/srv/www /srv/jail /run/paddock
BindPaths=/srv/www/v00012 /run/paddock/fpm/v00012
BindReadOnlyPaths=-/run/paddock/mail
ReadWritePaths=/srv/www/v00012 /run/paddock/fpm/v00012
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
```

Owner slice `/etc/systemd/system/paddock-owner-3.slice`:

```ini
[Slice]
MemoryMax=2G
CPUQuota=200%
TasksMax=512
```

### 7.2 Backend Apache config

`/etc/paddock/httpd/v00012.conf`. Load an explicit minimal module set with `LoadModule` lines (mpm_event, unixd, systemd, authz_core, authz_host, authn_core, authn_file, auth_basic, authz_user, access_compat, alias, dir, mime, log_config, setenvif, env, headers, expires, deflate, filter, rewrite, remoteip, proxy, proxy_fcgi). Verify module file names on the VM.

```apache
ServerRoot /etc/httpd
Listen 127.64.0.12:81
PidFile /run/paddock-httpd/v00012/httpd.pid
ErrorLog /srv/www/v00012/logs/error.log
LogFormat "%a %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
CustomLog /srv/www/v00012/logs/access.log combined
TypesConfig /etc/mime.types
ServerName shop.example.com
DocumentRoot /srv/www/v00012/public
DirectoryIndex index.php index.html

RemoteIPHeader X-Forwarded-For
RemoteIPTrustedProxy 127.0.0.1
SetEnvIf X-Forwarded-Proto https HTTPS=on

<Directory />
    AllowOverride None
    Require all denied
</Directory>
<Directory /srv/www/v00012/public>
    Options SymLinksIfOwnerMatch
    AllowOverride AuthConfig FileInfo Indexes Limit Options=Indexes,SymLinksIfOwnerMatch
    Require all granted
</Directory>
ProxyTimeout 305
<FilesMatch "\.php$">
    SetHandler "proxy:unix:/run/paddock/fpm/v00012/php83.sock|fcgi://localhost"
</FilesMatch>
```

No `User` or `Group` directives; the unit already runs as the vhost user.

### 7.3 PHP-FPM config

`/etc/paddock/fpm/v00012.conf`:

```ini
[global]
error_log = /srv/www/v00012/logs/php-fpm.log
systemd_interval = 10
; A reload waits this long for requests in flight to finish before stopping their workers.
process_control_timeout = 10s

[v00012]
listen = /run/paddock/fpm/v00012/php83.sock
listen.mode = 0600
pm = ondemand
pm.max_children = 10
pm.process_idle_timeout = 30s
pm.max_requests = 500
request_terminate_timeout = 300s
php_admin_value[open_basedir] = /srv/www/v00012/
php_admin_value[upload_tmp_dir] = /srv/www/v00012/tmp
php_admin_value[sys_temp_dir] = /srv/www/v00012/tmp
php_admin_value[session.save_path] = /srv/www/v00012/sessions
php_admin_value[error_log] = /srv/www/v00012/logs/php-error.log
php_admin_value[pdo_mysql.default_socket] = /var/lib/mysql/mysql.sock
php_admin_value[mysqli.default_socket] = /var/lib/mysql/mysql.sock
php_admin_value[opcache.jit] = off
php_admin_value[sendmail_path] = /usr/libexec/paddock/sendmail
php_admin_flag[mail.add_x_header] = on
php_admin_value[memory_limit] = 128M
php_admin_value[upload_max_filesize] = 2M
php_admin_value[post_max_size] = 8M
php_admin_value[max_execution_time] = 30
env[DB_HOST] = localhost
env[DB_SOCKET] = /var/lib/mysql/mysql.sock
env[DB_USER] = v00012
```

`pm.max_children` and memory settings come from the vhost's limits.

### 7.4 Front Apache vhost

`/etc/httpd/conf.d/paddock-v00012.conf`:

```apache
<MDomain shop.example.com www.shop.example.com>
    MDRequireHttps permanent
</MDomain>

<VirtualHost *:80>
    ServerName shop.example.com
    ServerAlias www.shop.example.com
</VirtualHost>

<VirtualHost *:443>
    ServerName shop.example.com
    ServerAlias www.shop.example.com
    SSLEngine on
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto https
    ProxyPass        /.paddock-errors/ !
    ProxyPass        / http://127.64.0.12:81/ timeout=310
    ProxyPassReverse / http://127.64.0.12:81/
</VirtualHost>
```

Plain HTTP: a site's HTTPS redirect is on by default, as above. Its owner can turn it off when creating the site (the New vhost form's HTTPS redirect checkbox, checked by default and shown for sites only) or later in the vhost page's Certificate section, for a site that must also answer `http://`: `MDRequireHttps off` in the `<MDomain>` block (with an uploaded certificate, no `Redirect permanent`), and port 80 proxies like 443 with `RequestHeader set X-Forwarded-Proto http`, which overwrites a header the visitor sent, so the backend's `SetEnvIf` leaves `HTTPS` unset. `ProxyPass /.well-known/acme-challenge/ !` keeps the challenge path off the backend; mod_md answers it before the proxy either way. A disabled or suspended site then answers 503 on port 80 as on 443. The setting is `vhosts.allow_http` (migration 20), set at creation by `allow_http` in `vhost.create`, which a redirect vhost refuses, and later by the owner operation `vhost.https_redirect.set`, which rewrites the front config only and records the setting once Apache has reloaded; exports carry it as `allow_http` in `settings.json`, and import creates the site with it. Redirect vhosts have no such setting (§20).

Request timeouts nest so the innermost layer ends a slow request first: PHP-FPM stops a script after 300 s of wall-clock time (`request_terminate_timeout`; PHP's own `max_execution_time` counts only CPU time), the backend waits 305 s for FPM (`ProxyTimeout`), and the front waits 310 s for the backend (`timeout=` on `ProxyPass`). A visitor whose request runs out of time gets a 504 only once PHP has already stopped, never while it keeps running.

Global front settings in `/etc/httpd/conf.d/paddock-00-global.conf`: `MDContactEmail`, `AllowOverride None` everywhere, no `DocumentRoot` under `/srv/www`, `mod_status` disabled. Uploaded custom certificates replace `MDomain` with `SSLCertificateFile` and `SSLCertificateKeyFile` stored under `/etc/pki/paddock/`.

Error pages: Apache answers some requests itself, and those get a plain page from `/usr/share/paddock/errors/`, served at `/.paddock-errors/` on every front vhost and never proxied to a backend. They are 503 for a disabled or suspended vhost (`RedirectMatch 503 ^/(?!\.paddock-errors/)` replaces the proxy) and for a backend that refuses connections, 502 for one that answers badly or too slowly, and 504. A site's own error responses pass through unchanged. The pages name no product and load nothing from elsewhere.

Unknown names: Apache answers a name no vhost serves, or a request by IP address, with the first virtual host for that address and port, which would be the panel's port 80 redirect or the first tenant's site. `/etc/httpd/conf.d/paddock-00-default.conf` loads first and answers both ports with a 404 page instead, on 443 with mod_ssl's self-signed `localhost` certificate, so browsers warn before they show it.

Panel hostname on port 80:

```apache
<VirtualHost *:80>
    ServerName panel.example.com
    ProxyPass /.well-known/acme-challenge/ "unix:/run/paddock/acme/acme.sock|http://panel/.well-known/acme-challenge/"
    RedirectMatch 301 ^/(?!\.well-known/acme-challenge/)(.*)$ https://panel.example.com:8443/$1
</VirtualHost>
```

### 7.5 Jails and SSH

Mount unit for the SFTP jail, `srv-jail-v00012-shop.example.com.mount` (name from `systemd-escape --path`). The vhost's files appear in a directory named after its primary domain, which never changes, so an SFTP user sees which site they are in:

```ini
[Mount]
What=/srv/www/v00012
Where=/srv/jail/v00012/shop.example.com
Type=none
Options=bind

[Install]
WantedBy=multi-user.target
```

Access accounts are SFTP only: sshd runs `internal-sftp` for them and nothing else, so the jail holds only the domain's directory, and a session starts at the jail root, where that directory is the one entry. SCP clients work too, since OpenSSH 9 and later carry `scp` transfers over the SFTP protocol; the legacy SCP protocol needs a shell and fails. There is no shell or FTP access.

Disabling an owner locks their access accounts by adding them to group `paddock-locked`, which sshd refuses with `DenyGroups` for every login method. A locked password (`usermod -L`) would not do: with `UsePAM yes`, EL9's default, sshd checks it only for password logins, so keys would still work. The password hash and keys stay in place, so enabling the owner restores the accounts as they were. Locking also ends open sessions, which OpenSSH 9.8 and later run as `sshd-session` processes.

`/etc/ssh/sshd_config.d/50-paddock.conf`:

```
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
DenyGroups paddock-locked

Match Group paddock-sftp
    ChrootDirectory /srv/jail/%u
    ForceCommand internal-sftp -d /
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:3306
    X11Forwarding no
    AllowAgentForwarding no
```

For every vhost user: `systemctl mask user@<uid>.service`, and a `user-<uid>.slice.d/limits.conf` drop-in matching the owner's limits.

### 7.6 Firewall and kernel

`/etc/paddock/nftables.conf`, which the agent writes at each reconcile (so at its first start after an upgrade too), checks with `nft -c -f`, and loads with `systemctl reload-or-restart paddock-nft.service` (oneshot, `After=firewalld.service`, skipped until the file exists), putting the previous file back if either step fails. Sites and owner accounts send mail only through the gateway's socket, so their connections to port 25 are refused, and logged with the UID that tried at most six times a minute. Sites whose outside mail an admin blocked (here vhosts 6 and 22) are refused 465 and 587 the same way. The connections sites open to outside mail services on 465 and 587 are counted per UID and port in the set `mail_out`; loading the rules resets it:

```
# Written by the Paddock agent; edits here are overwritten.
# Declaring and deleting the table first makes nft -f replace it in one transaction: the old
# rules stay in force until the new ones are in place, and a file that fails to load changes nothing.
table inet paddock
delete table inet paddock

table inet paddock {
    set mail_out {
        typeof meta skuid . tcp dport
        size 65535
        flags dynamic
        counter
    }
    chain mail_refused {
        limit rate 6/minute burst 10 packets log prefix "paddock-smtp-blocked: " flags skuid
        counter reject with tcp reset
    }
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 127.64.0.0/16 tcp dport 81 meta skuid != "apache" reject
        ip daddr 127.0.0.1 tcp dport 81 meta skuid != "root" reject
        meta skuid { 1000000001-1000065535, 1000100001-1000199999 } tcp dport 25 jump mail_refused
        meta skuid { 1000000006, 1000000022 } tcp dport { 465, 587 } jump mail_refused
        # Counts each connection once, when it is answered; the mark tells it is counted.
        meta skuid 1000000001-1000065535 tcp dport { 465, 587 } ct state established ct mark and 0x40000000 == 0 ct mark set ct mark or 0x40000000 add @mail_out { meta skuid . tcp dport }
    }
}
```

`/etc/sysctl.d/90-paddock.conf`:

```
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
user.max_user_namespaces = 0
```

### 7.7 Isolation guarantees

A process or login of vhost A must not read, write, list, signal, or connect to anything belonging to vhost B. Phase 0 (T0.12) and the integration suite (T1.27) try every row.

| Attempt from vhost A against vhost B | Blocked by |
| --- | --- |
| Read B's files | `0700` trees owned by B; B's tree absent from A's mount namespace |
| Make a shared web server read B's files (symlink, alias, rewrite) | no shared reader: A's backend runs as A; the front Apache reads no tenant files |
| Run code as B through B's PHP socket | socket `0600` owned by B, path hidden from A |
| Connect to B's backend on loopback | nftables: only the `apache` UID may connect to `127.64.0.0/16` port 81 |
| Squat B's backend address while it restarts | port 81 is below 1024; only units with `CAP_NET_BIND_SERVICE` can bind it |
| List or inspect B's processes | `ProtectProc=invisible`, `ProcSubset=pid`; cross-UID ptrace denied |
| Read B's temp files, shared memory, IPC | `PrivateTmp`, `PrivateDevices`, `PrivateIPC` |
| Read B's databases | MariaDB grants per vhost user; `unix_socket` checks the caller's UID |
| See B through SFTP | chroot jail containing only A's tree; `internal-sftp` runs no commands |
| Starve B of CPU, memory, disk | owner slices, user slices, XFS project quotas |
| Gain privileges | `NoNewPrivileges`, `RestrictSUIDSGID`; `RestrictNamespaces` and `user.max_user_namespaces = 0` each block user namespaces; access accounts run no commands, so no setuid binary is reachable over SSH |

Known limits: a kernel exploit crosses every boundary; SELinux confines Apache and PHP as a whole but labels all tenants alike.

## 8. Vhost lifecycle

**Create:** allocate N; `useradd -u UID -U -M -d /srv/www/vNNNNN -s /sbin/nologin vNNNNN`; create directories; set XFS project and limit; `restorecon`; render backend, FPM, front, drop-ins, slice; create jail and mount unit; `systemctl daemon-reload`; start FPM, then backend; `apachectl configtest` and graceful reload of the front; create primary DB user. Roll back every step on failure.

**Domains:** a domain serves one vhost only, and never the panel's hostname or phpMyAdmin's. The panel's hostname is refused on create, alias changes and import, since browsers send a host's cookies to every port of it, so a vhost there would be sent the panel's session cookies; the agent reads it from `PADDOCK_HOSTNAME` in `/etc/paddock/web.env`, which only root writes, not from the web process.

**PHP switch:** each PHP version listens on its own socket (`/run/paddock/fpm/vNNNNN/phpNN.sock`), because php-fpm refuses to bind a socket another master still listens on. Render the FPM config for the new version, start `paddock-phpNEW-fpm@vNNNNN` and wait for its socket, render the backend config for the new socket, check it with `httpd -t` and reload the backend gracefully so in-flight requests finish on the old master, then stop and disable the old unit and record the version. Until the old unit stops, a failure rolls back to the old config with the old master still serving.

**Delete:** stop and disable units, unmount and remove the jail, remove front config and reload, drop databases and DB users, archive the tree to `/var/lib/paddock/agent/archive/` for 7 days, remove the Linux user, release the XFS project. N is never reused.

**Suspend:** stop units and make the front vhost return 503.

## 9. MariaDB

- Socket `/var/lib/mysql/mysql.sock`, `bind-address=127.0.0.1`, port 3306 closed in firewalld. An admin can add IPv4 listen addresses on the database server page, each open in firewalld's default zone to its own source networks only; `paddock.listen.cnf` then sets `bind-address`, and MariaDB reads it after `paddock.cnf`, so without it 127.0.0.1 applies.
- `event_scheduler=DISABLED`: events run inside the server, outside every vhost's sandbox and limits, so none can exist; exports leave out `--events`.
- The agent connects as `root@localhost` via `unix_socket`; the installer verifies this in `mysql.global_priv`.
- Primary DB user: `CREATE USER 'v00012'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD('<random>')`.
- Grants: `GRANT ALL ON \`v00012\_app\`.* TO 'v00012'@'localhost'`. Escape `_` and `%` in database names in grants. Reject database names whose escaped form exceeds 64 characters.
- `MAX_USER_CONNECTIONS` per user from limits.
- Quota: database sizes count toward the owner's disk; at 90 % notify, at 100 % revoke `INSERT`, `UPDATE`, `CREATE`, keep `SELECT`, `DELETE`.
- Backups: `mariadb-dump --single-transaction` per database, run as the vhost user, next to the vhost's files (§17.5).

## 10. TLS

- **Vhosts:** `mod_md` in the front Apache. It stages a new or renewed certificate until the front reloads; the agent reads `md-status` every minute, and for each finished renewal runs `apachectl configtest` and a graceful reload once and tells the owner. The panel shows a staged certificate as issued and activating. (`MDNotifyCmd` cannot do this: mod_md runs it as `apache`, whom the agent does not accept.) The agent reads `md-status` for expiry notifications from a front listener on `127.0.0.1:81`, which the §7.6 rule keeps to root: the page lists every managed domain, so tenants must not read it.
- **Panel:** at install, a self-signed ECDSA P-256 certificate for the hostname and server IP; the SHA-256 fingerprint is printed. The web process then obtains a Let's Encrypt certificate with `golang.org/x/crypto/acme` using HTTP-01 only, served through `/run/paddock/acme/acme.sock`, which the front Apache reaches through the `paddock` SELinux module (`deploy/selinux/paddock.cil`). `GetCertificate` returns the Let's Encrypt certificate for SNI matches and the self-signed one otherwise. HSTS once a trusted certificate is active.

## 11. Panel

### 11.1 Roles

| Permission | Admin | Owner |
| --- | --- | --- |
| Manage owners and limits | yes | no |
| Install or remove PHP versions | yes | no |
| Server settings, reconcile | yes | no |
| Impersonate an owner | yes | no |
| Suspend or resume vhosts | yes | no |
| Create, update, delete own vhosts | yes | yes, within limits |
| Switch PHP version of own vhosts | yes | yes, installed versions only |
| Databases, DB users, access accounts, keys | yes | yes, own vhosts |
| Upload certificates | yes | yes, own vhosts |
| phpMyAdmin sign-on | yes | yes, own databases |
| API tokens | yes | yes, scoped to own rights |

An owner may have several users: the primary user, with the owner's full rights, and collaborators. Admins add them from the owner page (a generated password is shown once; Request reset makes the user choose their own at first sign-in), and can disable, enable or remove one without touching the others. Each owner has one primary user, the first created, marked in `web.db` (`users.is_primary`, at most one per owner). Admins manage the primary user like any other, except that it is never removed on its own: an admin makes another user primary first, or deletes the owner, so an owner always has a primary user. The page header names the signed-in account as admin, owner (the primary user) or collaborator. A user disabled by an admin stays disabled when the owner is enabled again, and a user added to a disabled owner starts disabled with it. Every user but the primary one is a collaborator, who reaches only the vhosts granted to them, by an admin on the owner page (T3.2) or by the primary user on the Team page, where the primary user also invites, disables, enables and removes collaborators (T2.6a).

### 11.2 Authentication

- Local accounts: Argon2id (64 MiB, 3 iterations, parallelism 1, 16-byte salt, 32-byte key; parameters stored with the hash, rehash on login when they change). Minimum 12 characters, checked against an embedded list of common passwords. Unknown usernames still run one hash.
- TOTP: RFC 6238, SHA-1, 6 digits, 30 s, ±1 step, used codes rejected. Owners' secrets live in `web.db`; admins' secrets live only in `state.db` and the web process checks an admin's code through `admin.totp.verify`. Mandatory for admin operations, which the agent gates; asked at admin login unless root turns that off per admin (`paddock admin login-totp-off`). Optional for owners (admins can require it per owner, from the owner page or with Require MFA on the New owner form; a user added to an owner whose users all require it requires it too). A user whose MFA is required and not yet set up signs in to the Security page and reaches no other page until an authenticator is set up. Ten single-use recovery codes for owners, stored hashed; admin recovery is `paddock admin totp-reset` as root.
- OIDC (phase 2): authorization code with PKCE (S256), `state`, `nonce`; verify signature via JWKS, `iss`, `aud`, `exp`; link by `iss` + `sub`; optional `hd` check for Google.
- GitHub (phase 2): OAuth2 with PKCE and `state`; identity = numeric `id` from `GET /user`; verified emails from `GET /user/emails`; access token discarded.
- Linking only from the profile page or through an invitation; never by matching email alone.

### 11.3 Sessions and requests

- Session token: 32 random bytes, stored as SHA-256 in `web.db`. Cookie `__Host-pd_session`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`.
- Owners and admins: 30 min idle, 12 h absolute, the NIST SP 800-63B (rev. 3) reauthentication limits for AAL2; an admin change also needs the admin window or a fresh code at the agent. Rotate the token on login and privilege change.
- State-changing requests: `Origin` must equal the panel origin, plus a per-session CSRF token (form field or `X-CSRF-Token` header).
- Rate limiting per IP (an IPv6 address counts as its /64, which one client usually holds) and per account with exponential backoff (1 s doubling to 15 min). A check of a password or code holds its IP and account until it ends, so concurrent attempts from one address or for one account wait rather than all reaching the check. A right password with a second factor still to come clears neither, so knowing the password does not reset the wait between code guesses.
- A user may run at most 4 downloads at once. Each write moves the connection's write deadline a minute ahead, so a download whose client stops reading ends after a minute and closes the agent's file, however long a moving one takes.
- Changes to an owner's users that live only in `web.db` (the MFA requirement, usernames, passwords) need the open admin window, as changes to the owner's sites do in the agent.
- An owner user who has lost both their authenticator and their recovery codes cannot remove MFA themselves. An admin resets it from the owner page through `owner.user.mfa.reset`, which audits it; the panel then removes the secret and recovery codes and ends the user's sessions. If MFA is required of them, they set up a new authenticator at their next sign-in.
- Each failed sign-in, by password or second factor, logs `sign-in failed` with the client address (nothing else) to the journal; the `paddock-panel` fail2ban jail blocks an address from :8443 for an hour after 10 in 10 minutes. The filter is `/etc/fail2ban/filter.d/paddock.conf`, installed by bootstrap.
- At most two Argon2id checks run at once in the panel, so a flood of sign-ins peaks near 260 MiB; `paddock-web.service` caps the panel at `MemoryMax=768M`, so it is the panel that restarts if that is ever reached. A stored hash asking for more than 4 times the current memory or time, more than 4 threads, or a salt or key over 64 bytes is refused as malformed rather than run, so a tampered `web.db` cannot make each sign-in allocate gigabytes.
- The panel reads a request's body within 30 s and then lifts the deadline, so a client sending slowly cannot hold a connection, while downloads and streams run on; the plain-HTTP redirect on :8080 closes idle connections after 30 s. A `next` path with a control character is refused, since browsers drop tabs from a URL and would turn `/\t/host` into `//host`.
- A message the panel shows from a link (`?flash=`, `?error=`) carries an HMAC of its kind and text under a per-process key; a page shows only messages whose signature checks, so a crafted link cannot put its own words on the panel.
- A notification stream does not count as activity, since the browser reconnects it by itself. It checks every 25 s that its session would still pass, as the same user acting as the same owner, ends after 30 minutes so the reconnect passes the router's checks again, and one user may hold at most 8 at once.
- Step-up (re-enter password or TOTP if the last check is older than 5 min): password, email, MFA changes, SSH keys, access accounts, deletions, API tokens. A TOTP code serves for users with an authenticator, admins included; the confirm page then repeats the interrupted request, with every field but passwords and the CSRF token carried through it. A form that holds a password or code (password changes and resets, TOTP confirmation, an SFTP account with a password) is not repeated: the page returns to it, to be submitted again.
- Headers: `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex, nofollow, noarchive`.
- Crawlers: `/robots.txt` (`Disallow: /` for every agent) and `/llms.txt` (says the panel is private, with nothing to crawl, index or train on) answer without a session. Both only ask; they stop no one who ignores them.

### 11.4 UI

Server-rendered `html/template` pages with htmx for partial updates. Every route registers a permission; templates render actions with `{{if .Can "perm"}}`. Resources load through owner-scoped queries, so foreign IDs return 404. Notifications stream over Server-Sent Events.

Pages: login, TOTP, dashboard, vhost list, vhost detail in tabs (overview with domains, certificate and delete; PHP with cron jobs; databases with DB users; files with SFTP access; mail; backups; logs), notifications, profile and security, API tokens; admin: owners, limits, PHP versions, server status, database server (§18), backups (§17), audit log.

### 11.5 Notifications

Stored in `web.db`, delivered over SSE; optional SMTP relay and webhook forwarding. Triggers: certificate failure or expiry within 14 days, quota at 90 %, a server disk at 90 %, failed apply, new SSH key, login from a new IP, PHP version nearing end of life, pending PHP updates (admins), new phpMyAdmin release.

## 12. phpMyAdmin (phase 2)

**Site.** Off until an admin enables it on the phpMyAdmin page, at a hostname of its own (default `db.<panel hostname>`), never a vhost domain. It runs as system user `paddock-pma` with the backend Apache and FPM unit templates of §7 (instance `paddock-pma`), a sandbox drop-in that hides `/var/lib/paddock` except `/var/lib/paddock/phpmyadmin`, read-only apart from `tmp`, `sessions` and `logs`, and a front vhost whose certificate comes from mod_md. The backend listens on `127.64.0.0`, the address of vhost number 0, so the loopback rule covers it. It runs on the newest installed, unretired PHP version the release supports; the phpMyAdmin page shows that range and warns when no installed version is in it.

**Releases.** The agent reads `https://www.phpmyadmin.net/home_page/version.json`, downloads `phpMyAdmin-<version>-all-languages.tar.gz` and its `.asc` from `files.phpmyadmin.net`, verifies the signature with `gpgv` against `/usr/share/paddock/phpmyadmin.keyring` from the RPM, and unpacks it with the §8 archive checks into `/var/lib/paddock/phpmyadmin/releases/<version>/`, without `setup/`. A `current` link names the running release and moves in one rename. Only major version 5 installs; a newer major needs a Paddock release. Once a release is installed the agent checks the index daily and notifies admins of a newer one once; updates install only when an admin asks, keep the replaced release for one rollback, and remove older ones. A host whose admins never check for or enable phpMyAdmin never contacts phpmyadmin.net.

**Config.** `/etc/paddock/phpmyadmin/config.inc.php`, which each release's own `config.inc.php` includes: `auth_type = signon`, `AllowRoot = false`, `AllowNoPassword = false`, no version check or error reports, and a cookie secret in `/var/lib/paddock/phpmyadmin/secret` (`root:paddock-pma`, `0640`).

**Sign-on.** An owner clicks Open phpMyAdmin in a vhost's Databases section. The agent creates a MariaDB account `pma_<12 hex>` with full privileges on that vhost's databases only (the escaped `v00012\_%` grant pattern), the owner's `max_user_connections`, writes revoked while the owner is over the disk limit, and a 2 h expiry; at most 10 per vhost. The panel keeps the account under a single-use, 30 s token in memory and returns a page that posts the token to `https://<site>/paddock-signon.php`. That script redeems it over `/run/paddock/pma/signon.sock`, whose directory only group `paddock-pma` may enter and whose server answers only peers with paddock-pma's UID, and fills phpMyAdmin's sign-on session. The password never reaches the browser. Every 5 minutes the agent drops expired accounts and ends their connections; suspending or deleting a vhost drops its accounts, and disabling the site drops them all.

**Sign-on origin.** The sign-on script redeems a token only from a request whose `Origin` is https on the panel's hostname, so a page elsewhere cannot post a token of its choosing and sign a visitor in to an account the attacker controls. The panel serves the hand-off page with `Referrer-Policy: strict-origin`, since under its usual `same-origin` policy browsers send `Origin: null` on a post to another host.

## 13. Data model

**state.db (agent, root only):** `owners`, `limits`, `vhosts` (n, id, owner_id, uid, php_version, status), `domains`, `databases`, `db_users`, `access_accounts`, `ssh_keys`, `certs`, `php_versions`, `admins` (user_id, username, totp_secret, last_used_step, window_until), `jobs`, `audit` (time, actor, op, args without secrets, result), and from §17 `backup_plans` (name, items, schedule, keep, contents), `backups` (item, plan, time, path, size, result) and the backup location and free-space floor among the server settings.

**web.db (web, user paddock):** `users` (id, username, role, owner_id, password_hash, totp_secret for owners only, disabled), `recovery_codes`, `identities` (user_id, issuer, subject), `sessions` (token_hash, user_id, created, last_seen, ip, user_agent, mfa_at), `api_tokens`, `invitations`, `notifications`, `login_events`.

Both use numbered SQL migrations embedded in the binary and applied at start.

## 14. Packaging and installation

Paddock ships as an RPM from a dnf repository hosted on the project's GitHub Pages. Packages are unsigned for now; signing is task T2.9 and must be done before production use. A short bootstrap script prepares repositories, installs the RPM, and configures the host; `paddock setup`, compiled into the binary, creates Paddock's databases and first admin. Upgrades are `dnf upgrade paddock`.

### 14.1 Build and publish (GitHub only)

Everything is hosted in the GitHub repository `github.com/<owner>/paddock`: source, releases, and the dnf repository. No other server is needed. The repository must be public so dnf and the bootstrap can fetch without credentials.

- **Trigger:** pushing a tag `vX.Y.Z` runs `.github/workflows/release.yaml`.
- **Build:** the workflow runs in the `almalinux:9` container image (containers at build time only; servers never run them). It builds `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" ./cmd/paddock` for `x86_64` and `aarch64`; templates, migrations, and web assets are embedded, so the binary is the only artifact. `rpmbuild` turns it into RPMs using `packaging/paddock.spec`.
- **Signing:** none for now (see T2.9). Integrity rests on HTTPS from GitHub and on `SHA256SUMS`.
- **GitHub Release:** attaches the RPMs, `bootstrap.sh`, and `SHA256SUMS`.
- **dnf repository on GitHub Pages:** the site also carries a landing page with install instructions. The workflow downloads the RPMs of the last `KEEP_RELEASES` releases (33, set at the top of `pages.yaml`), runs `createrepo_c`, writes an `index.html` listing each architecture's RPMs (`scripts/repo-index.sh`, since Pages serves no directory listings), and deploys the result with `actions/deploy-pages`. Only releases deploy it, plus manual runs: Pages keeps the first deployment of a commit, so a deployment on a push to `main` would hide the release that later tags the same commit. Landing page changes go live with the next release. Pages sites are limited to 1 GB, which is why only 33 releases (about 12 MB each for both architectures, some 400 MB in all) stay in the repository; older RPMs remain on the Releases page.
- **Resulting URLs:**
    - Repository: `https://<owner>.github.io/paddock/el$releasever/$basearch/` (the workflow publishes `el9/` and, once supported, `el10/`)
    - Release assets: `https://github.com/<owner>/paddock/releases/download/vX.Y.Z/<file>`
- **What unsigned means:** anyone who gains write access to the GitHub repository or its Actions can publish an RPM that servers install as root on their next `dnf upgrade paddock`. Acceptable for development and test VMs; not for production.

### 14.2 RPM contents

| Path | Purpose |
| --- | --- |
| `/usr/bin/paddock` | the binary |
| `/usr/lib/systemd/system/paddock-agent.service`, `paddock-web.service`, `paddock-nft.service` | Paddock services |
| `/usr/lib/systemd/system/paddock-httpd@.service` | backend Apache template |
| `/usr/lib/sysusers.d/paddock.conf` | user `paddock`, group `paddock-sftp` |
| `/usr/lib/tmpfiles.d/paddock.conf` | `/run/paddock`, `/run/paddock/acme` and `/run/paddock/fpm` |
| `/usr/share/selinux/packages/paddock.cil` | SELinux module, installed by `%post`: labels `/run/paddock/acme` and lets the front Apache connect to the challenge socket |
| `/usr/share/paddock/etc/` | default configs that `bootstrap.sh` installs into `/etc` at the same relative paths: sshd drop-in, sysctl, nftables, fail2ban jails and the panel filter, MariaDB, front Apache global config, panel port 80 vhost |
| `/var/lib/paddock/`, `agent/`, `web/` | state directories with the owners and modes from §6 (`%dir`) |

Per-version FPM unit templates (`paddock-phpNN-fpm@.service`) are written by the agent when a PHP version is installed, since the set of versions differs per server.

RPM dependencies: `httpd mod_ssl mod_md mariadb-server fail2ban nftables xfsprogs policycoreutils-python-utils openssh-server`, plus `policycoreutils` and `selinux-policy-targeted` for the scriptlets. Scriptlets use `%sysusers_create_compat`, `%systemd_post`, `%systemd_preun`, and `%systemd_postun_with_restart` for `paddock-agent` and `paddock-web`; `%post` loads the `paddock` SELinux module with `semodule`, and erasing the package removes it. The RPM never changes sshd, sysctl, firewall, or Apache settings itself; `bootstrap.sh` does that explicitly.

### 14.3 Bootstrap script

`bootstrap.sh` is a release asset, fetched for a specific version:

```
VER=v0.1.0
BASE=https://github.com/<owner>/paddock/releases/download/$VER
curl -fsSLO $BASE/bootstrap.sh
curl -fsSLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo bash bootstrap.sh --hostname panel.example.com --email ops@example.com --www-device /dev/vdb --format
```

Options: `--hostname` (required), `--www-device` (needed until `/srv/www` is mounted), `--format` (create XFS on an empty device), `--www-file` (keep `/srv/www` in an XFS image of the given size at `/var/lib/paddock/www.img`, loop-mounted, instead of on a device), `--email` (ACME contact, required: without it mod_md falls back to `ServerAdmin`, `root@localhost`, which Let's Encrypt refuses), `--admin` (first admin's username, default `admin`), `--rpm` (install a local Paddock RPM instead of the repository, for testing a build before it is released). Rerunning the script is safe; it changes nothing that is already in place.

1. Check OS (EL 9.4+), SELinux enforcing, root. Refuse subordinate ID ranges in `/etc/subuid` or `/etc/subgid` that overlap the vhost and owner account IDs 1000000001 to 1000199999, since their holder could map those UIDs in a user namespace if `user.max_user_namespaces` were ever raised, and refuse a `SUB_UID_MAX` or `SUB_GID_MAX` in `/etc/login.defs` at or above 1000000001, which would let `useradd` hand out such a range later. Vhost IDs lie above the default pool (`SUB_UID_MAX` 600100000), so neither happens on a stock system. If Apache is already installed, refuse to start while `apachectl configtest` fails, before anything on the host changes.
2. `dnf install epel-release`; install `remi-release-9` after checking its GPG key fingerprint against the value pinned in the script (EPEL and Remi packages stay signature-checked).
3. On EL 9 only: `dnf module enable mariadb:10.11` (EL 10 ships MariaDB 10.11 as a plain package).
4. Write `/etc/yum.repos.d/paddock.repo` with `baseurl=https://<owner>.github.io/paddock/el$releasever/$basearch/`, `gpgcheck=0`, `repo_gpgcheck=0`, and a comment pointing to T2.9.
5. `dnf install paddock`.
6. Check free ports: 80, 81 and 443 may be held only by `httpd` or `paddock`, 8080 and 8443 only by `paddock`.
7. Prepare `/srv/www` on the given XFS device with `prjquota` (format only if empty and confirmed with `--format`; never one holding a filesystem), or in the `--www-file` image (created once, never reformatted); create `/srv/www` (`0711`) and `/srv/jail` (`0755`); add the `semanage fcontext` rule and `restorecon`. Refuse a `/srv/www` holding anything but the `.paddock` marker and vhost directories.
8. Install `/usr/share/paddock/etc/` into `/etc`, keeping files that contain `# paddock: keep`; fill the panel hostname into `paddock-01-panel.conf`; write `MDContactEmail` to `/etc/httpd/conf.d/paddock-00-contact.conf`; write `/etc/paddock/web.env` (`PADDOCK_HOSTNAME`, `PADDOCK_ACME_EMAIL`); comment out `mod_status` in `00-base.conf`; load the sysctl settings.
9. Start MariaDB and verify `unix_socket` for root in `mysql.global_priv`.
10. Open firewalld ports 80, 443, 8080, 8443; enable `paddock-nft`, `fail2ban`, `httpd`, `mariadb`; reload Apache after `apachectl configtest` and sshd after `sshd -t`.
11. `paddock setup --admin NAME`.
12. Enable and start `paddock-agent` and `paddock-web`; print the panel URL and the panel certificate fingerprint that `paddock-web` logs at first start.

### 14.4 `paddock setup`

Runs as root, idempotent. It creates `state.db` and `web.db` (migrations included, `web.db` owned by `paddock`) and, on the first run only, the first admin: a random password in `web.db` and a TOTP secret in `state.db`. It prints the username, password, and TOTP URI once; later runs find an admin and print nothing secret. It changes nothing else: `bootstrap.sh` prepares the host, `paddock web` creates its self-signed certificate at first start, and the admin installs PHP versions from the panel.

### 14.5 Upgrade and removal

- `dnf upgrade paddock` replaces the binary; `%systemd_postun_with_restart` restarts agent and web; migrations run at start; the agent re-renders changed templates on its next reconcile.
- `dnf remove paddock` stops and removes Paddock's services but leaves vhosts, data, and `/var/lib/paddock` in place. `paddock teardown --yes` (run before removal) deletes all vhosts and Paddock's host configuration.

### 14.6 Test VM

Use a disposable AlmaLinux 9.4+ VM with a second disk for `/srv/www`, for example the `almalinux/9` Vagrant box or the AlmaLinux generic cloud image with cloud-init. Snapshot it right after first boot so every test run starts clean.

## 15. Defaults for open decisions

Use these until told otherwise; each is a setting, not a code path.

- **Access accounts:** SFTP only, which SCP clients also use; no shell or FTP access.
- **PHP:** the admin installs versions from the panel after the first login (8.3 and 8.4 suggested); new vhosts default to 8.3.
- **Admin IP allowlist:** off by default, configurable in server settings; when set, admin logins from other addresses are refused by the web process.
- **Backups (phase 2):** no plan until an admin adds one (a nightly plan at 03:00 keeping 7 is the suggested start), in `/var/backups/paddock/` with a 15 % free-space floor (§17); off-host targets come later.
- **Panel hostname:** given to `bootstrap.sh --hostname`; for the test VM use any name that resolves to it.
- **Repository owner:** `<owner>` stays a placeholder until set.

## 16. AlmaLinux 10 readiness (not in scope before phase 3)

Paddock targets EL 9 first but must not block a later move to EL 10. Rules that keep that path open:

- **Platform layer:** all OS-specific choices (package names, module commands, repository URLs, Remi release package) live in `internal/platform`, keyed on the major version from `/etc/os-release`. No other package hard-codes `el9`.
- **MariaDB:** EL 10 drops dnf modules and ships MariaDB 10.11 as the default `mariadb-server` package, the same version Paddock uses on EL 9, so database files carry over unchanged.
- **PHP:** Remi publishes the same `phpNN` collections for EL 10 under the same `/opt/remi/phpNN` paths, so units and configs stay identical.
- **CPU:** AlmaLinux 10 defaults to x86-64-v3 and offers an x86_64_v2 variant for older CPUs; `bootstrap.sh` and the upgrade check report which one applies.
- **Packages:** the same static binary goes into an el9 and an el10 RPM; the repository path uses `$releasever`.

### 16.1 Upgrade paths

**Preferred: new server and migration.** Install a fresh AlmaLinux 10 server with Paddock, then move vhosts with `paddock export` and `paddock import` (files, databases, users, certificates, settings) followed by a final delta sync during a short freeze. Each vhost moves on its own with a rollback path, and the old server stays intact until the last vhost is gone. If the public IP cannot move with it, owners must update DNS.

**In place: ELevate.** AlmaLinux's ELevate tool (Leapp) upgrades 9 to 10 in place. Remi is not among ELevate's supported third-party repositories, so Paddock wraps the run:

1. `paddock os-upgrade prepare`: check CPU level and free space, back up `/var/lib/paddock`, and all databases, record each vhost's PHP version, stop all vhost units, remove Remi packages and `remi-release-9`, disable the Paddock repository.
2. `leapp preupgrade`, resolve inhibitors, `leapp upgrade`, reboot (all sites down for the duration).
3. `paddock os-upgrade finish`: install `remi-release-10` and the recorded PHP versions, re-enable the Paddock repository (now `el10`), `dnf upgrade paddock`, rerun `bootstrap.sh`, `paddock reconcile --all`, start vhosts, run the red-team checks.

The in-place path is only offered once phase 0 checks pass on EL 10 and the procedure has been rehearsed on a snapshot of a real server.

## 17. Backups, export and import (phase 2)

Backups keep earlier copies of each vhost and of Paddock's own data on the server, or on a disk mounted there, so a mistake or a broken site can be undone. Export and import move a vhost to another server. Both use one layout, so a backup can be exported and an export imported like a backup. Off-host targets (rsync, object storage) are a later task; until then a backup location on another disk or mount, or an export copied away, is the protection against losing the server.

### 17.1 Layout

A vhost backup is a folder; an export is the same layout packed into one `.tar.gz`.

```
manifest.json      format version, vhost number and ID, time, source host, Paddock version,
                   kind (full or delta), base archive of a delta, and each file's path, size,
                   mtime and mode
settings.json      domains, PHP version and settings, cron jobs, access accounts with their
                   password hashes and keys, databases, DB users with grants and password
                   hashes, certificate source and an uploaded chain and key
files/public/…     the vhost's public and private folders
files/private/…
db/<name>.sql.gz   one mariadb-dump per database
```

`logs/`, `tmp/`, `sessions/`, `dumps/` and `transfer/` are left out: they are scratch space or copies of what `db/` holds. A folder without `manifest.json` is incomplete and is never restored from; the manifest is written last. Panel users live in `web.db`, which the agent does not export per vhost; the server backup (§17.4) holds them.

### 17.2 Location and storage

- **Location:** a server setting, default `/var/backups/paddock/`, changed by an admin (TOTP) on the Backups page or with `paddock backup location`. The agent accepts a clean absolute path of plain folder names outside `/srv/www`, `/srv/jail`, `/var/lib/paddock`, `/etc`, `/run`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr`, `/tmp` and `/var/tmp`, with no symlinked component, that is empty or already holds a backup layout (vhost and `server` folders, and `exports`). It creates the directory `root:root 0700` and, before saving, writes a test file there and hard-links it; a mount without hard links is refused with that reason. Changing the location sends new backups to it; earlier ones stay where they are, listed until they age out.
- **Hard-linked folders:** each backup is a complete folder, `<location>/<vhost>/<YYYYMMDD-HHMMSS>/`. A file whose path, size, mtime and mode match the previous backup of the vhost is hard-linked to it rather than copied, so a backup costs only what changed since the last one, and deleting the oldest frees only data no newer backup links to. Files are stored uncompressed; database dumps are gzipped and never linked, since they change daily.
- **Space:** backups do not count against an owner's `disk_mb`. A backup does not start while the location's filesystem has less free than the floor (default 15 %, a server setting: `paddock backup location -floor PERCENT`, 0 to 90), and stops, removing its folder, when what it copies would take it below; either is recorded as `backup_failed` for the vhost's owner and the admins. Hard-linked files cost nothing against the floor.
- **Retention:** each plan keeps its last N backups of each item (§17.3), and backups made by hand keep their own last 7. The oldest is removed only after a new one completes, so the last good backup is never deleted.

### 17.3 Plans

An admin defines backup plans on the Backups page or with `paddock backup plan`:

| Field | Values |
| --- | --- |
| Name | free text |
| Items | all vhosts, the vhosts of chosen owners, or chosen vhosts; and optionally the server backup (§17.4) |
| Schedule | the cron job formats (T2.11): `every Nm`, `hourly at :MM`, `daily at HH:MM`, `weekly on Day at HH:MM` |
| Keep | the last N backups per item |
| Contents | files, databases, or both |

"All vhosts" and owner selections include vhosts created later. A vhost may be in several plans, for example nightly keeping 7 and weekly keeping 4; their backups share links. A fresh install has no plan, so nothing is backed up until an admin adds one; the suggested start is `paddock backup plan add nightly -schedule "daily at 03:00"` (all vhosts, keep 7, files and databases).

The agent checks plans every minute, in the server's time zone, and runs each due plan's vhosts one after another in a single loop, so no two backups overlap; the helper and dumps run at nice 10 and idle IO. A plan runs once for its latest due time, however many passed while the agent was down, and a new plan waits for its next due time. A vhost being backed up carries the busy mark of database imports and exports. Admins can back up any item at once ("Back up now", `paddock backup run`). Owners do not create plans; the vhost page shows which plans cover the vhost.

### 17.4 Server backup

The server backup holds what `paddock reconcile --all` cannot rebuild, in `<location>/server/<YYYYMMDD-HHMMSS>/`:

| Item | Source |
| --- | --- |
| `state.db` | `/var/lib/paddock/agent/`, copied with SQLite's `VACUUM INTO` while in use |
| `web.db` | `/var/lib/paddock/web/`, the same way |
| Web settings | `/etc/paddock/web.env` |
| Panel certificate cache | `/var/lib/paddock/web/acme/` |
| mod_md store | the front Apache's ACME account key and certificates, in `/etc/httpd/md` or `/var/lib/httpd/md`, whichever exist |
| Uploaded certificates | `/etc/pki/paddock/` |
| Access account passwords | the `/etc/shadow` entries of `paddock-sftp` members |
| DB users' passwords | the hashes in MariaDB's `mysql.global_priv` of the vhosts' DB users; `pma_` users are temporary and left out |
| phpMyAdmin secret | `/var/lib/paddock/phpmyadmin/secret` |

Every path in it is recorded in `server.json` with its owner, group and mode, by name, so a restore sets them right where IDs differ. It contains admin TOTP secrets, which invariant 5 keeps out of the web process, so the panel shows server backups' status and size but never offers them for download. They are copied off the server as root.

### 17.5 Running a vhost backup

1. The agent runs `paddock transfer` as the vhost's user, in its sandbox and owner slice, which streams a tar of `public` and `private` to stdout. Tenant files are only ever read as the tenant.
2. The agent writes the stream into the new folder with the checks of `files.extract` (T2.12): an `os.Root`, no link followed, modes `0644` or `0755` without setuid, the entry and size limits. Unchanged files become hard links to the previous backup.
3. `mariadb-dump --single-transaction --quick --routines --triggers` runs as the vhost user for each database, as `db.export` does, and the agent gzips its output into `db/`.
4. The agent writes `settings.json` from `state.db` and the account records of §17.4, then `manifest.json`.

### 17.6 Restore

- **Owners (panel, step-up):** restore `public`, `private` or both from a chosen backup, through the Replace path of `files.extract` (unpacked as the vhost user into a staging folder inside `public` or `private`, whose contents are then swapped, since the vhost's own folder is not its user's to write); restore one database from its dump, through `db.import` with Replace; copy a backup into `transfer/` as a `.tar.gz` to download it, which counts against the owner's disk limit while it is there. Restores refuse while the owner is over their disk limit.
- **Admins:** the same for any vhost, and restore to a new vhost, which is an import (§17.7) from a backup folder.
- **Server (CLI only):** `paddock backup restore-server -yes FOLDER` repairs this server from a server backup. It refuses a backup whose `server.json` names an unknown item, a path outside the folder, an owner this host lacks or a mode with special bits, and one whose `state.db` names an active or suspended vhost without a Linux user here, all before stopping anything. It then stops `paddock-web` and `paddock-agent`, moves each path it replaces aside with the suffix `.before-restore-<time>`, copies the backup's in with the owners and modes the backup recorded by name, and relabels them; a failure here puts every replaced path back and starts Paddock again. It starts the agent, puts back the SFTP and DB password hashes of the accounts the restored `state.db` knows (`backup.restore-accounts`), reconciles, reloads the front Apache and starts the web process. A web process cannot restore its own database, so this has no panel action. Rebuilding a new server, with each vhost's user, folders, XFS project, databases and DB users, is not part of it: that waits for import (§17.7).

### 17.7 Export and import

- `paddock export VHOST [--from BACKUP] [--out FILE] [--since BASE]` writes a full archive, by default into `<location>/exports/` from a backup made for it, or from an existing full backup with `-from`, or with `--since` a delta against an earlier archive: files whose size, mtime or mode differ, the paths that no longer exist, fresh database dumps and the current settings. Archives hold password hashes and any uploaded key, so they are written `root:root 0600` and nothing from them reaches a log.
- `paddock import FILE --owner NAME [--renumber]` creates the vhost under an existing owner. Database names and DB users carry the vhost ID, which applications keep in their configuration, so the vhost keeps its number; when the number is taken, import refuses unless `--renumber` is given, and then renames the vhost, its user, databases and DB users and lists what the application's configuration must change. `paddock import --delta FILE` applies a delta to the vhost that the base archive created.
- An archive is untrusted input. Every name, domain, path and version passes `internal/validate`; DB user passwords are accepted only as MariaDB's known hash formats and access account passwords only as `$6$` or `$y$` hashes, passed to `chpasswd -e` on stdin; identifiers go through the `internal/mariadb` helpers. Import refuses a domain that exists, a PHP version that is not installed, or an owner whose limits would be exceeded.
- An uploaded certificate moves with the vhost. An ACME vhost gets a new certificate once its DNS points at the new server; until then mod_md fails, and `cert_failed` is expected.
- **Moving a vhost:** export it while it runs and import it on the new server, where it can be tried with a hosts-file entry; suspend it on the old server; export a delta `--since` the first archive and import it with `--delta`; move DNS or the IP. Resuming the vhost on the old server rolls back. This is the migration of §16.1.

### 17.8 Command line

Every backup action the panel offers has a root CLI equivalent that calls the same agent operation, with the same checks, busy mark and audit entries; the agent accepts root without an admin TOTP code, as for `paddock admin`.

```
paddock backup location [-floor PERCENT] [PATH]
paddock backup plan list
paddock backup plan add NAME -schedule SCHEDULE [-keep N] [-owners A,B | -vhosts V1,V2] [-files=false] [-databases=false] [-disabled]
paddock backup plan edit NAME [the flags of add to change]
paddock backup plan remove NAME
paddock backup run VHOST | library-OWNER_ACCOUNT | server | -plan NAME
paddock backup list [VHOST | library-OWNER_ACCOUNT | server]
paddock backup restore VHOST BACKUP [--files public|private|all] [--db NAME]
paddock backup restore-server BACKUP
paddock export VHOST [--from BACKUP] [--out FILE] [--since BASE]
paddock import FILE --owner NAME [--renumber]
paddock import --delta FILE
```

`restore-server`, `export` and `import` are CLI only.

## 18. Database server page (phase 2)

Admins manage MariaDB from the panel instead of a root shell: its health, its load, its journal, a restart, `mariadb-upgrade`, and a short list of settings. The MariaDB tile on the status page links to the page at `/admin/database`. Every operation is an admin operation (a TOTP code or an open admin window) that root may also call, and the page never runs SQL that a form supplies.

### 18.1 What it shows

| Area | Contents | Source |
| --- | --- | --- |
| Server | version, uptime, whether `mariadb.service` is active, whether `mariadb-upgrade` is needed | `db.server.version`, `SHOW GLOBAL STATUS`, `systemctl is-active`, `mariadb-upgrade --check-if-upgrade-is-needed` |
| Storage | the vhost databases' size, free space on the filesystem of MariaDB's data directory | `information_schema`, `statfs` |
| Load | connections against `max_connections` and the most since start, threads running, queries per second, slow queries, aborted connections, InnoDB buffer pool size and hit rate | `SHOW GLOBAL STATUS`, `SHOW GLOBAL VARIABLES` |
| Vhosts | each vhost's database size and open connections, by owner | `information_schema`, `information_schema.PROCESSLIST` grouped by user |
| Log | the last 100 lines of MariaDB's error log (EL 9: `/var/log/mariadb/mariadb.log`, as the `mariadb-server` package's config sets `log-error`), read without following links, then the last 100 lines of `mariadb.service`'s journal when it holds any | the files themselves; `journalctl -u mariadb.service` |
| Fixed settings | `bind-address` (127.0.0.1 plus the listen addresses, flagged when MariaDB runs with another value) and `event_scheduler=DISABLED`, shown read-only: they keep MariaDB on the addresses an admin chose and keep events from running outside every vhost's sandbox (§9) | `SHOW GLOBAL VARIABLES` |
| Listen addresses | 127.0.0.1, always, and each extra address with its source networks; add an address; disable, enable or remove one from its row, or open its Edit to change its networks; each with step-up | `db.listen.get`, `db.listen.set` |

The vhost table shows counts and the longest running time only, never query text, which can hold a tenant's data.

### 18.2 Actions

- **Restart MariaDB:** `systemctl restart mariadb.service` as a job, behind a confirmation, since it drops every vhost's connections; like every admin action it needs a TOTP code or an open admin window. The audit log records it.
- **Run `mariadb-upgrade`:** offered only while the check says the system tables are older than the server; it runs as a job and the page checks again afterwards. Bootstrap already runs it at install (T1.26); the button covers a MariaDB update applied later with `dnf`.

### 18.3 Settings

A fixed list, each with a range the agent checks. All are dynamic in MariaDB 10.11, so the agent applies a change with `SET GLOBAL` (values as integers or `ON`/`OFF`, never text from the form) and writes the full list to `/etc/my.cnf.d/paddock-tuning.cnf` so it survives a restart; no restart is needed. The file is written to a temp file in the same directory and renamed, and a failed `SET GLOBAL` restores the previous file.

| Setting | Range | Default shown | Why |
| --- | --- | --- | --- |
| `innodb_buffer_pool_size` | 128 MB to 75 % of RAM, in 128 MB steps | MariaDB's 128 MB | the main performance setting; the page suggests a value from RAM |
| `max_connections` | 50 to 5000 | 151 | the page warns when one owner's DB users, each allowed the owner's `max_user_connections`, could together take every connection, since MariaDB then refuses everyone else |
| `max_allowed_packet` | 16 MB to 1 GB | 16 MB | large imports fail below the size of their biggest row or statement |
| `wait_timeout` | 60 s to 8 h | 8 h | closes connections PHP applications leave idle |
| `slow_query_log` | on, off | off | when on, `long_query_time` applies and the page shows the slow log |
| `long_query_time` | 0.1 s to 60 s | 10 s | the threshold for the slow log |

The chosen values live in `state.db` (`db_settings`), and reconcile rewrites the file from them. A setting with no saved value shows MariaDB's current one and is left out of the file; ticking MariaDB's default sets it back and drops it from the file. Save may restart MariaDB afterwards, for an admin who wants the server to start with the new file at once. Changing `bind-address`, `event_scheduler`, users, grants or replication is not offered, nor editing `my.cnf` as text.

### 18.4 Slow query log

When `slow_query_log` is on, MariaDB writes to `slow_query_log_file`, by default `/var/lib/mysql/<host>-slow.log`; the agent reads it only inside the data directory. The page shows its last 50 entries to admins only: queries hold tenants' data, so owners never see them, and the log is turned off by default. The agent truncates the log when it reaches 100 MB.

### 18.5 Command line

```
paddock db status
paddock db restart [-yes]
paddock db upgrade
paddock db settings
paddock db set [-restart] NAME VALUE|default
paddock db slowlog
```

These call the same agent operations as the page.

## 19. Owner account and library (phase 2)

An owner may have one SFTP account that reaches all of their vhosts and one library: a folder of PHP code, such as a framework or a Composer `vendor/` tree, that several of their vhosts include instead of each holding a copy. Per-vhost accounts stay, for handing one site to a developer.

### 19.1 Owner account

- **User:** `o<owner>`, such as `o00003` for owner 3, with UID and GID 1000100000 plus the owner number, above the vhost IDs and the subordinate ID pool. `bootstrap.sh` refuses subordinate ranges that overlap 1000100001 to 1000199999, as it does for vhost IDs (§14.3).
- **Login:** an SFTP-only user in `paddock-sftp`, so the existing sshd rule chroots it to `/srv/jail/o<owner>` (`root:root 0755`) and allows only `internal-sftp`. It takes a password and SSH keys, managed as a vhost's account is (`/etc/ssh/authorized_keys/o<owner>`, the password through `chpasswd` on stdin). It keeps working while one of its vhosts is suspended; removing the account ends access.
- **Contents:** one folder per vhost, named after its primary domain, holding the vhost's tree, and `lib/`, the library. A vhost's own account still sees only that vhost.
- **Panel:** the owner's SFTP page (`/sftp`, in the navigation for owners and admins acting as one) offers create, Change password, keys, the library and remove, as the vhost page does for a vhost's account, and lists the jail's folders. The admin owner page shows the same section, posting to `/admin/owners/<id>/sftp`. Root keeps `paddock owner-account create` and `remove`.

### 19.2 ID-mapped mounts

A vhost's files belong to its own user, and PHP must keep writing them, so the owner account cannot own them. Each vhost folder in the owner's jail is instead an ID-mapped mount of `/srv/www/v<n>`: through it, the vhost's files appear owned by `o<owner>`, and what the owner writes is stored as the vhost's user. Nothing in the vhost's tree changes owner, and no mode or ACL widens.

- **Kernel:** XFS supports ID-mapped mounts on every EL9 kernel (`FS_ALLOW_IDMAP`). EL9's util-linux 2.37.4 cannot create them (`X-mount.idmap` arrived in 2.39), so the agent calls `open_tree(OPEN_TREE_CLONE)`, `mount_setattr(MOUNT_ATTR_IDMAP)` and `move_mount` itself, through `golang.org/x/sys/unix`.
- **Map:** `mount_setattr` takes the map from a user namespace whose uid and gid map is `<vhost UID> <owner UID> 1`. The kernel refuses two map lines with the same target, so each vhost needs a namespace of its own. Go cannot `unshare(CLONE_NEWUSER)` in its multithreaded process, so `internal/system` starts `/usr/bin/cat` as a short-lived child with `CLONE_NEWUSER` and the maps, opens `/proc/<pid>/ns/user`, and closes the child's stdin so it exits.
- **Namespace window:** `user.max_user_namespaces = 0` refuses root too (`inc_ucount` has no capability check). Under its host lock the agent raises the limit to the number of live owner-jail mounts plus one, creates the namespace, and sets the limit back to 0 whatever happens; every agent start sets it to 0 as well, in case the agent stopped inside a window. The kernel frees a released namespace from a workqueue, so for a moment it still counts against the limit: the agent retries a refused window for a few seconds (seen on 9.9, `5.14.0-741`). Kernels from RHEL 9.6 (`5.14.0-570`) copy the map into the mount and free the namespace when the child exits; 9.4 and 9.5 keep one namespace per mount alive, which the count covers. While the limit is raised, every unit running tenant code still refuses namespaces through `RestrictNamespaces=yes` (§7), and setup's subordinate ID check stops `newuidmap` from mapping vhost or owner IDs.
- **When:** mounts do not survive a reboot, so the agent rebuilds every owner jail at start; it adds or removes a vhost's mount when the vhost is created, imported or deleted, and builds or tears down the jail with the account. Active and suspended vhosts are mounted; primary domains never change, so a mount keeps its name. Reconcile repairs missing mounts and removes stale ones.
- **Hidden from tenants:** tenant units already hide `/srv/jail` (`TemporaryFileSystem`), so mounts added there later stay out of their view.

### 19.3 Library

- **Folder:** `/srv/www/lib/o<owner>/`, owned by `o<owner>` (`0755`, below `/srv/www/lib`, `root:root 0711`) and mounted read-write at `lib/` in the owner's jail with a plain bind mount. It lives on `/srv/www` because only that file system has project quotas: its XFS project, 100000 plus the owner ID, above every vhost number, counts against the owner's `disk_mb`, and `/srv/www`'s file context already lets PHP read it. The owner creates and removes it on the SFTP page, once the owner account exists, since that account is its only writer. Vhosts see it at `/srv/lib/o<owner>/`, the path below. Archives for it go to `/srv/www/lib/o<owner>-transfer/` (`0700`, same XFS project), mounted at `lib-transfer/` in the jail and out of the vhosts' view; extracting them into the library and packing the library into one run `paddock transfer` as `o<owner>` in a sandbox that sees the library and that folder alone, as the Files section does for a vhost. Replace needs a folder inside the library, since the library itself is a mount point in that sandbox.
- **Opt-in per vhost:** the Library setting in the vhost page's PHP section, off by default and offered once the owner has a library. A vhost that uses the library gets it in its FPM pool's and cron jobs' sandbox, not the backend Apache's, which only serves files: `/srv/lib` joins the hidden paths, and `BindReadOnlyPaths=/srv/www/lib/o<owner>:/srv/lib/o<owner>` brings back this owner's library alone; `open_basedir` and the cron jobs' `-d open_basedir` gain `/srv/lib/o<owner>/`. The agent keeps an empty `/srv/lib` on the host as the tmpfs's mount point. Turning the setting on or off restarts the vhost's FPM pool through a reconcile, which puts the setting back if a step fails. Code includes it by path, such as `require '/srv/lib/o00003/vendor/autoload.php';`, or through `include_path`.
- **Read-only to vhosts:** no vhost process can write to the library, so one compromised site cannot plant code that the owner's other sites then run.
- **Changes:** a change in the library reaches every vhost that uses it at once; OPcache revalidates file timestamps, so no reload is needed. Sites that need different versions keep them in versioned subfolders.

### 19.4 Limits, backups and moves

- **Limits:** files the owner writes into a vhost folder belong to that vhost's user and XFS project, so they count as the vhost's. The library counts against the owner's `disk_mb`; the quota enforcement of T1.15 freezes it like a vhost. Neither needs a `max_vhosts` or `max_access_accounts` slot.
- **Backups:** the library belongs to its owner, so a plan that backs up files of all vhosts, or of the owners it names, also backs up each such owner's library; a plan of chosen vhosts does not. It is the item `library-o<owner>`, with its own hard-linked folders below `<location>/o<owner>/`, made like a vhost's: `paddock transfer tar` streams it as the owner account in the library's sandbox, so the account must exist, and the manifest names the library instead of a vhost (`backups.owner_id`, migration 19). By hand it is `paddock backup run library-o<owner>` or Back up on the Backups page, keeping the last 7. The SFTP page's Library section lists its finished backups with Restore and Download (step-up and a confirmation); `paddock backup restore library-o<owner> BACKUP` restores as root. A restore replaces the library's contents in place, since the folder itself is a mount point in the sandbox, is bound into the owner's jail and every reading vhost, and carries the owner's XFS project: the helper unpacks into a staging folder inside it, moves the old entries aside, moves the new ones up, and puts the old ones back if a move fails. Reading vhosts see the change at once. Download copies a backup into `lib-transfer/` as one `.tar.gz`.
- **Export and import:** a vhost's export records the owner account whose library it read (`reads_library` in `settings.json`) but not the library, which moves on its own: `paddock export --library OWNER [--from BACKUP]` packs a library backup, a new one by hand unless named, as `library-o<owner>-<backup>.tar.gz` with `{"library": "o<owner>", "owner": NAME}` as its settings. `paddock import FILE --owner NAME` tells the two apart by those settings and creates the library for that owner, who needs the SFTP account and no library yet, filling it as a restore does and removing it again if that fails. Import the library first: an imported vhost that read a library gets its Library setting back only once its owner here has one, and otherwise a note says to; either import notes when the library's path below `/srv/lib` changed with the owner.
- **Removal:** removing the library turns the setting off on every vhost that used it first, and asks for confirmation naming them. Its files are archived on the server as a deleted vhost's are, kept at least 7 days for an admin with root, and creating it again starts empty; the confirmation promises no copy beyond the library's backups. Removing the owner account leaves the library, and a new account gets it back at `lib/`; an owner with a library cannot be deleted.

### 19.5 Rejected alternatives

- **A shared group with ACLs:** PHP creates files with its own umask and owner, so the owner account would lose access to new files, or every vhost's files would have to be group-writable.
- **bindfs or another FUSE layer:** an extra package outside EL9, a userspace process on every file access, and a second permission model.
- **A separate library account:** covers the library only, and leaves owners with one login per vhost.

## 20. Redirect vhosts (phase 2)

A redirect vhost answers every request for its domains with a redirect to one URL and serves nothing: it has no PHP-FPM, backend Apache, databases or cron jobs, only its front config (§7.4), and no Linux user, files, SFTP account or backups unless its private space is on (below). The kind is chosen when the vhost is created and stays; deleting the vhost frees its domains for a site.

- **Target:** an absolute `https://` or `http://` URL to a host name, not an IP address, of at most 2048 bytes, stored in canonical form: lowercase ASCII host, non-ASCII characters percent-encoded. It may not name one of the vhost's own domains, which would loop. Characters that mean something in Apache's config (`$`, `\`, quotes, spaces, control characters) are refused, not escaped.
- **Status:** 301 (permanent, which browsers cache) or 302 (temporary), per vhost.
- **Path:** with Keep path, `old.example.com/blog/x` goes to `<target>blog/x` (`Redirect <code> / "<target>"`), and the target, which then has no query or fragment, always ends in `/`; otherwise every request goes to the target itself (`RedirectMatch <code> ^ "<target>"`).
- **Port 80:** the redirect to the target happens there already (`RedirectMatch` on every path but `/.well-known/acme-challenge/`, which mod_md answers), with `MDRequireHttps off` in the vhost's `<MDomain>` block. A first hop to HTTPS on the same name would add a round trip and no protection, since a plain-HTTP visitor's first response is unencrypted either way. The redirect on 443 sends `Strict-Transport-Security` with `Header always`: mod_md's own HSTS header reaches only pages Apache serves itself, not redirects or proxied responses.
- **Like a site:** certificates (ACME or uploaded), aliases, disable, suspend (503), reconcile and delete work as for a site; delete removes the front config and the uploaded certificate files.
- **Limits:** a redirect vhost takes a vhost number and counts against `max_vhosts`; it uses no disk unless its private space is on.
- **State:** `vhosts.kind` is `redirect`, with `redirect_url`, `redirect_code` and `redirect_keep_path`, and no `php_version`. Migration 18 rebuilds `vhosts` to make `php_version` nullable, with foreign keys off so the rows that reference vhosts stay, and checks the keys before it commits.
- **Refused:** every operation on a site's files, PHP, databases, accounts, logs, cron jobs and backups, except the SFTP account and backups of a redirect with its private space on; backup plans pass over redirect vhosts without it, and `paddock export` refuses one.
- **Private space (T2.15a):** the owner or an admin turns it on or off; collaborators cannot. On gives the redirect what holds and reaches files and nothing that serves them: its Linux user and group, `/srv/www/<vhost>/` holding only `private/` and `transfer/` (0700 each, `transfer/` for backup copies to download as on a site), its XFS project and disk limit, the user slice limits, the masked `user@` unit, and its SFTP jail and mount. The front config does not change. With it on the redirect takes an SFTP account, which counts against `max_access_accounts`; the owner's SFTP account shows its folder; its disk use counts against `disk_mb`; disabling the owner locks its account; account restore and reconcile cover it. Off removes the SFTP account, its keys and sessions, the jail and the user, and archives the folder on the server as deleting a site does (kept at least 7 days, reachable only by root); deleting the redirect does the same first. Off is refused while an import or export of the vhost runs. Backups hold `private/` alone and no databases: backup plans with files cover the redirect, as do a backup by hand, restore (of `private` only), download, and the backup summaries; a plan of databases alone passes over it. The helper that streams its files runs in the vhost's sandbox without the FPM socket directory a site has. State: `vhosts.storage`, migration 25.

## 21. Temporary names (phase 2)

A site can be served under a temporary name while its own domains still point elsewhere, for staging a move before DNS changes. The site's primary domain stays its identity: its SFTP folder, jail mounts and owner-account folder keep the primary's name throughout.

- **Domain:** an admin sets one temporary domain for the server on the Settings page (Server, Settings), a registered domain kept for this alone, such as `staging.example.net`, with a wildcard DNS record pointing at the server. A subdomain of a domain that real sites use would share its Let's Encrypt limit, its cookies and its reputation. It may not be or hold the panel's hostname, phpMyAdmin's hostname or any vhost domain, and it cannot change while a site uses it. State: `temp_domain`, migration 26.
- **Reserved:** no vhost, alias, redirect, import or phpMyAdmin hostname may be the temporary domain or a name below it, as for the panel's hostname.
- **On:** the owner or an admin (not a collaborator) ticks it for a site that uses Let's Encrypt. The agent gives the site a fresh name of ten random base32 characters under the temporary domain, unique across the server and never reused, and the front then serves that name alone: its own `<MDomain>`, HTTPS with HTTP redirected, and `X-Robots-Tag: noindex, nofollow, noarchive`. The site's own domains leave the front config and `<MDomain>`, so mod_md makes no attempts for names whose DNS points elsewhere; requests for them reach the catch-all vhost. State: `vhosts.temp_name`.
- **Off:** the front serves the site's domains again and mod_md requests their certificate, so their DNS must point here first; the temporary name is released.
- **While on:** certificate status, log and expiry warnings follow the temporary name; uploading a certificate is refused; aliases, suspension and reconcile keep the temporary name. Backups and exports do not carry it.
- **Known:** each temporary name's certificate is published in Certificate Transparency logs, so the name is public within minutes; a site mid-install there can be found by scanners that watch those logs. Let's Encrypt allows 50 new certificates per registered domain every 7 days (rate limits page, updated 2026-08-05), so the temporary domain allows 50 new temporary names a week. Sites on temporary names share cookies set for the temporary domain.

# Part 2: Tasks

Phase gates: phase 1 starts only when every phase 0 check passes; phase 2 starts only when a fresh install serves a PHP application through the panel; phase 3 starts after an external security review of agent and panel.

## 22. App vhosts (phase 2)

An app vhost runs one Linux program the customer uploads, behind the front Apache, instead of PHP. Only an admin creates one or changes what it runs, because the program runs with no language sandbox around it. It has a Linux user, a private folder, an SFTP account, certificates, aliases, a temporary name, limits and backups, and no web root, PHP, databases, cron jobs or `mail()`.

- **Settings:** the program's path in `private/`, which is also its working directory; a port from 1024 to 32767 that no other app or program on the server uses, and not 3306, 8080 or 8443; arguments; environment settings; and the addresses or networks that may visit it, empty for everyone. `PORT` and `HOME` are set for the program, and `LD_*` is refused.
- **Secrets:** environment values are kept in `state.db` and in `/etc/paddock/apps/<vhost>.env` (root, `0600`). The panel, the audit log and a vhost's own backups see only the names. A server backup copies `state.db` and so holds the values, as it holds the mail relay's password. The program can read its own environment, and so can an owner who uploads another program in its place.
- **Start:** `paddock-app-<vhost>.service` runs `paddock app run -port <port> -- <program>` as the vhost's user, in the §7.1 sandbox and the owner's slice, in the permissive SELinux domain `paddock_app_t`, with no capabilities. It restarts 10 seconds after a crash. A new app is not started until its first restart, since its program is uploaded after the vhost exists; from then on it starts at boot.
- **One port:** `paddock app run` confines itself before it becomes the program, so neither the program nor anything it starts can lift the limits. Landlock refuses to open any TCP port but its own, so no app takes the port of another that is down. A seccomp filter refuses MPTCP and SMC sockets, which newer kernels leave out of Landlock's TCP rules, and `io_uring`, which seccomp cannot see into. Without Landlock's network rules (ABI 4) the program does not start; AlmaLinux 9.9's kernel has ABI 6.
- **Reaching it:** the front proxies to `127.0.0.1:<port>`. The program may listen on every address, so nftables drops connections to app ports from other hosts and refuses those of every local user but `apache`. The ports get the SELinux type `paddock_app_port_t`, which the front Apache may connect to and web PHP may not open. Cron jobs may not listen at all (`SystemCallFilter=~listen`).
- **Visitors:** `Require ip` in the front limits who may visit, over HTTPS and plain HTTP. mod_md answers Let's Encrypt's checks before that rule applies.
- **Before a start:** `paddock app check` runs as the vhost's user in the sandbox. It names a program that is absent, built for another system, or needs libraries the server lacks, and makes an uploaded program executable.
- **Operations:** `vhost.create` with `app` and `vhost.app.set` (admin); `vhost.app.restart`, `vhost.app.log`, `vhost.app.log.follow.start` and `vhost.app.log.follow` (owners, and collaborators with a grant). Everything a site shares with an app, such as aliases, certificates, disabling, SFTP and deleting, has the same rules as for a site. A restart succeeds only once the program listens on its port. Changed settings that do not bring the program up are undone.
- **Outside mail servers:** port 25 is refused as for every vhost. The firewall holds an app to the per-vhost switch and to the server-wide one, which for sites' PHP is an SELinux boolean.
- **Weaker than web PHP:** `paddock_app_t` is permissive, so SELinux logs and refuses nothing, as for cron jobs in `unconfined_service_t`. An app may open connections to any host and port the firewall allows, which web PHP may not.
- **Backups:** the private folder, as for a redirect's private space, and the settings without the environment values.
- **Left out:** containers, several programs in one vhost, WebSockets, MariaDB, `mail()`, archive extraction, a per-app access log, `paddock export`.

## Phase 0: proof of concept on a VM

The phase 0 shell scripts are removed: their only recorded run is T2.14's `12-idmap.sh`, and the integration suite (T1.27) now tests most of these points on vhosts the panel makes. `docs/poc-results.md` keeps the design decisions, and git history the scripts. The suite does not cover: that units run in `httpd_t` (T0.3, T0.4), the loopback rule after `firewall-cmd --reload` (T0.6), the SFTP forwarding limits (T0.7), PHP sessions (T0.10), 500 idle vhosts (T0.11), and the owner account's ID-mapped mounts (T2.14).

- [ ] **T0.1 VM baseline.** `test/Vagrantfile` (box `almalinux/9`, second disk) for a reproducible test VM, with EPEL, Remi, httpd, mod_md, mariadb 10.11, php83 and php84 FPM, fail2ban and an XFS loop device mounted at `/srv/www` with `prjquota`.
    - Acceptance: setup is idempotent; `xfs_quota -x -c state /srv/www` shows project quota on.
- [ ] **T0.2 Sandbox visibility.** Two test vhost users with units using the drop-in from §7.1.
    - Acceptance: inside A's unit, `/srv/www` lists only A; B's FPM socket path does not exist; `/dev/shm` is private; `ps` shows only A's processes.
- [ ] **T0.3 Backend Apache as vhost user.** Unit and config from §7.1 and §7.2.
    - Acceptance: process runs as `v00001` in `httpd_t` (`ps -eZ`), binds `127.64.0.1:81`, serves a static file and a PHP file; module file names in §7.2 verified.
- [ ] **T0.4 Remi FPM label and switch.** FPM unit for 8.3, then switch to 8.4 per §8.
    - Acceptance: FPM runs in `httpd_t`, or a documented `semanage fcontext` equivalence fixes it; switch completes with no failed requests in a 1 req/s loop.
- [ ] **T0.5 MariaDB from the sandbox.** Primary DB user per §9.
    - Acceptance: PHP in A's unit connects passwordless via `unix_socket`; A cannot connect as B's user; escaped grant gives access to `v00001_app` and not `v00001xapp`.
- [ ] **T0.6 Loopback rule.** nftables file from §7.6.
    - Acceptance: A's PHP cannot connect to B's backend; the front `apache` user can; rule survives `firewall-cmd --reload`.
- [ ] **T0.7 SFTP jail.** Mount unit and sshd drop-in from §7.5.
    - Acceptance: SFTP login sees only `/site`; TCP forwarding to `127.0.0.1:3306` works; forwarding to any other target fails.
- **T0.8 Shell jail.** Dropped: access accounts are SFTP only, so there is no shell jail to test.
- [ ] **T0.9 Kernel settings.** sysctl file from §7.6.
    - Acceptance: with `user.max_user_namespaces = 0`, all units from T0.2 to T0.7 still start.
- [ ] **T0.10 PHP application.** A plain PHP application in vhost A behind the front proxy.
    - Acceptance: PHP writes and updates files in its own tree, owned by the vhost user; `open_basedir` stops writes outside it; sessions persist; PHP sees HTTPS behind the front proxy.
- [ ] **T0.11 Scale.** 500 idle vhosts.
    - Acceptance: record memory per idle vhost, boot time to all units active, and `systemctl daemon-reload` time in `docs/poc-results.md`.
- [ ] **T0.12 Red team.** Every attempt from §7.7 as vhost A against vhost B; now `TestRedTeam` (T1.27).
    - Acceptance: every attempt fails.

## Phase 1: core

- [x] **T1.1 Repository skeleton.** `go.mod` with only the allowed modules, `cmd/paddock` with subcommands `agent`, `web`, `setup`, `teardown`, `reconcile`, `admin`, `agent-notify` (stubs), `scripts/check.sh` running gofmt, vet, and tests, `README.md` (purpose, status, test-VM instructions), `.gitignore`. Ask the owner which license to add.
    - Acceptance: `go build ./cmd/paddock` succeeds; `scripts/check.sh` passes.
    - Done: the repository already carried the MPL-2.0 license. `scripts/check.sh` also runs golangci-lint and shellcheck when installed; `.github/workflows/ci.yaml` runs the same checks.
- [x] **T1.1a Platform layer.** `internal/platform` per §16: detect the EL major version and return package names, module commands, Remi release URL, and repository paths; EL 9 implemented, EL 10 stubbed with a clear error.
    - Acceptance: no package outside `internal/platform` contains `el9`, `el10`, or `dnf module` strings (enforced by a test).
- [x] **T1.2 Validators.** `internal/validate`: vhost ID, owner ID, domain names (IDNA to ASCII, no wildcards), DB and DB-user suffixes, PHP versions, SSH public keys (`ssh-ed25519`, `ecdsa-sha2-*`, `ssh-rsa` with at least 3072 bits), path containment helper that rejects symlinks.
    - Acceptance: table-driven tests including hostile inputs (`../`, NUL bytes, newline injection, uppercase, overlong names, shell metacharacters).
    - Done: `Domain` converts names with `golang.org/x/net/idna` (UTS #46 lookup profile, non-transitional), approved as an allowed module.
- [x] **T1.3 System runner.** `internal/system.Runner` interface with `Run(ctx, argv []string, opts)`; real implementation via `os/exec` with a clean environment; fake implementation that records calls and returns scripted results.
    - Acceptance: no package outside `internal/system` imports `os/exec` (enforced by a test that scans imports).
- [x] **T1.4 State store.** `internal/state` with embedded migrations for the tables in §13 and typed accessors.
    - Acceptance: migrations apply to an empty file and are idempotent; accessor tests run against a temp database.
    - Deferred: the schema covers every §13 table; accessors for `databases`, `db_users`, `access_accounts`, `ssh_keys`, and `certs` arrive with T1.12 to T1.14, which define how they are used. `go.mod` lists the indirect modules that `modernc.org/sqlite` and `golang.org/x/crypto` pull in; the direct requirements are only the allowed ones.
- [x] **T1.5 Renderer.** `internal/render` with templates for every file in §7; a `Root` field prefixes all output paths; atomic write helper (temp file, fsync, rename) and restore of the previous version.
    - Acceptance: golden-file tests match the reference outputs in §7 for vhost `v00012`; rendering rejects unvalidated input types.
    - Done: a test also compares the reference renders with the §7 code blocks in this file, so a spec change fails the build until templates follow. Choices the spec leaves open, to confirm: uploaded certificates live at `/etc/pki/paddock/<vhost id>.crt` and `.key`, and their port 80 vhost redirects to HTTPS because `MDRequireHttps` applies only to managed domains; a suspended vhost answers `Redirect 503 /` on port 443; the global front config adds `MDCertificateAgreement accepted` (mod_md needs it for Let's Encrypt) and a `Require local` `md-status` location for §10.
    - Deferred: disabling `mod_status` needs a change in `conf.modules.d`, so it belongs to `bootstrap.sh` (T1.26). The PoC corrections to §7.2 (`DefaultRuntimeDir`, `combined` log format) wait for phase 0 results.
- [x] **T1.6 Agent server.** Socket at `/run/paddock/agent.sock`, `SO_PEERCRED` check (UID 0 or `paddock`), newline JSON protocol from §4, op registry with class (owner, admin, system), audit log entries without secrets, job runner for long operations.
    - Acceptance: tests over a socketpair cover unknown op, malformed JSON, oversized request (limit 1 MiB), forbidden caller UID, audit content.
    - Done: besides the four classes of §4, a `root` class serves root CLI commands such as `paddock admin add` (T1.7). Audit arguments are redacted by name (`password`, `secret`, `token`, `totp`, `code`, `pem`, and per-operation extras); errors that are not protocol errors reach the caller as `internal` without detail. Admin operations are denied until T1.7 supplies the gate.
    - Deferred: wiring `paddock agent` to `Listen` and `Serve` comes with T1.7, the first task with a CLI client.
- [x] **T1.7 Admin identity and TOTP gate.** `admins` table, `admin.totp.verify`, admin ops require a valid unused code or an open 10-minute window for that admin; root CLI `paddock admin add` and `paddock admin totp-reset` talk to the agent over the socket as UID 0.
    - Acceptance: replayed code rejected; expired window rejected; a user marked admin only in `web.db` cannot run admin ops; owner-class callers never can.
    - Done: root operations are `admin.add`, `admin.remove` and `admin.disable` (both refused for the last enabled admin), `admin.enable`, `admin.totp.reset`, `admin.window.open` and `admin.window.close`; `admin.add` and `admin.totp.reset` return the `otpauth://` URI once and the CLI prints it. A code is single-use per time step: after a code is accepted, codes from that step or earlier fail. `paddock agent` now listens and serves these operations.
    - Deferred: `paddock admin add` takes the admin's panel user ID; creating the matching `web.db` user belongs to the web tasks (T1.18, T1.24).
- [x] **T1.8 Owners and limits.** `owner.*` ops; limits and defaults from §5; limit checks shared by all ops that consume quota.
    - Acceptance: creating a vhost, database, or access account beyond the limit returns `limit_exceeded`.
    - Done: quota checks run inside the state transaction that adds the vhost, database, DB user, or access account, so concurrent requests cannot both pass. Tests cover each resource from the store through the socket. `owner.create` and `owner.limits.set` merge given fields onto the defaults or current limits.
    - Deferred: the `vhost.create`, `db.create`, and `access.create` operations arrive with T1.10, T1.13, and T1.14 and use these store methods. Applying changed limits to owner slices and FPM pools on the host comes with T1.10 and T1.16.
- [ ] **T1.9 PHP versions.** `php.version.install` and `php.version.remove` via dnf (Remi packages), render the FPM unit template per version, refuse removal while vhosts use the version.
    - Acceptance: fake-runner tests for both paths; integration test installs 8.4 on the VM.
    - Status: fake-runner tests pass for install, remove, refusal while in use, and rollback after a failure at each step. `test/integration/php_test.go` installs and removes 8.4 through an in-process agent; it has not run on a VM yet, so the task stays open.
    - Done: `validate.PHPVersions` is the only list of supported versions; the platform's package names and binary paths, the agent's checks and messages, and the admin PHP page all read it. Supporting a new version means adding it there in a release. A version must stay in the list while any server still has it installed: the agent renders, switches away from, and removes only listed versions. Each entry of `validate.PHPReleases` carries upstream's last day of security fixes (31 December four years after the first release, php.net's rule from 8.1 on), and the version retires on the day after: it can then no longer be installed (except to repair a server that has it) or chosen for a new vhost or a switch, while its vhosts keep running and can switch away. The admin PHP page shows each installed version's security end and how many vhosts use it, and marks retired ones; a vhost on a retired version tells its owner to switch. Tests judge retirement at a fixed date. PHP 8.5 is supported; from 8.5 OPcache is part of PHP and Remi ships no `opcache` package, so the platform leaves it out of the package set (`builtInFrom`).
- [ ] **T1.10 Vhost create and delete.** Full lifecycle from §8 with step-by-step rollback.
    - Acceptance: fake-runner tests inject a failure at each step and assert complete rollback; integration test creates a vhost, serves `phpinfo()` through the front, deletes it, and leaves no user, unit, mount, or config behind.
    - Status: fake-runner tests fail each of the 15 create commands in turn, and the FPM socket wait, and check that files, directories, state, and every completed step are undone. Delete tests cover scoping, confirmation, a unit that will not stop, and a rerun after a partial failure. `test/integration/vhost_test.go` covers the VM half; it has not run yet, so the task stays open.
    - Choices to confirm: the group is created with `groupadd -g <uid>` before `useradd -g`, so the GID always equals the UID, and vhost users get no subordinate ID ranges (`-K SUB_UID_COUNT=0`). Each vhost's XFS hard limit is the owner's `disk_mb` until T1.15 enforces the owner total. A per-vhost `tmpfiles.d` entry recreates `/run/paddock/fpm/<id>` at boot. `vhost.delete` requires `confirm` to repeat the primary domain. Delete prunes archives older than 7 days and leaves the owner slice, which other vhosts share. Delete refuses to remove a tree with anything mounted below it.
    - Deferred: the primary DB user (create) and dropping databases and DB users (delete) arrive with `internal/mariadb` in T1.13.
    - Added: `vhost.create` takes an optional `database` suffix; when given, the job also creates that empty database for the vhost, counted against the owner's limit and rolled back with the vhost. The new-vhost form offers it. No tables are created; databases start empty.
    - Fixed: `useradd` makes a mail spool in `/var/spool/mail` that `userdel` leaves, so every deleted vhost left one behind. Delete, and a failed create's rollback, now remove `/var/spool/mail/<vhost>` through the same `os.Root` guard as the vhost's other directories; spools of vhosts deleted earlier stay until removed by hand.
    - Fixed: the vhost directory belongs to root and the vhost's group, 0750, so the vhost user cannot delete or rename `public`, `logs` or the other folders in it, only their contents; an extract or restore that replaces `public` or `private` swaps its contents in place. Reconcile set the jail's mount point to root 0755 while `/srv/www/<vhost>` was mounted on it, which changed the vhost directory itself; a mount point is now created when missing and left alone after.
- [ ] **T1.11 PHP switch, suspend, resume.** §8.
    - Acceptance: integration test switches 8.3 to 8.4 under a request loop with no errors; suspended vhost returns 503.
    - Status: `vhost.php.switch`, `vhost.suspend`, and `vhost.resume` run as jobs with fake-runner tests for each sequence and rollback. `test/integration/vhost_test.go` covers the acceptance on the VM; it has not run yet, so the task stays open.
    - Choices to confirm: only an active vhost can switch PHP; a suspended one must be resumed first. Suspend points the front at `Redirect 503 /` before stopping the units, and resume starts the units before restoring the proxy.
    - Deferred: Front TLS mode is always `mod_md` until T1.12 records uploaded certificates.
- [x] **T1.12 Front Apache and certificates.** Front vhost rendering, `MDNotifyCmd` handler (`paddock agent-notify md-renewed` asks the agent to validate and reload), `md-status` reader, custom certificate upload with key and chain validation.
    - Acceptance: `apachectl configtest` failure restores the previous file and reports `apply_failed`; uploaded certificate whose key does not match is rejected.
    - Done: `cert.upload` validates the chain and key (key matches the leaf, valid now, covers every domain, RSA of 2048 bits or more or ECDSA P-256/P-384), stores them re-encoded under `/etc/pki/paddock/` (key `0600`), and switches the front to them; `cert.status` merges the stored record with `md-status`; `paddock agent-notify md-renewed` calls the root-only `front.md-renewed`, which runs `configtest` and a graceful reload. Uploaded certificates survive suspend and resume.
    - To verify on the VM (added to `docs/poc-results.md`): the `md-status` JSON layout, and whether tenant PHP can read `md-status` on loopback.
    - Changed after a real host: mod_md runs `MDNotifyCmd` as `apache`, so `front.md-renewed` refused it and renewed certificates stayed staged until a reload. `MDNotifyCmd` is gone; the agent activates finished renewals (`renewal.finished` in `md-status`) once each, checking every minute since a first certificate otherwise waited up to 10 minutes for the usage scan. `paddock agent-notify md-renewed` remains for root.
    - Done: `cert.acme` returns a vhost from an uploaded certificate to `mod_md`. It rewrites the front for ACME (`configtest`, graceful reload, restored on failure), records the source, then deletes the uploaded chain and key. Until Let's Encrypt issues a certificate, `mod_md` serves its temporary self-signed one; the agent activates the issued certificate within about a minute.
    - Done: `cert.status` also carries the renewal's last and next run, failed attempts and its log entries from `md-status` where the mod_md release reports them, and `cert.log` returns up to 100 mod_md lines from the end of `/var/log/httpd/error_log` that name one of the vhost's domains as a whole name. A certificate page (`/vhosts/{id}/cert`) shows both; the status pill on the vhost page and on the admin Status page links to it.
    - Done later: a suspended or disabled vhost keeps its certificate for the 503 page but is not renewed: its front declares the domain in an `<MDomain>` block with `MDRenewMode manual`, and resume or enable restores automatic renewal. `cert.upload` and `cert.acme` refuse it, the panel hides both forms and says why, and it gets no `cert_expiring` or `cert_failed` events. Verified on the VM with 0.18.3: AlmaLinux's mod_md accepts the block, and resume restores the plain line and the forms.
    - Done later: the per-site HTTPS redirect setting from §7.4, with `vhost.https_redirect.set`, `vhosts.allow_http`, `allow_http` in `vhost.create` and in exports, and the HTTPS redirect checkbox on the New vhost form (sites only) and the vhost page. Checked against Apache 2.4.58 with mod_md: port 80 proxies with `X-Forwarded-Proto: http` even when the visitor sends `https`, answers the ACME challenge, and answers 503 while disabled. Verified on the VM with v0.27.0.
    - Changed after a real host: a certificate counts as failing while `md-status` reports failed attempts (`renewal.errors`, which mod_md resets only when a renewal succeeds), not only while the last result holds a problem: mod_md clears that problem each time it retries, so a failing certificate showed as fine during every retry. The error is the last result's problem when that run failed, else the newest `renewal-error` in the job log, else the number of failed attempts.
    - Changed after a real host: on every start or graceful restart of the front Apache, mod_md purges the staging area of a domain whose last renewal failed (`AH10064`), with its error count and last result, so the failure vanished from `md-status` until the next attempt failed. The agent now remembers each failure in `state.db` (`cert_failures`, migration 29), with the expiry of the certificate the domain had then, and reports it until mod_md has a renewed certificate staged or serves one that outlives that expiry. A failure first seen as a retry is kept, a later failed run replaces it, and a domain mod_md no longer manages is forgotten.
- [ ] **T1.13 MariaDB.** `internal/mariadb`: identifier quoting, grant escaping with the 64-character check, `db.*` and `dbuser.*` ops, usage query, quota enforcement per §9.
    - Acceptance: unit tests for escaping; integration test proves cross-vhost access is denied and quota revocation works.
    - Status: `internal/mariadb` quotes identifiers and string literals, escapes `_` in grants with the 64-character check, and runs SQL through the `mariadb` client on stdin (no driver is an allowed module), so passwords never reach argv. Operations: `db.create`, `db.delete`, `dbuser.create`, `dbuser.delete`, `dbuser.password.reset`; `vhost.create` now creates the primary DB user and `vhost.delete` drops the vhost's databases and DB users. `test/integration/vhost_test.go` checks cross-vhost access on the VM; quota revocation comes with T1.15. Neither has run yet, so the task stays open.
    - Choices to confirm: databases are created in `utf8mb4` with `utf8mb4_unicode_ci`, since MariaDB 10.11 defaults to `latin1`. Extra DB users get `all` (ALL PRIVILEGES) or `read` (SELECT, SHOW VIEW) on every database of their vhost through the pattern `v00012\_%`, which also covers databases created later. Generated passwords are 24 letters and digits, returned once; the primary user's initial password is discarded and `dbuser.password.reset` with an empty suffix sets a new one. Revokes run one statement at a time and treat "no such grant" (1141, 1147) as done, because a plain `REVOKE` fails on a missing grant; `REVOKE IF EXISTS` is not relied on.
    - Done: database import and export through each vhost's `dumps/` directory, which SFTP reaches. `db.import` loads a `.sql` or `.sql.gz` file into one of the vhost's databases and `db.export` writes `<database>-<time>.sql.gz` there, both as jobs. The MariaDB client and `mariadb-dump` run as the vhost's Linux user, which `unix_socket` maps to its DB user, so a dump reaches only that vhost's databases; the import adds `--one-database`. The agent opens the directory and files relative to descriptors without following symlinks, reads only regular files owned by the vhost with one link, and holds the host lock only to check and mark the vhost busy: one import or export per vhost at a time, and no delete while one runs. A failed import shows the client's first error line. Imports and exports never pass through the web process; a download does, from a file the agent opened (§4).
    - Changed after a real host: `--events` made `mariadb-dump` run `SHOW EVENTS`, which fails with `event_scheduler` `DISABLED`, as on the VM. Paddock's MariaDB config now disables the scheduler everywhere (§9), and exports leave out `--events`.
    - To verify on the VM: an import and export of a real dump, `--routines` with the vhost user's grants, and an export stopped by the disk quota leaving no partial file. Dumps with `DEFINER` clauses naming another user fail, since the vhost user cannot set them.
    - Done: imports read `.sql`, `.sql.gz`, `.sql.bz2`, and a `.zip` holding one `.sql` file, each checked before anything changes. A Replace box, ticked by default, drops and recreates the database before loading the dump (its grants outlive the drop, quota revokes included); imports are refused while the owner's quota is enforced. The database list is a table showing each database's size, table count, and collation (from `db.info`) and the date of its newest export; a database with MyISAM tables carries a badge, and a note says how to convert them to InnoDB. Each dump has a Delete button (`db.dumps.delete`, behind step-up), which removes only a regular file the vhost owns and is refused while an import or export runs. The vhost's own DB user and each extra user show their open connections against the limit MariaDB enforces for them (`dbuser.connections`), marked when at the limit. Reconcile sets each DB user's `MAX_USER_CONNECTIONS` to the owner's limit (`ALTER USER`), since MariaDB otherwise keeps the value from `CREATE USER`. A database with tables in three-byte UTF-8 (`utf8`/`utf8mb3`, no emoji) carries a utf8mb3 badge and a muted note on converting them; the last export shows its date, with the time on hover. Each dump has a Download button (behind step-up): `db.dumps.open` hands the web process the open file, which it serves with resume support.
- [ ] **T1.14 Access accounts.** `access.*` and key ops (passwords passed to `chpasswd` on stdin, never in argv): the `paddock-sftp` group, jails, mount units, `authorized_keys` files, `user@<uid>.service` masking, user slice drop-in.
    - Acceptance: integration tests repeat T0.7 and T0.8 through the agent.
    - Status: `access.create`, `access.delete`, `access.key.add`, and `access.key.remove` with fake-runner tests, including rollback; passwords reach `chpasswd` on stdin only. Accounts are SFTP only: `access.create` takes no kind, and `state.db` migration 3 drops the kind and `shell_allowed` columns, refusing to run while shell accounts exist. `test/integration/access_test.go` repeats T0.7 on the VM; it has not run yet, so the task stays open.
    - Done later: `access.password` sets an existing account's password through `chpasswd` on stdin, which also opens password logins for an account that had only keys; the vhost page's SFTP section offers it as Change password, with step-up, and the confirm page never repeats the password.
    - Choices to confirm: each vhost has at most one access account, named after the vhost and logging in as the vhost user, which is what `ChrootDirectory /srv/jail/%u` allows (PoC question 7); `max_access_accounts` counts these across the owner's vhosts. Deleting an account ends only its `sshd` processes, since FPM and Apache share the vhost UID. Passwords are 12 to 128 printable ASCII characters without `:`.
    - Done: the jail mounts a vhost's files at a directory named after its primary domain, which never changes, instead of `site/`, and sessions start at the jail root (`internal-sftp -d /`), where that directory is the one entry, so an SFTP user sees which site they are in. Reconcile moves an existing vhost: it disables the old `site` mount while its unit file exists, removes the unit and the empty directory (refusing while anything is mounted there), and enables the new mount. Existing servers get the new sshd drop-in when `bootstrap.sh` is rerun.
    - Done: every SFTP password form, a vhost's and the owner account's, generates the password when it is left empty, as the New owner form does: changing a password always, creating an account only when no key is given either, since a key alone makes a key-only account. The panel makes a 20-character password (`auth.RandomPassword`), sends it to the agent like a typed one, and shows it once in the one-time password table with a Copy button. Creating an account runs as a job, so its page shows the password and stays, retitled Done, when the job ends instead of moving on.
    - Deferred: a per-vhost switch for the SSH tunnel to MariaDB. Every account in `paddock-sftp` may forward to `127.0.0.1:3306` (`AllowTcpForwarding local`, `PermitOpen 127.0.0.1:3306`), so any SFTP login can reach MariaDB and still needs a DB user's password. The switch would turn forwarding off for `paddock-sftp` and on for a separate group that a vhost's account joins, with the `ssh -L` line shown on the vhost page. Open questions: whether owners or only admins flip it, and whether vhosts that exist on upgrade keep the tunnel.
- [ ] **T1.15 Usage and events.** XFS project usage, database sizes, quota notifications at 90 % and enforcement at 100 %; `events.list` feed.
    - Acceptance: filling a vhost to its limit produces the expected events and enforcement.
    - Status: `ScanUsage` (every 10 minutes in the agent, and on demand) sums each owner's XFS project usage and database sizes against `disk_mb`. At 90 % it records `quota_warning`; at 100 % it freezes each vhost's XFS hard limit at its current size, revokes INSERT, UPDATE, and CREATE from the primary user and full-privilege DB users, and records `quota_exceeded`; back under the limit it restores both and records `quota_cleared`. It also records `cert_expiring` once a day for certificates within 14 days of expiry, `cert_failed` once a day for a vhost whose domain mod_md reports failed attempts for and has no staged certificate (quoting mod_md's problem, cut to 200 characters), and `php_ending` from 90 days before a PHP version's last day of security fixes onwards, once every 30 days: for each vhost on that version to its owner, and for each installed one to the admins. A `php_ending` message names the version and its last day, so a vhost that switches stops hearing about it and the day after the last one brings a new message at once. For the admins it records `disk_full` when a disk `server.disks` reports reaches 90 % used and again at 95 %, and `disk_cleared` once it is back under 85 %; the level reached is kept in `agent_meta`, so a disk hovering at a mark is reported once. Failed applies, renewed certificates, and added SSH keys are events too; `events.list` pages through them and `usage.get` reports an owner's use. A fake-runner test walks one owner from 60 % to over the limit and back. `test/integration/vhost_test.go` (`TestQuotaRevocation`) checks the same on the VM, which also confirms the `xfs_quota report -p -N -n -b` output format; it has not run yet, so the task stays open.
    - Done: while an owner's quota is enforced, `state.db` refuses new vhosts, databases and DB users inside the transaction that would add them (`limit_exceeded`), so nothing starts with the write access the scan revoked from the rest. Access accounts stay allowed; the vhost's files are already frozen. The block lifts at the first scan that finds the owner back under the limit.
- [ ] **T1.16 Reconcile.** `reconcile.all` and `paddock reconcile --all` re-render and re-apply everything from `state.db`.
    - Acceptance: deleting a vhost's rendered configs by hand and reconciling restores a working vhost.
    - Status: `Reconcile` rewrites PHP unit templates and, for every active or suspended vhost, its directories, configs, front vhost (by status and certificate source), and authorized keys; reloads systemd when anything changed; brings units to the state the vhost's status calls for, restarting those whose config changed; and reloads the front after `apachectl configtest`, restoring the front files if the check fails. A vhost it cannot repair is reported without stopping the rest. Admins call `reconcile.all` (a job); root calls `paddock reconcile -all`, served synchronously by the root operation `reconcile.run`. Fake-runner tests cover repair, an idle rerun, a suspended vhost with an SFTP account, and a failing check; `TestReconcileRestoresVhost` covers the VM half and has not run yet, so the task stays open.
    - Done: reconcile also aligns each vhost's DB users with the owner's connection limit and, unless the owner is frozen at its disk limit, sets the vhost's XFS hard limit to `disk_mb`. `owner.limits.set` applies a change to any host-enforced limit (memory, CPU, tasks, `pm.max_children`, connections, disk) at once by reconciling that owner's vhosts, which skips the shared FPM unit templates; a new disk limit re-measures the owner first, so crossing it freezes or releases the vhosts straight away. The limits stay saved if applying them fails, and the admin sees what is left.
    - Deferred: reconcile does not recreate Linux users, MariaDB users, or databases; it reports the vhost instead. Vhosts in status `creating`, `deleting`, or `failed` are reported for an admin to resolve.
    - Done: the agent reconciles by itself once per version: at start it compares its version with the one `state.db` recorded after the last such reconcile (migration 7, `agent_meta`), so an RPM upgrade, which restarts the agent, brings every vhost to the new templates without `paddock reconcile --all`. It runs in the background while the agent serves; problems become an `apply_failed` event for admins and the version is recorded, while a reconcile that stops early records nothing and runs again at the next start.
    - Done: a vhost picks up a changed backend or FPM config by a graceful reload after `httpd -t` or `php-fpm -t` passes (a failed check restores the file, so the running unit keeps the previous one); only a changed sandbox drop-in or PHP unit template restarts a unit. FPM's `process_control_timeout = 10s` lets a reload wait for requests in flight.
    - Choice to confirm: 10 s bounds how long requests queue while FPM reloads; longer requests are stopped when it runs out.
- [x] **T1.17 Web server base.** TLS on `:8443` with the self-signed certificate, `:8080` redirect, security headers from §11.3, router where every route declares a permission (startup fails otherwise), agent client, embedded templates and static files.
    - Acceptance: test asserts startup failure for a route without permission; header tests.
    - Done: routes declare one of the §11.1 permissions; `Build` refuses unknown or missing ones, handlers, or duplicates. Templates and static files (htmx 2.0.11, vendored with its 0BSD licence and verified npm integrity) are embedded. The web process refuses to run as root and reaches the host only through `DialAgent`, one connection per call. HSTS turns on once T1.20's certificate is trusted.
- [x] **T1.18 Local authentication.** Argon2id with parameters from §11.2, common-password list, owner TOTP enrollment and verification, admin second factor through `admin.totp.verify`, recovery codes, login flow with dummy hashing, rate limiting with backoff, login events.
    - Acceptance: tests for timing-safe comparisons, backoff, TOTP replay, recovery code single use.
    - Done: `internal/auth` hashes with Argon2id in PHC format and rehashes on parameter change; the common-password list is SecLists' 10k list (MIT, `internal/auth/data/`). Owners' second factor is TOTP or a recovery code; admins' goes to the agent's `admin.totp.verify`, which also opens their admin window. A login from a new IP notifies the user. `web.db` is `internal/web/store` with its own migrations.
- [x] **T1.19 Sessions, CSRF, step-up.** §11.3.
    - Acceptance: tests for cookie attributes, idle and absolute expiry per role, token rotation, Origin check, CSRF token check, step-up enforcement on each listed action.
    - Done: tokens rotate on login, after the second factor, and when impersonation starts or stops; a password change ends the user's other sessions. Step-up covers password and second-factor changes, SSH keys, access accounts, and deletions; email and API tokens get it when they exist (T2.7, T2.8). An owner whose admin requires TOTP can only reach the security page until enrolled.
- [x] **T1.20 Panel certificate.** `internal/acme` HTTP-01 client over `/run/paddock/acme/acme.sock`, renewal 30 days before expiry, `GetCertificate` fallback to self-signed, HSTS once trusted.
    - Acceptance: test against Let's Encrypt staging on the VM with a real hostname.
    - Done: `internal/acme` wraps `x/crypto/acme/autocert` (panel hostname only, renewal 30 days ahead) and serves challenges on `/run/paddock/acme/acme.sock`. No handshake waits for the CA: the self-signed certificate is served while one background fetch runs. autocert tries TLS-ALPN-01 first, which fails behind the front Apache, so the client's transport strips every challenge but HTTP-01 from the CA's replies. Failed attempts wait 2, 4, 8, 16 and 32 minutes, then hourly, within Let's Encrypt's five failed validations per hostname per hour. The log records each attempt, the expiry of an obtained certificate, and the CA's reason for a failed challenge. The `paddock` SELinux module lets the front Apache reach the socket. Verified on 2026-11-18 against Let's Encrypt production on a real AlmaLinux 9 host (v0.0.4 with the v0.0.5 module rule): the panel obtained and served a trusted certificate. `paddock web -acme-directory` still takes the staging URL. Not yet observed on a host: a renewal.
    - Choice to confirm: the challenge socket is mode `0666` so Apache can connect; it only answers public challenge tokens.
- [x] **T1.21 Owner UI.** Pages from §11.4 for owners: dashboard, vhosts, PHP switch, databases, DB users, access accounts and keys, certificates, profile, security. Owner-scoped queries everywhere.
    - Acceptance: handler tests prove another owner's IDs return 404; templates use `.Can` for every action.
    - Done: tests run the panel against the agent's real operations with a fake host. A test maps every posting form to its route and fails unless the template checks that route's permission. New agent reads `vhost.list`, `vhost.get`, `php.version.list`, `owner.get` and `vhost.update` serve the pages.
    - Done: a Logs page per vhost shows the end of its access, Apache error, PHP error and PHP-FPM logs through `vhost.log.tail`. The agent opens each log without following symlinks and reads it only when it is a regular file with one link, owned by the vhost user, because the vhost user owns the `logs/` directory.
    - Done: per-vhost PHP limits (`memory_limit`, `upload_max_filesize` with `post_max_size` following it, `max_execution_time`) through `vhost.php.settings`, set with `php_admin_value`. New and existing vhosts start at PHP's defaults (128 MB, 2 MB, 30 s). A vhost's memory limit renders no higher than its owner's memory limit, so lowering the owner limit cannot break the vhost.
    - Done: the header's icon switch picks a System, Light or Dark theme. A click switches at once in script and writes a cookie on that browser; the server renders that cookie as `data-theme` on every page, so no inline script is needed under the CSP and no page flashes the other theme. Without script the icons post the choice. System follows the browser's preference.
    - Done later: the vhost page is split into tabs (Overview, PHP, Databases, Files, Mail, Backups and Logs; a redirect has Overview and Files, and Backups with its private space on). Each tab is a plain link (`/vhosts/{id}?tab=...`) and reads only what it shows. `vhostActionTabs` names the tab every route under `/vhosts/{id}/` returns to, and a test fails for a route it lacks.
- [x] **T1.22 Admin UI.** Owners, limits, PHP versions, server status, audit log, impersonation with dual-identity audit and owner notification; admin actions prompt for TOTP and pass it to the agent.
    - Acceptance: impersonated actions record both identities; admin action without TOTP fails at the agent, not only in the UI.
    - Done: admin forms carry an optional TOTP field sent with the request's first admin call; an expired window shows an unlock form. Creating an owner also creates its first panel user with a one-time password.
    - Done: the owner page resets an owner user's password to one the admin chooses, checked against the password policy, or to a random one shown once, and ends that user's sessions; it needs a fresh step-up and logs which admin reset whose password. Admin passwords stay with `paddock admin reset-password` on the server. Every user changes their own password on the Security page. Creating an owner takes an optional chosen password, checked against the same policy, or generates one. An admin can ask the user to change a password the admin set at the next sign-in: a ticked-by-default box when creating an owner or resetting a password in the panel, and `-request-reset` on `paddock admin reset-password`. Until the user does, they reach only the Security page; a reset without the request clears an earlier one.
    - Done: the owner page disables and enables an owner. The agent records it in `state.db`, refuses every call made as a disabled owner, locks their SFTP accounts (§7.5), ends their SSH sessions and drops their phpMyAdmin sign-ons; it refuses to disable while `sshd -T` lacks `DenyGroups paddock-locked`, which `bootstrap.sh` installs and checks. The panel then disables the owner's users and ends their sessions. Enabling unlocks the accounts before it clears the flag, so a failure leaves the owner disabled; reconcile and new accounts follow the flag. The vhosts keep serving, and an admin cannot act as a disabled owner. While acting as an owner, the banner names it as `Name [ID]`, read on each page so renames show at once; it names no user, since the admin acts as the owner. The owners list offers Act as owner, Disable and Enable on each row while admin actions are unlocked (not Act as owner for a disabled owner), and marks each owner's MFA: green MFA when every user has it, amber MFA n/m when some do, red no MFA when none do. The panel calls the feature MFA and asks for an authenticator code; the CLI keeps TOTP in its command names and messages.
    - Done: the owner page renames the owner through `owner.update`, and renames each of the owner's users. A user rename is the panel's alone, since only `web.db` knows owner usernames and everything else refers to users by ID; it needs a fresh step-up, keeps the password, second factor and sessions, and tells the user their new sign-in name; a user with a second factor, and the admin's confirmation, also say that the authenticator app keeps the old name as its label and its codes still work.
    - Fixed: ending SSH sessions matched only `sshd`, while OpenSSH 9.8 and later, which current EL9 ships, run each login as `sshd-session`; removing an account now ends its sessions on both.
    - Done: the vhosts list gives an admin not acting as an owner Manage (act as the owner, on that vhost's page) and Suspend or Resume while admin actions are unlocked, and Delete, which needs the typed domain and a fresh sign-in like an owner's. An admin's own delete tells the owner (`vhost_deleted`); one made while acting as the owner does not, since starting to act already told them.
    - Done: the status page asks the agent (`db.server.check`, admin only) whether MariaDB's system tables are older than the server, using MariaDB's own `mariadb-upgrade --check-if-upgrade-is-needed`; if so it flags the MariaDB tile, counts a problem and says to run `mariadb-upgrade`, so a MariaDB upgrade after bootstrap does not leave exports broken unnoticed.
    - Done: the audit page shows 25 entries a page, newest first. It finds entries whose operation, arguments or result contain a text (ignoring case in any script, as Go folds it through a `paddock_lower` SQL function, since SQLite's `lower()` folds ASCII only; a domain typed in Unicode also matches its stored ASCII form), by one panel user or by root, and that succeeded or failed (a job's entry counts by the job's outcome); `audit.list` and `audit.count` take the same filter and the agent applies it in SQL, so pages and totals count only matches. The pager keeps the filter, steps by icon buttons and jumps to a typed page number. Each row names its actor (a username, `root`, or the admin acting as an owner) with a link to that actor's entries, shows the arguments as `key=value` pairs with nested values as dotted keys, and shows a job's outcome; on a phone the rows stack.
    - Fixed: a search that fits on one page said how many entries match above and below the table; the lower pager now shows only with more than one page, as on the other lists.
    - Done: the Logs page and the cron job log page follow their log. Follow streams new lines as Server-Sent Events (`/vhosts/{id}/logs/stream`, `/vhosts/{id}/cron/{job}/log/stream`), read at once through the audited `vhost.log.follow.start` or `cron.log.follow.start`, so each stream, reconnects included, leaves one audit entry, then every two seconds through the quiet `vhost.log.follow` and `cron.log.follow`, from the cursor the page was rendered with; each event's ID is the next cursor, so a reconnecting browser resumes without gaps or repeats. A file log is read by inode and offset, only up to its last whole line; a log renamed away or cut shorter is read again from its start with a marker, and more than 256 KiB at once keeps the newest. A journal is read with `--after-cursor`, 200 lines at a time; a cursor the journal no longer knows starts again at the newest lines. A stream ends after 15 minutes, when the session is gone, or on a failed read, and a user may follow at most four logs at once. The page keeps the last 2000 lines and scrolls only while the reader is at the bottom. Without script the page keeps its Refresh link.
    - Done: the vhosts list shows 50 vhosts a page and finds them: by text in a domain, alias, vhost ID, redirect target or, for an admin, owner name (ignoring case, and an internationalized name typed in Unicode matches its ASCII form), by status (active, suspended or disabled, or creating, deleting or failed) and, for an admin, by owner. An admin sees each vhost's owner, linked to the owner page, as the dashboard does; owner names need an open admin window, as there. The pager the audit page uses is shared, and a row's actions return to the same filtered page.
    - Done: the owners and admins lists show 50 a page, with the same pager, and a search box: owners by name or any of their users' usernames, admins by username, ignoring case. Enable and Disable on the owners list return to the same filtered page, and creating an owner shows the page that holds them.
    - Done: the status page's vhost table and the database page's vhost table show 50 a page with the same pager; the status page's links keep its problems or certificates filter, and its Problems count still covers every vhost. A pager can name the list's anchor, so the database page's pages open at its vhost table rather than the top of the page. Both tables have a search box, matching the domain, vhost ID and owner name as the vhosts list does (ignoring case, a Unicode domain finding its ASCII form); the status page's search keeps its problems or certificates filter. Both also filter by owner, as the vhosts list does, choosing among the owners whose vhosts the table holds; `db.server.status` reports each vhost's owner ID for it.
    - Done: the vhosts list and an owner page's vhosts share one table: domain, owner (on the vhosts list, for an admin), PHP, status, certificate, backups and the row actions. The certificate pill reads valid, expires soon (within 14 days), expired, error or pending, links to the vhost's certificate page and gives the date or the error as its title; `cert.summary` reports the certificates of the vhosts the caller sees. Badges elsewhere tell an expired certificate (red) from one expiring soon (amber). Acting as an owner is not offered for a disabled owner's vhosts, and a delete from an owner page returns there.
    - Done: the vhosts list's and the audit page's dropdown filters apply as soon as one is picked with the mouse or by touch; one changed from the keyboard applies on Enter or once focus leaves it, since arrow keys step a closed dropdown one option at a time. The Find button stays for the search box and for pages without script. The search box and the page-number box ask the browser not to remember what was typed (`autocomplete="off"`); the filter stays in the address, which is what makes filtered pages linkable.
    - Done: the dashboard shows counts that link to the pages with the detail, and no longer repeats the vhosts list. It has no buttons: the menu and the tiles reach every page. An admin's has four groups. Vhosts counts all, active, suspended or disabled, and creating, deleting or failed, each linking to the vhosts list with that filter. Needs attention counts health problems and certificates as the status page counts them, linking to the status table filtered to vhosts with a problem (`?problems=1`) or with a certificate that needs attention (`?problems=certs`), the filter the status page's own Problems tile also links to, and backup items whose last backup failed or that no plan covers, linking to the Backups page. Users counts owners and admins. Server shows a Disks tile, free and total space of the filesystems holding MariaDB's data directory, the vhosts' files (`/srv/www`) and the backup location, in that order, each once with what it holds (`server.disks`, an admin operation, telling filesystems apart by device), its bar amber from 80 % used and red from 90 %; a Load and memory tile, the load averages over 1, 5 and 15 minutes with the CPU count and the 5-minute average as a share of the CPUs, amber from one per CPU and red from two, and memory available of total with a bar colored like a disk's (`server.load`, an admin operation reading `/proc/loadavg` and `/proc/meminfo`); then Paddock's version with the agent reachable or not, with the commit and Go toolchain the panel was built with in the version's hover text (read from the binary's own build information), linking to the status page, the PHP versions, the MariaDB version with upgrade needed, and phpMyAdmin's version or off, with update available. When the agent cannot be reached, the admin dashboard and the status page still render, with only the Paddock and agent tiles and a note on how to check the agent as root, in place of an error page; an error the agent answers with is handled as before. Owners, health, the MariaDB check and phpMyAdmin need the admin window, so a locked dashboard shows the unlock form in their place. A non-zero count that needs attention is marked: red for problems and failed backups, amber for items no backup plan covers. An owner's dashboard shows disk use, vhosts of their limit, active and suspended or disabled, failed backups and their other limits; an owner limited to one vhost who has it sees a Site tile with its domain and status, linking to its page, in place of the vhost counts, and New vhost shows only below the limit. The status page's Paddock tile is the dashboard's: the version with the build on hover and whether the agent can be reached. The status page no longer shows the owner and admin counts.
    - Done later: a Sessions page under Users lists everyone signed in to the panel: user, owner or admin, where from, browser, when they signed in and were last active, a pending second factor, and the owner an admin is acting as. Expired sessions are left out. An admin can end any session but their own; the panel asks the agent first (`session.end`, admin only, which checks the user is that owner's user or that admin), so ending one passes the admin gate and is audited.
    - Done later: the agent rotates each vhost's `access.log`, `error.log`, `php-error.log` and `php-fpm.log` once a day, or within 10 minutes of one reaching the size set under Settings → Site logs (100 MB by default, up to 1024 MB), to `<log>-YYYYMMDD` (`-YYYYMMDD-HHMMSS` for a second copy that day), then reloads the backend Apache and sends PHP-FPM `SIGUSR1` so both reopen their logs; PHP opens its error log for each message. A copy nothing has written to for 5 minutes is compressed to `.gz`, owned by the vhost user, and copies are deleted the number of days set there after their last write (30 by default, up to 365). `logrotation.get` lets owners read the settings; `logrotation.set` is admin-only, behind the admin gate, and validated by the agent; they live in `state.db` (`log_rotation`, migration 27). It works through a handle on the `logs` folder without following links, and refuses a log that is not a regular file of the vhost user with one link.
- [ ] **T1.23 Notifications.** Poll `events.list`, store notifications, stream over SSE, mark as read.
    - Acceptance: an apply failure appears in the owner's browser without reload.
    - Status: `PollEvents` turns agent events into notifications (owner's users, plus admins for apply failures and owner-less events), stores the cursor in `web.db`, and pushes them over Server-Sent Events; a test sees an apply failure arrive on an open stream. `static/app.js` updates the page from the stream; checking that in a real browser is still open.
- [x] **T1.24 CLI.** `paddock setup` per §14.4; `paddock admin reset-password <user>`; `paddock reconcile --all`.
    - Acceptance: `setup` is idempotent and prints secrets only on first run; reset ends the user's sessions.
    - Done: `paddock setup [--admin NAME]` creates `state.db` and `web.db` and the first admin, and hands `web.db` to user `paddock`; a rerun prints no secrets. `paddock admin add NAME` creates the `web.db` user too (removing it if the agent refuses), `paddock admin totp-reset NAME` looks the admin up by name, and `paddock admin reset-password NAME` ends the user's sessions; `paddock admin login-totp-off NAME` and `login-totp-on NAME` set whether an admin's login asks for a TOTP code, and turning it on ends that admin's sessions. Each hands `web.db` back to user `paddock`.
    - Changed: host preparation (ports, `/srv/www`, host configs, MariaDB, firewall, services) moved from `paddock setup` to `bootstrap.sh` (T1.26), the panel certificate to `paddock web`, and PHP installation to the admin panel. The host configs live in `deploy/etc/` and ship under `/usr/share/paddock/etc/`.
- [ ] **T1.25 RPM and GitHub release pipeline.** `packaging/paddock.spec` per §14.2, sysusers and tmpfiles files, systemd units in `deploy/`, `.github/workflows/release.yaml` per §14.1 (build in `almalinux:9`, publish the Release with `SHA256SUMS`, deploy the dnf repository to Pages), `scripts/build-rpm.sh` for local builds on the build VM.
    - Acceptance: `rpmlint` reports no errors; pushing a test tag produces a Release and an updated Pages repository; on a fresh VM, `dnf install paddock` from the Pages URL succeeds; `dnf remove` leaves vhosts and data intact.
    - Status: the spec installs the binary, units, sysusers and tmpfiles files, `deploy/etc/` under `/usr/share/paddock/etc/`, and the state directories with their §6 modes. `release.yaml` builds both architectures in `almalinux:9`, runs `rpmlint`, publishes the Release with the RPMs, `bootstrap.sh`, and `SHA256SUMS`, then calls `pages.yaml`, which rebuilds the Pages site: a landing page from `pages/index.html` with the latest release filled in, and the repository at `el9/<arch>/` from the last `KEEP_RELEASES` releases (empty metadata before the first release). `pages.yaml` also runs on demand. CI builds the x86_64 RPM and runs `rpmlint` on every PR. `paddock-httpd@.service` in `deploy/` is tested against the renderer. Release `v0.0.1` (2026-11-18) ran the pipeline end to end: RPMs built and linted, the Release published, and the dnf repository deployed to Pages. Open: install and removal on a VM.
    - Choices to confirm: `paddock-nft` also gets `%systemd_post` and `%systemd_preun` but is not restarted on upgrade; `rpmlint` filters for deliberate findings (private state directories, the static binary, no signature until T2.9) live in `packaging/paddock.rpmlintrc`; `/run/paddock` is `0755 root:root`; the web user creates its challenge socket in `/run/paddock/acme` (`paddock:paddock`, labelled `httpd_var_run_t` by the `paddock` SELinux module), so it cannot replace `agent.sock`.
- [ ] **T1.26 Bootstrap.** `packaging/bootstrap.sh` per §14.3 with the pinned Remi key fingerprint.
    - Acceptance: on a fresh VM, bootstrap completes, prints credentials, and the panel creates a vhost serving a PHP application; rerunning bootstrap changes nothing; a tampered Remi key fingerprint aborts the run.
    - Status: `packaging/bootstrap.sh` runs §14.3 steps 1 to 12 and ends with `paddock setup`, which prints the first admin's credentials. It writes a config only when its content differs, so a rerun changes nothing and restarts only services whose config changed. The release workflow fills in the repository owner; a copy without one needs `--rpm`. Remi trust: the script imports only keys inside `remi-release-9` whose primary fingerprint is pinned, then requires `rpm --checksig` to pass. `packaging/bootstrap_test.sh` sources the script and tests the validators, the port parser, the config writer (content, idempotence, keep marker), the subordinate ID overlap check and the `login.defs` reader, and the fingerprint check against a generated key; it runs in `scripts/check.sh` and CI.
    - Pinned Remi key: `B1ABF71E14C9D74897E198A8B19527F1478F8947`, the key ID `b19527f1478f8947` that `remi-release-9.rpm` downloaded from rpms.remirepo.net was signed with on 2026-11-17. The VM run is still to do.
    - Changed after a real host: The VM's MariaDB had been upgraded from an older version without `mariadb-upgrade`, so `mysql.proc` kept the old layout and exports with `--routines` failed (error 1728). Bootstrap now runs `mariadb-upgrade` when `--check-if-upgrade-is-needed` says the system tables are older than the server, and does nothing otherwise.
- [ ] **T1.27 Integration suite and red team.** Collect integration tests; port the phase 0 red team script to run against panel-created vhosts.
    - Acceptance: full suite passes on a fresh VM; red team finds no cross-tenant access.
    - Status: `test/integration/` runs every test through one in-process agent on the host's own `state.db`, so test vhosts take the next free numbers and never collide with vhosts the panel created; the installed `paddock-agent` and `paddock-web` are stopped for the run and started again afterwards. Each test creates its owners and vhosts through agent operations, as the panel does, and deletes them when it ends. `TestRedTeam` ports that script: every §7.7 row, tried from A's PHP (sandbox, SELinux, UID) and, where the PoC did, as A's UID in the host namespaces, the front Apache user, or A's SFTP account. `TestVhostCreateWithDatabase` covers the optional empty database. `make integration` runs the suite (`RUN=` selects tests). Open: the run on a fresh VM after `bootstrap.sh`.
    - Choices to confirm: the suite enrols an admin `itest` with user ID 2^40 in `state.db` and keeps it between runs (a rerun resets its TOTP secret); with no `web.db` user it cannot log in to the panel.

## Phase 2: comfort

- [x] **T2.1 phpMyAdmin sign-on.** §12, including temporary DB users and expiry cleanup.
    - Done: §12 as written. The phpMyAdmin admin page enables, applies again, disables, checks for releases, updates and rolls back, and shows the DNS record to add while the hostname does not resolve to the panel's addresses; the check only warns. The vhost page's Databases section offers Open phpMyAdmin while the site is enabled and the vhost is active.
    - Verified on the VM (0.11.0, 2026-12-01): Check now read the release index; phpMyAdmin 5.2.3 installed with its signature checked and runs on PHP 8.3, the only installed version in its range; mod_md issued the certificate for the phpMyAdmin domain; Open phpMyAdmin signed in without a login form and listed only that vhost's databases; disabling the vhost dropped the sign-in account at once; no SELinux denials under enforcing.
    - Not yet seen on a host: Update and Rollback, until phpMyAdmin publishes a newer 5.x release; the cleanup loop dropping a sign-in account at its two-hour expiry, which uses the same drop as disabling.
- [x] **T2.3 Backups and restore.** §17.1 to §17.6 and §17.8: plans, hard-linked vhost backups, the server backup, restores from the panel and the CLI.
    - Slices: (1) the layout and the hard-linking writer in `internal/transfer`; (2) plans, the scheduler and queue, retention, location and free-space floor, `backup_failed`, `paddock backup location|plans|plan|run`; (3) the server backup and `paddock backup restore-server`; (4) owner restores and the vhost page's Backups section, `paddock backup list|restore`; (5) the admin Backups page.
    - Done: slice 1. `internal/transfer` reads and writes `manifest.json` (refusing any path, link, database or vhost it names outside the vhost), and `Snapshot` writes `WriteTar`'s stream below a backup folder with `files.extract`'s checks, refusing a path twice or below a link it holds, and hard-links a file to the previous backup when its path, size, mtime and exec bit match and the earlier copy is still intact. `state.VhostSettings` gathers what `state.db` holds for `settings.json`.
    - Done: slice 2, first half. `backup_settings` and `backups` in `state.db`; `paddock backup location [PATH]` checks and records a location; `paddock backup run VHOST` backs a vhost up by hand: the files streamed by `paddock transfer tar` as the vhost's user, dumps as the vhost's user, `settings.json` from `state.db`, the manifest last, within the floor, keeping the last 7 by hand, and `backup_failed` on failure. `settings.json` in a backup holds no password hashes or uploaded certificate yet; the server backup and export add those (slices 3 and 6). Nothing runs on its own: plans and their scheduler are the second half, and no plan exists until an admin adds one.
    - Done: slice 2, second half. `backup_plans` and their targets in `state.db`; `paddock backup plan list` (or `ls`; 0.13.0 called it `paddock backup plans`, which still works) and `paddock backup plan add|edit|remove`; `paddock backup run -plan NAME` runs one now; the agent's plan loop runs due plans once a minute, files, databases or both, each plan keeping its own last N per vhost. No plan is created by default.
    - Done: slice 3, first half. `paddock backup run server` and a plan's `-server` item back up the items of §17.4 into `<location>/server/<time>/`: `state.db` and `web.db` copied with `VACUUM INTO` (web.db opened read-only), the files and folders that exist, copied with their modes, and `accounts.json` with the SFTP accounts' hashes from `/etc/shadow` and the vhost DB users' from MariaDB; `server.json` last. It needs room above the floor for everything before it starts, keeps its own last N per plan, and a failure records `backup_failed` for the admins.
    - Done: slice 3, second half. Server backups record each path's owner, group and mode by name; `paddock backup restore-server [-yes] FOLDER` repairs this server as §17.6 describes, with `backup.restore-accounts` for the password hashes. A full rebuild of a new server is pinned until the import slices.
    - Done: slice 5, first half (built before slice 4). The backup operations are admin operations that root may call too without a TOTP code (an operation's `Root` flag), so the panel and the CLI share them; runs are jobs, which the CLI waits for and which carry on if it is interrupted. `backup.status` and `backup.list` report the location's free space, the plans with their next run, and each vhost's and the server's newest and last good backup; `paddock backup list [VHOST|server]` prints them. The admin Backups page shows the same with Run now per plan and Back up now per item.
    - Done: slice 5, second half. The Backups page adds, edits and removes plans, with the cron jobs' schedule picker and a choice of all vhosts, owners or vhosts, and sets the location and floor; the location goes to the agent only when it changed, since checking it writes a test file there.
    - Done: slice 4, first half. `backup.list` serves owners their own vhosts' backups. `backup.restore` (a job) checks that `state.db` records the backup as finished, that no part of its path is a link and that its manifest names the vhost, then either streams the backup's `public`, `private` or both folders as a tar to `paddock transfer extract -archive -` as the vhost's user, which spools it into `transfer/` (counted against the owner's disk) and unpacks it with Replace and Unwrap, one folder after the other, or loads one database's dump with Replace, only into a database the vhost still has. `backup.download` streams the backup's files and dumps, without `settings.json`, to `paddock transfer save`, which writes `transfer/backup-<time>.tar.gz` as the vhost's user. Both refuse while the owner is over the disk limit or the vhost is busy; `paddock backup restore VHOST BACKUP -files|-db` runs a restore as root. The vhost page's Backups section is the second half.
    - Done: slice 4, second half. `backup.vhost` gives the vhost page the enabled plans that cover it and its finished backups, each with whether it holds files and the databases it has dumps of. The page's Backups section lists them, and each opens a restore page that replaces `public`, `private` or both, or one database the vhost still has (naming the ones it no longer has), or copies the backup for download; each action needs step-up and a confirmation, and runs as a job.
    - Done later: the admin owner page lists each of the owner's vhosts with a link to its page, the plans that cover it (or a warning when none does) and its newest backup.
    - Done later: each plan in the Backups page's list has a Disable or Enable button (`backup.plan.set`, an admin change through the gate). A plan turned on, by that button or the edit form, runs from its next due time; due times missed while it was off do not run.
    - Done later: each backup records its size, hard-linked files and dumps included (`backups.size`, migration 32); a server backup copies everything, so its size is what it wrote. The vhost page's backups show it under Holds (size), and the Backups page's latest backups show it before the files count. Backups made before show what they wrote, marked as such on the vhost page.
- [ ] **T2.4 OIDC login.** §11.2, generic provider configuration, profile linking.
- [ ] **T2.5 GitHub login.** §11.2.
- [ ] **T2.6 Invitations.** Single-use, 72 h, link identities on first login.
    - Done: invitations by link. On the owner page an admin adds a user with Invite by link instead of a password: the agent audits it as `owner.user.create` with `invited` and applies the collaborator limit, the user gets a throwaway password nobody knows, and the panel shows a link once, `https://<panel>/invite?token=...`, that works once for 72 hours. `web.db` keeps only a SHA-256 hash of the 256-bit token (migration 6 replaces the unused table of 0001). Opening the link shows the username and asks for the password twice, checked like any other; it then works for signing in, and MFA, when required, is set up at the first sign-in. A token that matches nothing counts as a failed sign-in, so the backoff and fail2ban apply. The owner page marks the user invited or the invitation expired, and New link (audited as `owner.user.invite`) replaces the token; a password reset cancels the invitation. The token sits in the query, which the panel never logs.
    - Open: invitations by email, once users have email addresses (T2.8's password reset needs them too); linking OIDC or GitHub identities on first sign-in (T2.4, T2.5).
- [x] **T2.6a Owner-managed collaborators.** The owner's primary user (§11.1) invites collaborators (T2.6), grants and takes back their vhosts, and disables, enables and removes them from the owner's Users page, as admins do on the owner page. Each change needs a fresh password and TOTP code, tells the owner's other users, and is audited. Collaborators and any other user of the owner cannot manage users.
    - Done (slice 1): the owner's primary user has a Team page (`/team`, permission `owner.users`, which collaborators and admins lack, an admin acting as the owner included) listing the owner's users with their last sign-in and the collaborator count against the limit. They invite a collaborator by username, who chooses a password through a link shown once (T2.6), make a new link, and disable, enable or remove collaborators; each needs a recent password or code (step-up). The agent's `owner.users.invite`, `.renew`, `.disable`, `.enable` and `.remove` refuse anyone but the owner's own enabled primary user calling in person, and any user but the owner's collaborators, apply the collaborator limit to invitations, audit each change, and tell the owner's users with an `owner_users` event. A collaborator joins with MFA required when all the owner's users require it.
    - Done (slice 2): the Team page has the owner page's sites form for each collaborator, with step-up. `owner.users.grants` reads the grants and `owner.users.sites` replaces a collaborator's sites; both refuse anyone but the owner's enabled primary user calling in person, and the latter any vhost or user that is not the owner's. Taking a site back drops the SSH keys the collaborator added there and ends its SSH sessions, as when an admin does it. A change is audited and the owner's users are told that the collaborator's sites changed, but not which, since other collaborators read the notice too.
    - Depends on: T2.6 invitations, and the collaborator grants and agent checks of T3.2's slices 1 and 2.
    - Done (T3.2): the per-owner collaborator limit, `max_collaborators`, which owners adding users themselves must keep to as admins do.
    - Acceptance: a primary user invites a collaborator and grants one vhost; the collaborator sees only that vhost; a collaborator's attempt to manage users is refused by the agent as well as hidden by the panel; each change appears in the audit log and in the other users' notifications.
- [ ] **T2.7 API tokens.** Scoped, hashed, expiring; step-up on creation.
- [ ] **T2.8 Outbound notifications.** SMTP relay and webhook forwarding, password reset by email.
    - Done: the SMTP relay (shared with T2.8b). Settings has the relay's host, port, encryption (STARTTLS or TLS from the first byte; no plain text), username, password and sender address in `state.db` (migration 30). `mail.relay.get` shows them to admins without the password, `mail.relay.set` is admin-only and audited with the password redacted, and an empty password keeps the stored one while the username stays. `mail.relay.test` sends a test message from the agent through `internal/mailer`, which uses only TLS, refuses a relay that offers no STARTTLS, checks the relay's certificate against its host name, and logs in only after TLS is up.
- [ ] **T2.8a Export and import.** §17.7, in the layout of §17.1; also the basis for moving vhosts between servers (§16.1).
    - Slices: (6) `paddock export`; (7) `paddock import` keeping the number, then (7b) `--renumber`; (8) deltas and a migration section in `INSTALL.md`; then restore to a new vhost (§17.6) on the import path.
    - Done: slice 6. `paddock export VHOST [--from BACKUP] [--out FILE]` calls the root-only `vhost.export`, a job: without `--from` it backs the vhost up by hand first, then packs that full backup, which must hold files and, where the vhost had databases, their dumps, into `<location>/exports/<vhost>-<time>.tar.gz` (`root:root 0600`, folder `0700`, within the free-space floor, never overwritten). The archive is the backup layout with `settings.json` first and the manifest last; its settings add the SFTP account's and DB users' password hashes, read at export time, and an uploaded certificate's chain and key, while the backup folder's own `settings.json` stays without them. The manifest drives what is packed, and a file whose size no longer matches it, a link where a dump should be, or a delta fails the export. `--out` hard-links or copies the archive to a new file as root. The backup location accepts its `exports` folder.
    - Done: slice 7. `paddock import FILE --owner NAME` calls the root-only `vhost.import`, a job. It unpacks the export into `<location>/exports/.import-<time>/`, removed afterwards: settings first, the files through the backup snapshot's checks (no path out of `public` and `private`, no entry below a link, modes and limits), dumps only of the vhost's databases, the manifest last with nothing after it, and what was written must match the manifest exactly. `settings.json` is read with unknown fields refused and checked before anything is created: its vhost matches the manifest, the domains are valid and unused here, the PHP version is installed and allowed to the owner, the PHP limits fit the owner's, the databases match the dumps, DB user names and grants, the SFTP account's name and keys, cron jobs, and an uploaded certificate's chain and key for the domains. The vhost keeps its number (`state.ImportVhost`, refused with a conflict when one here has it); then PHP settings, databases, DB users, the SFTP account, the files (unpacked as the vhost's user), the dumps, the password hashes (through `backup.restore-accounts`, so only known accounts and known hash formats), an uploaded certificate and, last, the cron jobs. A failure tears the half-imported vhost down without telling its owner. The result notes what the export lacked, such as a DB user's hash.
    - Done: slice 7b. `--renumber`: when a vhost here has the export's number, import refuses and names the flag; with it the vhost takes the next free number, its databases, DB users and SFTP account get the new ID and the password hashes follow them, and each dump streams through `mariadb.Renumber`, which renames the old ID's backticked identifiers (`` `v00012_app` `` and the definer `` `v00012`@`localhost` ``, not a bare ID) so views and routines name the new ones. The result lists the renames for the site's configuration, the export's files (up to 20, each up to 1 MB) that name the old ID, and cron jobs whose arguments do. Go's flag package takes `--flag` and `-flag` alike; the help and docs of export and import write two dashes.
    - Acceptance: a vhost with a database moves between two VMs with no data loss and under one minute of read-only time.
- [ ] **T2.8b Site mail gateway.** Sites' `mail()` sends through the T2.8 relay: each FPM pool and cron job fixes `sendmail_path` to `paddock sendmail`, which passes the message over one socket shared by every site to an unprivileged gateway service; the gateway identifies the site by the caller's uid from `SO_PEERCRED`, checks, spools and logs each message, and forwards it through the relay.
    - Decided: only an admin turns a site's mail on or off; the log keeps full recipient addresses for its retention (30 days by default); one server-wide relay, no per-owner relays; owners get `max_mail_per_hour` 100 and a daily cap of 500 by default.
    - Checks: the site's mail is on; From and envelope sender are at the site's own domains; size and recipients within the server's limits; the owner's hourly and daily limits (over them, mail is deferred, not dropped); no bare CR or LF in headers; only the sendmail flags PHP uses (`-t`, `-i`, `-f`).
    - Why: PHP's default `sendmail` cannot work in a site's sandbox, since Postfix's `postdrop` is setgid and the units set `NoNewPrivileges=yes`.
    - Slices: (1) relay settings, done under T2.8; (2a) the site switch and owner mail limits; (2b) `paddock sendmail`, the socket, the gateway service with its checks, spool and log, and `sendmail_path` for the PHP pools and cron jobs; (3) the site mail log, dashboard tile, Status columns, events and the switch in the panel; (4) T3.3's port blocks.
    - Done: slice 2a. Sites' mail is off until an admin turns it on (`vhosts.mail_enabled`, migration 31); `vhost.mail.set` is admin-only, refuses redirect vhosts and is audited, and `vhost.get` and `vhost.list` show the switch. Owners have `max_mail_per_hour` (100) and `max_mail_per_day` (500), existing owners included, in the limits form, the owner defaults and `paddock owner-defaults`. An imported site arrives with mail off: the switch is not in the exported settings, so the receiving server's admin decides.
    - Done: slice 2b. `paddock mailgw` runs as `paddock-mail` (`paddock-mailgw.service`, which the agent's unit wants, so an upgrade starts it) and listens on `/run/paddock/mail/gateway.sock`; it refuses a uid that is no site, or a site whose mail is off, before reading anything, and keeps its queue and log in `/var/lib/paddock/mail/mail.db`. `/usr/libexec/paddock/sendmail` links to the binary; PHP-FPM pools set it as `sendmail_path` with `mail.add_x_header` on, cron jobs pass both with `-d`, and both see the socket's directory read-only in their sandbox; the backend Apache and one-off commands do not. The agent writes `/etc/paddock/mailgw.json` (root:paddock-mail 0640, as it holds the relay password) after every operation that may change something, and at start, when its content differs: the relay, each PHP site's uid, domains and whether it may send (mail on, site active, owner enabled), each owner's limits, and the message limits (10 MiB, 50 recipients, 10,000 queued, 30 days of log). SELinux labels the socket's directory `httpd_var_run_t`, which site PHP, as `httpd_t`, may write sockets in.
    - Deferred: checks on the VM (a site's `mail()` reaching the relay under SELinux, cron jobs, the refusals); `mail.db` is not in the server backup, so a server restore starts with an empty queue and log.
    - Done: the switch from slice 3. The vhost page has a Mail part (its own tab since T1.21's tabs): everyone sees whether `mail()` is on, and an admin acting as no owner turns it on or off there, with the admin window or a code, and is told when no relay is set, since messages would wait. An admin acting as an owner sees what the owner sees.
    - Done: the mail log from slice 3. Each site has a Mail log page, linked from the Mail part, that its owner and collaborators granted the site can read: newest first, 50 a page, filtered by status, with each message's recipients, sender, script, attempts, next try and the relay's reason. The agent asks the gateway over its socket (`vhost.mail.log`), which answers log queries from root only and takes no mail from root, so `mail.db` stays the gateway's alone.
    - Done: the rest of slice 3. The admin dashboard has a Mail tile (sent and failed in 24 hours, waiting and held by owner limits, red when the gateway does not answer or the relay fails, amber with failures or held mail, "No relay set" without one), the Status page a Mail column (on or off, with each site's counts and a link to its log), and the vhost page's Mail part the site's counts. The agent reads these with `mail.summary` (admins) and `vhost.mail.summary` (the site's owner and collaborators), and every minute raises each mail event once until it clears: the gateway not answering at two checks in a row, a minute apart (an upgrade restarts it, its socket missing for seconds) and back, the relay failing and working again (admins), an owner's limits holding messages, and 10 or more refused messages from one site within an hour (the owner's users and admins).
    - Done: the Mail column in every vhost table. The vhosts list and an owner's page show it like the Status page, from one shared cell: on, linked to the site's mail log, or off, with the last 24 hours' counts, and a dash for a redirect. `vhost.mail.counts` gives the counts for the sites the caller sees in `vhost.list`: every site for an admin, an owner's own, and a collaborator's granted ones.
    - Done: fixes found on the way. A relay that cannot be reached, secured or logged in to (`mailer.ErrRelay`) no longer fails messages as if they were refused: they wait, and the pass stops at the first such error. A failed QUIT after the relay accepted a message no longer sends it again.
    - Done: slice 4, the port block. The agent writes Paddock's firewall rules at each reconcile, so at its first start after an upgrade, checks them with `nft -c` and loads them through `paddock-nft.service`, which bootstrap no longer installs; it puts the previous file back if either step fails. Every vhost and owner account UID is refused on port 25 with a TCP reset, counted, and logged as `paddock-smtp-blocked:` with the UID at most six times a minute. Ports 465 and 587 stay open to the firewall, so a site may use an outside mail service with its own login; SELinux kept them shut to PHP in `httpd_t` until the agent turned on `httpd_can_sendmail` (below); per-site egress rules are T3.3.
    - Checked on the VM (0.51.0): the agent loaded the rules at its first start after the upgrade, with no bootstrap rerun; a vhost user's connection to a mail server on port 25 was refused at once and logged with its UID and counted, while root still reached the server, so the provider does not block port 25 and the rule is what stops sites. A name with IPv6 addresses also fails over IPv6, which has no route on that server.
    - Done: the Mail column of the vhost tables and the Status page shows two pills, `mail on`/`mail off` for `mail()` and `external on`/`external off` for the site's own connections to outside mail services, which are off when the site is blocked or the server-wide setting is off. On links to the mail log, off to the site's mail setting, and the sent, failed and waiting counts are pills that open the log filtered to them.
    - Done: an admin can block one site's own connections to outside mail services on 465 and 587 from its page, for example a hacked site's; sites are allowed by default, and `mail()` is not affected. `vhost.mail.direct.set` stores the choice (`vhosts.direct_mail_blocked`, migration 36) and has the firewall refuse the site's UID, which also cuts connections already open; if the rules fail to load, the choice is put back. Attempts are logged like those to port 25 and show on the site's Mail log page.
    - Done: the site's Mail log page counts the connections its code opened to outside mail servers itself on 465 and 587, today (UTC) and in the last 30 days. Only connections can be counted: they are encrypted, and one can carry many messages. The firewall counts a connection once, when it is answered, since a refused or unanswered one retries, and marks it in conntrack (bit `0x40000000`). Every minute the agent reads the set with `nft -j` and adds what each counter grew by to `mail_direct` (migration 35); a counter lower than at the last read was reset when the rules were loaded, so a reload loses at most the minute before and the minute after it. `vhost.mail.direct` serves a site's counts to its owner and the collaborators granted it.
    - Done: the site's Mail log page shows its blocked direct connections in their own section above the messages: when, to which mail server, and on which port, newest 20 of those kept. Every minute the agent reads the firewall's new `paddock-smtp-blocked` kernel log lines (`journalctl _TRANSPORT=kernel --grep` from a stored cursor, the newest 1000 when there is none or it cannot be sought to) and stores those of vhost and owner account UIDs in `mail_blocked` (migration 34) for 30 days, a line read twice stored once; `vhost.mail.blocked` serves a site's to its owner and the collaborators granted it. The page says the firewall logs at most six a minute, so there may have been more. An owner account's attempt, which its SFTP-only login cannot make, raises a `mail_owner_blocked` event for admins only, once a day per account; the Status page and dashboard do not show attempts yet.
    - Done: sites may reach outside mail services. RHEL leaves `httpd_can_sendmail` off, so SELinux denied PHP (`httpd_t`) every connection to `smtp_port_t` (25, 465, 587), and only the gateway could send, which a site's PHPMailer showed on the VM as "Permission denied" to port 587. An admin switch on the Settings page, Outside mail services, on by default, decides it: the agent stores it and sets the boolean to match at each reconcile and on a change (`mail.ports.set`, a job), with `setsebool -P` only when the two differ; Paddock's firewall still refuses 25 either way. This lets any site send around the gateway's limits and log through an outside service with its own login; to revisit with per-site egress rules (T3.3).
- [ ] **T2.9 Package signing.** Signing key held outside GitHub or in a protected `release` environment with required reviewers; `rpmsign --addsign` for RPMs, detached signature for `repodata/repomd.xml` and `SHA256SUMS`; public key `RPM-GPG-KEY-paddock` on Pages with its fingerprint in `README.md` and pinned in `bootstrap.sh`; repo file switched to `gpgcheck=1`, `repo_gpgcheck=1`. Existing servers switch when `bootstrap.sh` is rerun.
    - Acceptance: a tampered RPM or repository metadata fails `dnf install` on a test VM.
- [ ] **T2.10 Security review.** External review of agent and panel; fix findings before phase 3.
- [ ] **T2.11 Cron jobs.** Owners schedule PHP scripts per vhost, within `max_cron_jobs`.
    - Done: a job is a script path inside the vhost plus arguments (no shell), and a schedule of `every Nm` (1, 2, 5, 10, 15 or 30), `hourly at :MM`, `daily at HH:MM` or `weekly on Day at HH:MM` in the server's time zone; the agent builds `OnCalendar=` itself, and arguments admit no character systemd would split, unquote or expand. Each job is `paddock-cron-<vhost>-<id>.service` and `.timer`: the service runs the script with the vhost's PHP CLI as the vhost user, in the vhost's sandbox and the owner's slice, with the pool's PHP settings and DB environment, stops a run after an hour, and logs to the journal; runs at least 5 minutes apart get a fixed random delay of up to 30 s. Disable and suspend stop a vhost's jobs, enable and resume start them, a PHP switch or new PHP settings rewrite them, delete removes them, and reconcile restores them. The vhost page lists jobs with their schedule, next run, last run and result, and offers Run now, Pause, Resume, Edit, Delete and a log page with the journal's last 50 lines.
    - Done later: an Edit page per job changes its schedule, script and arguments in place through `cron.update`, keeping its ID, log and paused or running state.
    - Deferred: checks on the VM.
- [x] **T2.12 Site archives.** Owners upload one archive over SFTP and extract it, or export their site as one, since many small files upload slowly.
    - Done: each vhost has a `transfer/` directory. `files.extract` unpacks a `.zip`, `.tar`, `.tar.gz`/`.tgz` or `.tar.bz2` from it into `public` or `private` or a folder inside them, merging (overwriting files with the same path) or replacing (unpacked into a staging folder beside the target, then swapped in, so a failure leaves the site as it was). Unwrap, ticked by default, extracts the contents of the only folder an archive holds, such as `wordpress/`, rather than the folder; an archive with a file, a link or a second folder at its top is extracted as it is, and links are checked against the paths they get once unwrapped. `files.export` packs `public` or `public` and `private` into `transfer/<scope>-<time>.tar.gz`; archives can be downloaded (a file the agent opened, §4) and deleted. Both run `paddock transfer` through `systemd-run` as the vhost user, in the vhost's sandbox and its owner's slice at nice 10 and idle IO, so an archive can only write what that user could upload, and the work counts against the owner's limits; the subcommand refuses root. An archive is read in full before anything is written and refused if an entry has an absolute path or `..`, is a link pointing outside it, a hard link, a device or a FIFO, or if it holds more than 200,000 entries or more than the owner's disk limit (at most 20 GB); every write goes through an `os.Root`, existing links at an entry's path are replaced rather than written through, and modes become 0644 or 0755 without setuid. The target is relabelled with `restorecon` afterwards. Both refuse while the owner is over their disk limit and share the busy mark of database imports and exports. Extract, download and delete need step-up.
    - Verified on the VM (0.12.2, 2026-12-02): export after the SELinux rule for `systemd-run --pipe`; download and delete of archives; extract with Unwrap put WordPress's `latest.zip` straight into `public`; extract with Replace swapped the folder's contents.
    - Done: the helper words a failed file operation as the action, the path and the cause ("could not create folder public/shop.paddock-new: the site's disk quota is used up") instead of the system call `os.Root` reports, such as `mkdirat`.
    - Deferred: `.tar.xz` (needs a module outside the allowed list).
- [x] **T2.13 Database server page.** §18: the admin page, its actions and settings, and `paddock db`.
    - Slices: (1) the read-only page of §18.1 and the link from the status page's MariaDB tile; (2) restart and `mariadb-upgrade` (§18.2); (3) the settings of §18.3 with the `max_connections` warning; (4) the slow query log (§18.4); `paddock db` grows with each slice.
    - Done: slice 1. `db.server.status` reads the service state, version, upgrade check, status counters and variables, each vhost's databases and its DB users' connections (counts and the longest one's time, no query text), and the free space by the data directory; a stopped service is not queried, and one that does not answer is reported as such. `db.server.log` returns the journal's last 100 lines. Both are admin operations that root may call. The admin page `/admin/database` shows them, linked from the status page's MariaDB tile, which stays for admins with "not answering" when the version cannot be read; `paddock db status` prints the same for root.
    - Done: slice 2. `db.server.restart` restarts `mariadb.service` (or starts it when stopped) as a job and waits up to a minute for it to answer; the page asks for confirmation. `db.server.upgrade` runs `mariadb-upgrade --silent` only while the check asks for it, refusing otherwise, and checks again afterwards; the page offers it in the upgrade banner. `paddock db restart [-yes]` and `paddock db upgrade` call the same operations.
    - Done: slice 3. `db.server.settings` reads the six settings' current values, the saved ones and their ranges, the server's memory with a suggested buffer pool of a quarter of it, and the most connections one owner's DB users could hold together; `db.server.set` checks a value against its range, writes `/etc/my.cnf.d/paddock-tuning.cnf`, applies it with `SET GLOBAL` (restoring the file if MariaDB refuses) and records it, and an empty value resets it to MariaDB's default. The page lists them in one form whose Save applies the changed ones, with an optional restart afterwards, and warns when one owner could take every connection; `paddock db settings` and `paddock db set [-restart]` do the same as root.
    - Done: slice 4. `db.server.slowlog` asks MariaDB where the slow query log is, reads it only inside the data directory and without following a link, and returns the last 50 entries of its final megabyte, newest first: time, DB user, database, query and lock time, rows sent and read, and the statement cut at 2000 bytes. The page lists them for admins, says when the log is off, and `paddock db slowlog` prints them. Every 10 minutes the agent empties the log once it passes 100 MB; MariaDB appends, so it carries on at the start.
    - Changed after a real host: the restart first needed a TOTP code with the request even while the admin window was open, unlike every other admin action; it now takes the window like the rest. Admin pages also hide their TOTP fields while the window is open. Pages made only of reads (the vhost page, PHP, Settings) load without it, so they ask the agent and show the field while it is closed.
    - Verified on the VM (0.17.1, 2026-12-04): the page's health, load, vhost table and journal; restart and `mariadb-upgrade` from the page and the CLI, the restart taking the open admin window; the settings applied at once and kept in `paddock-tuning.cnf`, Save with a restart, and a reset to MariaDB's default; the slow query log listed on the page and by `paddock db slowlog`; no code fields on the admin pages while the window is open.
    - Changed after a real host: MariaDB on EL 9 writes to `/var/log/mariadb/mariadb.log` (`log-error` in `/etc/my.cnf.d/mariadb-server.cnf`), so its journal held nothing for the page to show. The page now reads that file's tail, from the platform layer's path rather than from MariaDB, so it still shows while MariaDB is down, and keeps the journal's lines below it when there are any.
    - Done: the error log has Refresh and Follow, as the vhost logs do: `db.server.log` returns a cursor, and `db.server.log.follow.start` (audited) and `db.server.log.follow` (quiet) read what was written after it, starting again from the top when logrotate replaces the file. The agent reads `/var/log/mariadb/` as a read-only log folder, never writing there, and takes the log only as a regular file with one link owned by the folder's owner or root. The journal has its own section below.
    - Done: listen addresses. MariaDB can listen on extra IPv4 addresses, each opened in firewalld to its own source networks, from the database server page (see `db.listen.set`). An admin can then allow an extra DB user remote access (see `dbuser.remote.set`), on the user or with Allow remote access when creating it; owners and collaborators create local users only, and primary users stay local. MariaDB 10.11 matches account hosts only as IPv4 address/netmask, so IPv6 is left out.
    - Deferred: IPv6 listen addresses and networks. In every MariaDB branch checked (10.11, 11.4, 11.8 and the unreleased `main`), an IPv6 client is matched only by comparing its address as text with the account's host pattern, with no prefix length or netmask, and the address is written in its shortened `::` form, so a pattern cannot stand for a network. Listening and firewalld would work with IPv6; signing in is the blocker. The option that works in every version is an allowlist of exact IPv6 client addresses, each written in that shortened form.
- [ ] **T2.14 Owner account and library.** §19: one SFTP account per owner reaching all of their vhosts through ID-mapped mounts, and one read-only PHP library opted in per vhost.
    - Slices: (1) on the VM, an ID-mapped mount of a vhost tree into a test owner's jail on 9.4 and the newest 9.x: SFTP login, read, write and rename through `internal-sftp`, files landing as the vhost user with their SELinux labels and in the vhost's XFS project, and the sysctl back at 0; (2) the `o<owner>` user, jail and mounts in the agent, rebuilt at start and kept in step with vhost create, delete and domain change, with the root CLI to create and remove the account; (3) the Account page with password and keys; (4) the library folder, its XFS project, the per-vhost setting and the read-only bind, hidden `/srv/lib` and `open_basedir` in pool, backend and cron units; (5) upload and extract into the library; (6) backups, then export and import of the library.
    - Status: slice 1's check was `poc/12-idmap.sh` (now only in git history), a standalone script for an EL9 server where `bootstrap.sh` has run. First run on the VM (AlmaLinux 9.9, kernel `5.14.0-741.29.1`, OpenSSH 9.9p1, 2026-12-06): through the ID-mapped mount the owner read, wrote, renamed and made folders over `internal-sftp`, and every new file kept the vhost user, the expected SELinux label and the vhost's XFS project, with no denials; the limit at 0 refused root, and the namespace was freed once its holder ended. The second mount's window was refused because the probe's own namespace was still being freed; with a retry the rerun passed every check, the window refused once. 9.4 was not tested. Results in `docs/poc-results.md`.
    - Done: slice 2a. `owner_accounts` and `owner_account_keys` in `state.db` (migration 15). The root-only `owner.account.create` makes the account `o<owner>` (owner IDs 1 to 99999, UID 1000100000 + ID) in `paddock-sftp`, and in `paddock-locked` while the owner is disabled, with its empty jail `/srv/jail/o<owner>` (`root:root 0755`), keys, login slice with the owner's limits and masked `user@`; every step is undone on failure. `owner.account.delete` locks it, ends its sessions and removes the jail (refused while anything is mounted below it), user, group, mail spool, keys and slice, and a rerun finishes an interrupted delete. Disabling or enabling the owner locks or unlocks the account too, reconcile restores its jail, keys, slice and lock, and an owner with an account cannot be deleted. `paddock owner-account create OWNER [--key FILE]` and `remove OWNER` call them as root. `bootstrap.sh` fences subordinate ID ranges from 1000000001 to 1000199999. The mounts are slice 2b.
    - Done: slice 2b. `system.IDMapper` makes each mount with `open_tree`, `mount_setattr` and `move_mount`, in a user namespace held by a `/usr/bin/cat` child; the limit window is the live owner-jail mounts plus one, retried for 5 seconds while the kernel frees an earlier namespace, and closed to 0 afterwards and at every agent start. The jail gets a folder per active or suspended vhost, named after its primary domain, at account create (undone with the account on failure), agent start, vhost create or import and reconcile; vhost delete and account delete unmount first. Not yet run on a VM.
    - Done: slice 3. The `owner.account` operations are owner operations that root may call too: `get`, `create` and `delete` (jobs), `password` and `key.add`/`key.remove`. An owner reaches only its own account by owner ID; only root names an owner. Create from the panel needs a password or a key; the password reaches `chpasswd` on stdin only, and an added key raises the key-added notification. The SFTP page shows the account, connect commands, host key fingerprints and folders; the vhost page's SFTP section points to it. Every form needs a recent sign-in, and the password forms are not replayed after one.
    - Done: slice 4a. `owner_libraries` in `state.db` (migration 16). The owner operations `owner.library.create` and `owner.library.remove` (jobs) create or remove `/srv/www/lib/o<owner>` with XFS project 100000 + owner ID limited to `disk_mb`, labelled by `restorecon`, and bind it at `lib/` in the owner's jail; creating needs the owner account and an owner under its disk limit, and undoes every step on failure; removing unmounts it, archives it for 7 days and releases the project. The usage scan adds the library to the owner's total and freezes it with the vhosts; reconcile restores its folder and limit; the jail sync, and so agent start, mounts it. The SFTP page's Library section creates and removes it. The per-vhost setting is slice 4b.
    - Done: slice 4b. `vhosts.library` (migration 17) and the owner operation `vhost.library.set` (job), which needs the owner's library to turn the setting on and applies it by reconciling the owner. The FPM pool's sandbox drop-in and each cron service get the hidden `/srv/lib` and the read-only bind, and their `open_basedir` the library path; the backend Apache and one-off commands such as archive extracts do not. Removing the library turns the setting off on every vhost that reads it first, and its confirmation names them; the SFTP page lists the readers. Not yet run on a VM.
    - Done: slice 5a. The library's transfer folder, made with the library and by reconcile for older ones, and removed with it; mounted at `lib-transfer/`. The owner operations `owner.library.archives.list`, `.open` and `.delete`, and the jobs `owner.library.extract` (into the library or a folder in it, merge or replace, unwrap) and `owner.library.export` (`library-<time>.tar.gz` in the transfer folder) run the helper with `-dir /srv/www/lib -roots o<owner>` under the library sandbox; they need the owner account and an owner under its disk limit. The panel part is slice 5b.
    - Done: slice 5b. The Library section of the SFTP account (owner page and admin owner page) lists the archives in `lib-transfer/` with Download and Delete, extracts one into the library or a folder in it (Replace, Unwrap a lone folder), and exports the library. Download, Delete and Extract need step-up, as for a vhost's files.
    - Done: slice 6a. Library backups as above: `backup.run`, `backup.list` (owners see their own library's), `backup.status` and `backup.summary` take the item `library-o<owner>`; plans of all vhosts or of named owners with files cover their owners' libraries; the Backups page lists the library with Back up, and `paddock backup run|list` accept it. The backup location may hold the libraries' `o<owner>` folders. Restore and download are slice 6b, export and import 6c. Not yet run on a VM.
    - Done: slice 6b. `owner.library.restore` and `owner.library.backup.download` (jobs; owners on their own library, admins and root on any) as in §19.4, with Extract's in-place replace and the helper's `-transfer` folder for spooling and saving; opening a backup checks that its manifest names the item. The SFTP page's Library section, for owners and on the admin owner page, lists the library's finished backups with Download and Restore. Not yet run on a VM.
    - Done: slice 6c. Export and import of the library as in §19.4: `vhost.export` takes `library` (an owner name), `vhost.import` takes either kind of archive, `UnpackExport` takes a library's files below the folder its settings name and checks that the manifest names the same library, and vhost exports carry `reads_library`. Not yet run on a VM.
    - Acceptance: the owner account lists, reads and writes every vhost of the owner and the library, and its files land as each vhost's user; a vhost's own account sees only that vhost; two vhosts of one owner include the same file from the library and neither can write to it; a vhost without the setting and a vhost of another owner cannot read it; `user.max_user_namespaces` reads 0 after each step, on the VM, through SFTP, PHP and cron.
- [ ] **T2.15 Redirect vhosts.** §20: a vhost that only redirects its domains to a URL with 301 or 302, keeping the requested path or not.
    - Slices: (1) state, rendering and agent operations; (2) the New vhost form's choice, and the vhost page and lists for a redirect.
    - Done: slice 1. Migration 18; `validate.RedirectURL` and `RedirectCode`; `render.NewRedirectVhost`, which only `Front` and `CertPaths` accept; `vhost.create` with `redirect` writes only the front config and undoes the record on failure; the owner operation `vhost.redirect.set` rewrites it; disable, suspend, resume, aliases, certificates, reconcile and delete handle a redirect by its front config alone; site operations answer `conflict`; the owner jail, owner account folders, usage, backup status and plans, health units, MariaDB loads and account restore pass over redirects. Not yet run on a VM.
    - Done: slice 2. The New vhost form asks for the kind: a site, with PHP version and database, or a redirect, with target URL, 302 (the default) or 301, and Keep the requested path (checked by default); the panel's script hides the other kind's fields, and the server ignores them when sent. A redirect vhost's page shows its Redirect section first, with the same fields, then Domains, Certificate and Delete, and none of a site's sections or the Logs button; the page asks the agent for none of their data. Vhost lists show `redirect 301` or `redirect 302` in the PHP column, and the status page's health table shows a redirect as having no units.
    - Acceptance: on the VM, a redirect vhost with an ACME certificate answers 301 or 302 to its target over HTTPS, with and without the path, its aliases too; disabling it answers 503; deleting it leaves no file behind; the owner's other vhosts and SFTP account are unaffected.
- [ ] **T2.15a Private space for redirect vhosts.** §20: an optional folder a redirect's own SFTP account reaches, for files kept with a domain that serves nothing.
    - Slices: (1) state, rendering and agent operations; (2) backups of the folder; (3) the switch and SFTP section on the redirect's vhost page.
    - Done: slice 1. Migration 25; `render.Vhost.WithStorage`, which lets `UserSliceDropIn`, `JailMount` and `AuthorizedKeys` accept a redirect; the owner operation `vhost.storage.set` builds the space with every step undone on failure, and takes it down so a failed run can be repeated; the SFTP account operations take a redirect with its space on; delete, owner jail and account folders, owner disable, usage, account restore and reconcile include it; `vhost.list` reports `storage`. Not yet run on a VM.
    - Done: slice 2. `backup.run`, backup plans with files, `backup.vhost`, `backup.summary`, `backup.restore` with `private`, `backup.download` and the `files.archives` operations that hand the download over take a redirect with its space on; its backup streams `private/` only, through `render.SandboxProperties`, which now accepts it and leaves out the FPM socket directory. Without the space they still answer `conflict`. Not yet run on a VM.
    - Done: slice 3. A redirect's vhost page has a Private space section: off, it explains the space and offers Turn on; on, it names `<domain>/private/` and offers Turn off, which asks for a fresh step-up and warns, in two sentences, that the files, SFTP account and keys are removed and that only backups, if any, keep a copy; it promises nothing else about the files. Only the owner's primary user and admins see the buttons; the routes refuse collaborators before the agent is asked. With the space on, the page adds Files (backup copies to download or delete; no extract or export), Backups and SFTP access, worded for a folder that is not served; it shows no PHP, cron jobs, databases or logs. The restore page offers `private/` alone and no databases, and vhost lists show `redirect 302 + files`. Not yet run on a VM.
    - Acceptance: on the VM, turning the space on lets the redirect take an SFTP account that sees only its domain's folder with `private/` in it, while the redirect still answers; the owner's SFTP account shows the folder; turning it off ends open sessions and leaves an archive and no user behind; a backup of the folder restores it and downloads.
    - Deferred: `paddock export` and `paddock import` of redirect vhosts. Export refuses a redirect, and an archive's `settings.json` has no fields for a redirect's target, code, keep-path or private space, so import always makes a site. Moving a redirect means recreating it by hand and copying its `private/` files from a backup download or over SFTP.
- [ ] **T2.16 Temporary names.** §21: serve a site under a random name on a dedicated temporary domain until its own domains are ready.
    - Slices: (1) state, rendering, reservation and agent operations; (2) the admin setting and the site's switch in the panel.
    - Done: slice 1. Migration 26; `tempdomain.get` (owners), `tempdomain.set` (admins), `vhost.tempname.set` (owners and admins, not collaborators); `render.Vhost.WithTempName` and `ServedNames`, and `Front` serving the temporary name alone; the temporary domain reserved on every path that reserves the panel's hostname, and kept apart from phpMyAdmin's; certificate status, summary, log and expiry warnings following the temporary name. Not yet run on a VM.
    - Done: slice 2. A Settings page under Server, for admins only (`server.settings`), sets and clears the temporary domain, explains the dedicated domain and wildcard DNS record it needs, and lists the sites on a temporary name in place of the form while any are. A site's Domains section offers Use a temporary name once a domain is set, and while one is on names it and offers Use own domains, warning that their DNS must point here first; only the owner's primary user and admins see the buttons, and the routes refuse collaborators before the agent is asked. Vhost lists mark a site on a temporary name. Redirects get neither. Not yet run on a VM.
    - Deferred: one wildcard certificate for the temporary domain, which would keep temporary names out of Certificate Transparency logs and off the rate limit. Let's Encrypt issues wildcards only over DNS-01, so it waits for either an uploaded wildcard certificate or DNS provider integration.
    - Acceptance: on the VM, with a wildcard DNS record for the temporary domain, ticking a site serves it at its temporary name over HTTPS with a Let's Encrypt certificate while its own domains answer the catch-all; unticking serves its own domains again and requests their certificate.
    - Done later: the Status page marks a site on a temporary name with the same pill as the vhosts list, its title naming the temporary name; `server.health` carries it.
- [ ] **T2.17 App vhosts.** A vhost that runs one uploaded Linux program behind the front Apache instead of PHP, set up by admins only. No containers: they need user namespaces or root images, and their own network bypasses the per-UID mail rules.
    - Slices: (1) a trial on a real server; (2) state, rendering and agent operations; (3) the panel. The first real program has not been tried on the server; `vhost.app.restart` names what it lacks.
    - Trial: a stand-in program passed on AlmaLinux 9.9 (kernel `5.14.0-741.27.1`, systemd 252) with Paddock 0.56.1, 2027-01-02: it ran in the site sandbox in its own permissive SELinux domain, and only `apache` reached its port.
    - Design: §22.
    - Port hijack: another tenant could take the port while the program is down. SELinux stops `httpd_t`, so web PHP cannot; cron jobs run as `unconfined_service_t`, so their units get `SystemCallFilter=~listen`. An nftables rule on the UID that answers is not enough: SYN cookies and closed sockets carry no UID, and a listener with an empty queue got 11 of 12 visitors past it.
    - Decided: Landlock keeps an app off the port of another that is down. Checked on AlmaLinux 9.9 and on a 6.18 kernel, where MPTCP sockets escape Landlock's TCP rules, hence the seccomp filter.
    - Done: slice 2. Migration 37 (the kind `app`, `vhost_apps`); `internal/applaunch`; `paddock app run` and `check`; the unit, environment file, front and firewall rules; the SELinux domain and port type; the operations of §22; suspend, resume, reconcile, delete, backup, restore and health for apps. `TestAppVhost` passed on AlmaLinux 9.9 on 2027-01-02, and an app started by itself after a reboot.
    - To do: slice 3, the panel. Until then nothing offers app vhosts.

## Phase 3: extensions

- [ ] **T3.1 Passkeys.** WebAuthn registration and login.
- [x] **T3.2 Collaborators.** Invited users restricted to selected vhosts.
    - Decided: every user of an owner other than its primary user (§11.1) is a collaborator, and admins add them on the owner page; owners add their own with T2.6a. Collaborators are the restricted kind: each is granted chosen vhosts and sees no others; they cannot create or delete vhosts, manage the owner's SFTP account, library or owner-wide settings, or manage users. Only the owner's primary user manages them on the owner's side, once owners can invite (T2.6a).
    - Grants live in `state.db` and the agent checks them on every call, as it checks owner limits. The agent takes the calling user's ID on the panel's word, as it does for owners, so this guards against a panel page that forgets a check, not against a compromised panel, which could claim to be the primary user.
    - Done (slice 1): every user but the primary one is a collaborator, existing extra users included. The agent keeps a copy of each owner's users (`owner_users`, `owners.primary_user_id`, synced by `owner.users.sync`) and grants (`collaborator_grants`). Each owner operation states a collaborator rule (`agent.Collab`) and the dispatcher applies it: per-vhost operations need a grant for the vhost they name, and look missing otherwise; `vhost.list`, `cert.summary` and `backup.summary` leave out vhosts not granted; owner-wide operations (vhost create and delete, the owner's SFTP account and library, owner settings, the access account's password) are refused; `job.get` shows a collaborator only their own jobs. phpMyAdmin sign-on is per vhost, so it follows the grants. On a granted vhost a collaborator adds and removes only their own SSH keys (`ssh_keys.added_by`): their keys leave `authorized_keys` while they are disabled and are deleted when they are removed or lose the vhost. A vhost export carries no collaborator keys. Until the panel first syncs an owner, its users keep full rights. Admins grant vhosts per collaborator on the owner page.
    - Done (slice 2): the panel shows collaborators only what they can use. A permission for the owner-wide pages and actions (`owner.account`: creating and deleting vhosts, a vhost's SFTP account and password, the library switch, the owner's SFTP page) is one collaborators lack, so those routes answer 404 and their controls are hidden. On a granted vhost a collaborator adds SSH keys and removes only their own; their dashboard skips the owner's limits and totals and shows their one site directly when they have one.
    - Done: a change that drops a line from a vhost's or an owner account's `authorized_keys` (a collaborator disabled, removed or losing the vhost, any key removed, or reconcile taking out a key added by hand) ends that account's SSH sessions, since sshd checks keys only at login. Every session on the account runs as its one UID, so all of them end and the others log in again.
    - Done: `max_collaborators` among the owner limits (§5), default 3 (migration 33). `owner.user.create` refuses a user beyond it with `limit_exceeded`, counting the users besides the primary one in the agent's copy, disabled ones included; lowering it leaves existing users alone. The owner page shows the count against the limit, and the owner and default limits forms and `paddock owner-defaults` set it.
- [ ] **T3.3 Egress rules.** Per-vhost nftables `meta skuid` allowlists and mail port blocks.
    - Done under T2.8b: port 25 is refused to every vhost and owner account UID.
    - Revisit: `httpd_can_sendmail` is on for every site (T2.8b), so any site's PHP reaches outside mail services on 465 and 587. An admin can block single sites (T2.8b). Per-site egress rules should decide which sites may, and whether the boolean can go back off with nftables allowing chosen sites instead.
- [ ] **T3.4 SELinux module for Paddock.** Confine agent and web instead of `unconfined_service_t`.
    - Starting point: `deploy/selinux/paddock.cil` already lets `httpd_t` connect to any `unconfined_service_t` Unix socket, for the ACME challenge socket. Narrow that rule to the web domain. It also lets `system_dbusd_t` write to any `unconfined_service_t` pipe, for the transfer helper's `systemd-run --pipe`. Narrow that one to the agent domain.
- [ ] **T3.5 AlmaLinux 10.** EL 10 platform implementation, el10 RPMs, phase 0 checks repeated on EL 10, `paddock os-upgrade prepare` and `finish` per §16.1, rehearsal on a snapshot.
    - Acceptance: a fresh EL 10 install passes the integration suite; an EL 9 test server with three vhosts on different PHP versions upgrades in place and passes the red-team checks afterwards.
- [ ] **T3.6 Admin-chosen PHP extensions.** Keep a fixed base that every PHP version installs (`fpm`, `cli`, `mysqlnd`, `opcache`, and the framework baseline `mbstring`, `xml`, `intl`, `pecl-zip`, `gd`), and let an admin add extras per PHP version from a reviewed allowlist (for example `bcmath`, `pecl-apcu`, `sodium`, `gmp`, `soap`, `pecl-imagick-im7`). The agent installs only allowlisted names, never free text, since they are `dnf` package names run as root. `state.db` records the extras per version; reconcile and a re-run of install keep them. Removing an extra warns that applications using it break, then reloads the version's running FPM masters. Owners see the extensions their vhost's version has.
    - Acceptance: an admin adds and removes an extra for one version; its active vhosts load it after the reload without a restart; a name outside the allowlist is refused; a failed add leaves the version's other packages installed.
    - Done ahead of the rest: SQL Server support (`sqlsrv`, `pdo_sqlsrv`) as one server-wide switch on the PHP page rather than per version, since it needs Microsoft's ODBC driver and license once per server (`php.sqlsrv.set`, §4). The per-version picker can take it over later.
