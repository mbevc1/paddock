# Paddock

Paddock is a hosting panel that runs PHP sites in vhosts that cannot see or touch each other's files or processes. Owners manage several vhosts within limits set by an admin.

Read `docs/plan.md`: part 1 is the full specification, part 2 the task list. Work through the tasks in order unless told otherwise. Where the plan leaves a choice open, use the defaults in §15; ignore §16 (AlmaLinux 10) until phase 3.

## Architecture in one paragraph

One Go binary, `paddock`, runs as two processes. `paddock agent` runs as root, listens only on `/run/paddock/agent.sock` (`root:paddock`, `0660`), verifies callers with `SO_PEERCRED`, and executes a fixed set of typed operations that change the host. `paddock web` runs as user `paddock`, serves the panel over TLS on `:8443` (`:8080` redirects), and calls the agent for every host change. Each vhost gets its own Linux user, its own sandboxed backend Apache and PHP-FPM master (systemd units), and a front Apache that only terminates TLS and proxies.

## Repository layout

```
cmd/paddock/            main: subcommands agent, web, setup, teardown, reconcile, admin, agent-notify, export, import, app, os-upgrade
internal/api/           request/response types shared by agent and web
internal/agent/         socket server, caller checks, op dispatch, audit
internal/agent/ops/     one file per operation group (vhost, php, db, access, cert, owner)
internal/platform/      OS-specific choices keyed on the EL major version (§16)
internal/validate/      name, path, domain, and version validators
internal/state/         state.db access and migrations (agent only)
internal/render/        config rendering; templates embedded from render/templates/
internal/system/        Runner interface for host commands, real and fake implementations
internal/mariadb/       MariaDB admin over unix_socket
internal/web/           HTTP server, routes, handlers, sessions, CSRF, SSE
internal/web/templates/ html/template pages
internal/web/static/    CSS, vendored htmx
internal/auth/          argon2id, TOTP, OIDC, GitHub OAuth2
internal/applaunch/     confines an app vhost's program to its port and checks its libraries
internal/acme/          ACME HTTP-01 client for the panel certificate
deploy/                 systemd units, sysusers, tmpfiles, default configs (sshd, sysctl, nftables, fail2ban, Apache)
packaging/              paddock.spec, bootstrap.sh
.github/workflows/      release.yaml: build, GitHub Release, dnf repository on Pages (unsigned until T2.9)
test/integration/       tests that need a real AlmaLinux VM
test/Vagrantfile        definition of that VM
```

## Allowed dependencies

Standard library first. Only these modules may appear in `go.mod`:

- `golang.org/x/crypto` (argon2, acme, ssh key parsing)
- `golang.org/x/net` (idna: internationalized domain names)
- `golang.org/x/sys` (unix: peer credentials, mounts, xattrs)
- `modernc.org/sqlite` (pure Go SQLite)
- `github.com/boombuler/barcode` (QR codes for TOTP setup; no dependencies of its own)

htmx is vendored as one file in `internal/web/static/`. Ask before adding anything else.

## Security invariants

Never break these. If a task seems to require breaking one, stop and ask.

1. **No shell strings.** Run host commands only through `internal/system.Runner` with an argv slice. Never `sh -c`, never string concatenation into a command. Secrets go to commands on stdin, never in argv.
2. **Validate before use.** Every name, path, domain, and version passes `internal/validate` before it reaches a template, a command, or SQL. Vhost IDs match `^v[0-9]{5}$`.
3. **Paths stay inside their root.** Resolve paths and reject anything outside `/srv/www/<vhost>/` or `/srv/jail/<vhost>/`. Reject symlinks in paths the agent writes to.
4. **The web process never touches the host.** It holds no root privileges, writes no host config, and reaches the system only through the agent socket.
5. **The agent enforces limits and caller rights.** It checks owner limits against `state.db` on every operation and rejects admin operations without a fresh, agent-verified admin TOTP code or an admin window that root opened from the CLI (at most 24 hours), whatever the web process claims. Admin identities and admin TOTP secrets exist only in `state.db`, created by root CLI commands.
6. **Atomic changes with rollback.** Write configs to a temp file in the same directory, validate (`apachectl configtest`, `php-fpm -t`, `systemd-analyze verify`), rename, reload. On failure restore the previous file and reload again.
7. **Escape everything.** HTML only through `html/template`, never `template.HTML` from user input. SQL only with parameters, except MariaDB identifiers, which go through the dedicated quoting and grant-escaping helpers in `internal/mariadb`.
8. **No secrets in logs or errors.** Passwords, tokens, TOTP secrets, and session IDs never appear in logs, audit entries, or error messages.
9. **Every web route declares a permission.** The router refuses to start if a route has none.

## Development rules

- **Never run the agent, `paddock setup`, or `bootstrap.sh` on the development machine.** Host-changing code runs only on a disposable AlmaLinux 9.4+ VM.
- **Unit tests use the fake Runner** and render into a temp directory via the `Root` field on the renderer, so they run anywhere as a normal user.
- **Integration tests** in `test/integration/` carry the build tag `integration`, skip unless `PADDOCK_INTEGRATION=1` is set and they run as root, and run on the VM only.
- **Before finishing a task:** `gofmt -l .` prints nothing, `go vet ./...` passes, `go test ./...` passes.
- **Comments:** only where they explain something the code cannot; keep them short.
- **YAML files** use the `.yaml` extension, workflows included.
- **Plan tracking:** tick the task's checkbox in `docs/plan.md` when its acceptance criteria pass, and note anything deferred under the task.

## Releases

- Never create tags or push releases unless explicitly asked.
- Placeholders `<owner>` in URLs stay as they are until the repository owner is set.

## Commits

- Commit as the git user configured in the repository. Never set or change the author.
- Never add `Co-Authored-By` lines, "Generated with" footers, session links, or any other attribution.
- Follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): summary`, for example `feat(agent): add vhost directory creation`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `revert`; the scope names the area changed (`agent`, `web`, `render`, `bootstrap`, `deps`, ...). Mark a breaking change with `!` after the scope and a `BREAKING CHANGE:` footer.
- Summary in the imperative and lowercase, with the whole subject under 72 characters. The body explains why and names the plan task it advances (`Task T1.4`, no colon; see the Dependabot rule below).
- Dependabot copies the capitalization of its own latest non-merge commit among the last 100 on `main`. If its pull request says "Bump", lowercase the title and squash merge with a lowercase subject: a merge commit keeps "Bump" on `main` and the next pull request copies it. With no such commit to copy, it capitalizes when every recent conventional commit has a colon followed by a capital letter, so write `Task T1.4`, not `Task: T1.4`.
- One task per commit where practical.

## Commands

```
make build                      build ./paddock
make test                       unit tests
make check                      every check: gofmt, vet, lint, shellcheck, unit and bootstrap tests
PADDOCK_INTEGRATION=1 make integration   as root, on the VM only
make rpm RPM_VERSION=0.1.0      on the AlmaLinux build VM only
make help                       all targets
```
