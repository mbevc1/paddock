<img src="docs/assets/logo/paddock-logo.svg" alt="" width="72" height="72" align="left">

# Paddock

Isolated web hosting

<br clear="left">

[![CI](https://github.com/mbevc1/paddock/actions/workflows/ci.yaml/badge.svg)](https://github.com/mbevc1/paddock/actions/workflows/ci.yaml)
[![Pages](https://github.com/mbevc1/paddock/actions/workflows/pages.yaml/badge.svg)](https://github.com/mbevc1/paddock/actions/workflows/pages.yaml)
[![Latest release](https://img.shields.io/github/v/release/mbevc1/paddock)](https://github.com/mbevc1/paddock/releases/latest)
[![License: MPL-2.0](https://img.shields.io/github/license/mbevc1/paddock)](LICENSE)

Paddock is a simple web hosting panel. It runs PHP sites in isolated vhosts: each vhost has its own Linux user, its own sandboxed Apache and PHP-FPM, and cannot see or touch another vhost's files or processes. Owners manage several vhosts within limits an admin sets.

## Architecture

![Paddock architecture: the front Apache proxies to per-vhost sandboxes on 127.64 loopback addresses, and the panel changes the host only through the root agent](docs/assets/architecture.svg)

One binary runs as two processes. `paddock web` serves the panel as an unprivileged user, and `paddock agent` runs as root and makes every change to the host, after checking the caller, the owner's limits and, for admin operations, a TOTP code. The front Apache terminates TLS and proxies to each vhost's own backend Apache on a `127.64.X.Y` loopback address, which an nftables rule opens to the `apache` user alone. [docs/architecture.md](docs/architecture.md) describes the processes, request paths and isolation in more detail.

## Status

Early development. Packages are not signed yet, so install Paddock on disposable test machines only. `docs/plan.md` holds the specification (part 1) and the task list (part 2).

- **Phase 0:** the proof of concept is over; `docs/poc-results.md` keeps its design decisions.
- **Phase 1:** the agent, the web panel, the RPM and the bootstrap script, published on the [Releases page](https://github.com/mbevc1/paddock/releases).

## Install

On a fresh AlmaLinux 9.4+ server with SELinux enforcing and a spare disk for `/srv/www` (or `--www-file 20G` to use a disk image instead), run the bootstrap script of the latest [release](https://github.com/mbevc1/paddock/releases):

```bash
BASE=https://github.com/mbevc1/paddock/releases/latest/download
curl -fsSLO $BASE/bootstrap.sh
curl -fsSLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo bash bootstrap.sh --hostname panel.example.com --email ops@example.com --www-device /dev/vdb --format
```

It prints the first admin's credentials once; the panel is then at `https://<hostname>:8443/`. [INSTALL.md](INSTALL.md) covers requirements, options, first steps, phpMyAdmin, upgrades, removal and troubleshooting. The project page is https://mbevc1.github.io/paddock/.

## Development

Requires Go 1.27.

```bash
make build
make check
```

`make help` lists the targets. `make check` runs `scripts/check.sh`, which runs gofmt, `go vet`, golangci-lint and shellcheck when installed, the unit tests, and `packaging/bootstrap_test.sh`. Unit tests run anywhere as a normal user. Never run the agent, `paddock setup`, or the bootstrap script on a development machine: they change the host as root.

## Test VM

Host-changing code runs only on a disposable AlmaLinux 9.4+ VM with a second disk for `/srv/www`. `test/Vagrantfile` defines one (box `almalinux/9`); `VM_MEMORY`, `VM_CPUS` and `VM_WWW_DISK_GB` size it:

```bash
cd test
vagrant up
vagrant snapshot save clean
```

Install Paddock on it with `bootstrap.sh`, from a release as above or from a [local build](INSTALL.md#installing-a-local-build). The integration suite and red team then run as root on the VM:

```bash
sudo PADDOCK_INTEGRATION=1 make integration
```

It stops `paddock-agent` and `paddock-web` while it runs and creates and removes its own owners and vhosts. `RUN=TestRedTeam` runs one test.

## License

[Mozilla Public License 2.0](LICENSE).
