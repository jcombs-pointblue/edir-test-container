# Standalone OpenText eDirectory test container

Create a new, isolated OpenText eDirectory 9.3.3 tree in Docker on demand, verify an LDAPS bind, and tear it down again. Each instance gets its own container, bridge network, host ports and data directory, so several test trees can run side by side.

The recipe runs on macOS (Docker Desktop) or Linux, either against local Docker or against a remote Docker host over SSH.

## License and image

This repository contains only the recipe scripts. It does **not** include the OpenText eDirectory container image or the OpenText download bundle.

You must obtain the eDirectory container image yourself, under your own OpenText license, from OpenText. Do not redistribute that image unless your license allows it.

## Requirements

- Bash 3.2 or newer, and Python 3.9 or newer
- Docker Engine with Compose v2, running Linux containers
- The image is **linux/amd64**. On Apple Silicon, Docker Desktop runs it through emulation. Enable Rosetta for x86_64/amd64 emulation in Docker Desktop if startup fails with `exec format error`.
- For `--target ssh`: key-based SSH (`BatchMode`), and `python3`, Docker and Compose v2 on the remote host. The SSH user must be able to use Docker.

On a native Linux Docker host, the image runs as UID/GID 35753. The recipe makes the instance `config` directory writable by that user: it tries `chown`, then passwordless `sudo chown`, and otherwise falls back to mode `0777` on `config` only. The parent instance directory stays `0700`.

## Files

| File | Purpose |
|---|---|
| `create-edir-test.sh` | Create an instance, or load an image |
| `verify-edir-test.sh` | Verify the LDAPS bind; `--start` starts a stopped instance first |
| `destroy-edir-test.sh` | Remove the container and network; `--purge` also deletes data and credentials |
| `edir_recipe.py` | Implementation used by the wrappers |
| `compose.yaml.tmpl` | Compose template rendered per instance |

## Targets

| | Local (default) | Remote over SSH |
|---|---|---|
| Select with | `--target local` | `--target ssh --ssh user@docker-host` |
| Instance directory | `--local-dir` (default `~/edir-test-instances/<name>`) | `--remote-dir` (default `~/edir-test-instances/<name>` on the remote host) |
| Default published address | `127.0.0.1` | `0.0.0.0` |

`--target local` uses a local Docker context with a `unix://` socket, even if your shell points at a remote context.

### Options and environment variables

| Option | Environment variable | Meaning |
|---|---|---|
| `--ssh user@host` | `EDIR_TEST_SSH` | SSH destination, required for `--target ssh` |
| `--remote-dir path` | `EDIR_TEST_REMOTE_DIR` | Base directory on the SSH host |
| `--local-dir path` | `EDIR_TEST_LOCAL_DIR` | Base directory for local instances |
| `--bind ipv4` | `EDIR_TEST_BIND` | Any IPv4 address to publish ports on |
| `--protect a,b` | `EDIR_TEST_PROTECTED` | Comma-separated container or instance names the recipe refuses to touch |
| `--image ref` | `EDIR_TEST_IMAGE` | Image reference (default `edirectory:9.3.3.0200`) |
| `--archive path` | `EDIR_TEST_ARCHIVE` | Your OpenText bundle or a Docker image archive |
| `--no-keychain` | | On macOS, skip the login Keychain |

Command-line options override environment variables.

## Get the image

The recipe always checks local Docker first (`docker image inspect`) and does not load or pull an image that is already present.

### From your own container registry

Any registry works: Harbor, GitHub Container Registry, Amazon ECR, Azure Container Registry, a private Docker Registry, and so on. Log in first if the registry requires it (`docker login registry.example.com`), then pull while creating:

```bash
./create-edir-test.sh demo1 \
  --image registry.example.com/idm/edirectory:9.3.3.0200 --pull
```

For a remote host, the pull runs on that host, so the remote Docker daemon must be able to reach and authenticate to the registry:

```bash
./create-edir-test.sh --target ssh --ssh user@docker-host demo1 \
  --image registry.example.com/idm/edirectory:9.3.3.0200 --pull
```

### From the OpenText download bundle

The OpenText download `eDirectory_933_P2_Container.tar.gz` is a **bundle**, not a direct Docker archive. It contains the inner archive `eDirectory_933/eDirectory_933_P2.tar.gz`. The loader streams that inner archive into `docker load`, and also accepts the inner Docker archive directly.

```bash
# Load only
./create-edir-test.sh --load-image-only --archive /path/to/eDirectory_933_P2_Container.tar.gz

# Load if missing, then create
./create-edir-test.sh demo1 --load-image --archive /path/to/eDirectory_933_P2_Container.tar.gz

# Same, on a remote host (the archive is read on the machine running the script and streamed over SSH)
./create-edir-test.sh --target ssh --ssh user@docker-host demo1 \
  --load-image --archive /path/to/eDirectory_933_P2_Container.tar.gz
```

The bundle loads the image as `edirectory:9.3.3.0200`, so `--load-image` cannot be combined with a different `--image`.

## Quick start: local Docker

```bash
./create-edir-test.sh demo1 --dry-run
./create-edir-test.sh demo1 --pull --image registry.example.com/idm/edirectory:9.3.3.0200
./verify-edir-test.sh demo1
./destroy-edir-test.sh demo1 --purge
```

If `edirectory:9.3.3.0200` is already loaded locally, omit `--pull` and `--image`.

## Quick start: remote SSH host

```bash
./create-edir-test.sh --target ssh --ssh user@docker-host --bind 10.0.0.50 demo1 --dry-run
./create-edir-test.sh --target ssh --ssh user@docker-host --bind 10.0.0.50 demo1 --pull \
  --image registry.example.com/idm/edirectory:9.3.3.0200
./verify-edir-test.sh --target ssh --ssh user@docker-host demo1
./destroy-edir-test.sh --target ssh --ssh user@docker-host demo1 --purge
```

Use the same `--ssh`, `--remote-dir` or `--local-dir`, and `--protect` values for verify and destroy that you used for create. Environment variables are convenient for that.

## Instance defaults

For instance `demo1`:

- Container and Compose project: `edir-standalone-demo1`
- Tree: `EDIR_DEMO1_TREE` (hyphens become underscores)
- Admin: `admin.system`, LDAP DN `cn=admin,o=system`
- Server context: `o=system`
- Enhanced Background Authentication: off (`--eba yes` to enable)

Names are 1–22 characters: lowercase letters, digits and hyphens, starting with a letter, not ending with a hyphen.

Other create options: `--tree`, `--admin`, `--ports LDAP,LDAPS,NCP,HTTP,HTTPS`, `--ldap-port`, `--ldaps-port`, `--ncp-port`, `--http-port`, `--https-port`, `--port-offset`, `--timeout`.

### Ports

Automatic allocation tries slot `k = 0, 1, 2, ...`:

| Service | Host port | Container port |
|---|---|---|
| LDAP | `10389 + 1000*k` | 389/tcp |
| LDAPS | `10636 + 1000*k` | 636/tcp |
| NCP | `10524 + 1000*k` | 524/tcp and 524/udp |
| iMonitor HTTP | `10028 + 1000*k` | 8028/tcp |
| iMonitor HTTPS | `10030 + 1000*k` | 8030/tcp |

The script checks listening TCP and UDP ports (`ss`, or `lsof` on macOS), ports published by containers, and ports reserved by retained instances. An explicitly requested port that is busy causes a failure rather than a substitution.

## Admin password and security design

By default the script generates a random password. There is no command-line password option. To supply one, use `--password-stdin` (one line on stdin), or on macOS `--password-keychain SERVICE --password-keychain-account ACCOUNT`. Passwords must be 8–64 characters from letters, digits and `!@#%^*_+-=.,:?~`.

Storage:

- **Every instance** stores the password in `<instance directory>/admin-password`, mode `0600`, inside a `0700` directory.
- **macOS**, by default, also stores it in the login Keychain of the Mac running the script, as service `edir-test-<name>`, account `cn=admin,o=system` (or your admin DN). Use `--no-keychain` to skip this.
- **Linux** does not use the Keychain. The `0600` file is the credential store.

The password is never placed in Compose files, Docker environment variables or container arguments, because the vendor startup script prints its `ndsconfig` arguments. The recipe starts the vendor entrypoint on a terminal and answers the password prompts interactively. Saved startup output (`startup.log`, mode `0600`) is redacted, and the scripts never print the password.

To read the password without printing it, use the Keychain on macOS:

```bash
PW="$(security find-generic-password -s edir-test-demo1 -a 'cn=admin,o=system' \
  -w "$HOME/Library/Keychains/login.keychain-db")"
# Pass PW to a program through stdin or a protected file. Do not echo it.
unset PW
```

Or read the credential file, for example `PW="$(cat ~/edir-test-instances/demo1/admin-password)"`. Do not enable shell tracing (`bash -x`) while handling credentials.

The recipe refuses to overwrite an existing instance directory or Keychain service. Ownership is tracked with the marker file `.edir-test.json` (`managed_by: "edir-test-v1"`) and the Docker labels `dev.edir-test.managed`, `dev.edir-test.instance` and `dev.edir-test.id`. Teardown checks those labels, mounts and network attachments before removing anything.

## Verify LDAPS

```bash
./verify-edir-test.sh demo1
./verify-edir-test.sh demo1 --start
```

Creation runs the same check. It reads the password from the Keychain on macOS when the instance was created with it, and otherwise from the `0600` `admin-password` file. It sends the password through stdin into the container and runs an LDAPS bind with `ldapsearch`. It also checks the TLS handshake on the published LDAPS port.

Each new tree creates its own certificate authority. The TLS check confirms connectivity only; it does not establish trust. Configure external LDAP clients to trust the test tree's CA, or disable verification for lab tests only.

## Tear down

```bash
# Show what would be removed
./destroy-edir-test.sh demo1 --dry-run

# Remove the container and network; keep data and credentials
./destroy-edir-test.sh demo1

# Delete data, the credential file and the Keychain entry
./destroy-edir-test.sh demo1 --purge
```

The image itself is never removed. If creation fails, any created instance and its credentials are kept for diagnosis. Check `startup.log` in the instance directory, then purge the failed instance.

## License

MIT. See [LICENSE](LICENSE).
