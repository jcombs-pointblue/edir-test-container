#!/usr/bin/env python3
# Standalone test eDirectory container recipe (PointBlue). Python 3.9+.
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import pty
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import string
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

DEFAULT_IMAGE = "edirectory:9.3.3.0200"
INNER = "eDirectory_933/eDirectory_933_P2.tar.gz"
LABEL = "dev.edir-test.managed"
LABEL_VALUE = "edir-test-v1"
MARKER = ".edir-test.json"
MANAGED_BY = "edir-test-v1"
DEFAULT_DIR = "~/edir-test-instances"
NDS_UID = 35753
SERVICES = ["ldap", "ldaps", "ncp", "http", "https"]
STANDARD = {"ldap": 389, "ldaps": 636, "ncp": 524, "http": 8028, "https": 8030}
PROTECTED = set()
# Base directory for instances on the machine that runs Docker (set per request).
BASE = None
# SSH destination for --target ssh (controller side only).
SSH_DEST = None
HERE = Path(__file__).resolve().parent if "__file__" in globals() else Path(".")


class Error(Exception):
    pass


def fail(msg):
    raise Error(msg)


def run(args, input=None, check=True, timeout=120, env=None):
    if isinstance(input, str):
        input = input.encode()
    try:
        p = subprocess.run(args, input=input, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, env=env)
    except FileNotFoundError:
        fail("Required command not found: " + args[0])
    except subprocess.TimeoutExpired:
        fail("Command timed out: " + args[0] + " " + (args[1] if len(args) > 1 else ""))
    if check and p.returncode:
        err = clean(p.stderr.decode(errors="replace")).strip()
        fail("Command failed (%s): %s" % (p.returncode, " ".join(args[:3])) +
             (": " + err[-1500:] if err else ""))
    return p


def clean(s):
    return "\n".join(line for line in s.splitlines()
                     if not re.search(r"post-quantum|upgraded|openssh\.com|^\*\*", line, re.I))


def out(args, **kw):
    return run(args, **kw).stdout.decode(errors="replace").strip()


def q(s):
    return shlex.quote(str(s))


def write_private(path, data):
    path = Path(path)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(str(path), 0o600)


def validate_name(name):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,21}", name or "") or name.endswith("-"):
        fail("Instance name must be 1-22 lowercase letters, digits or hyphens, start with a letter, and not end with a hyphen.")
    if name in PROTECTED:
        fail("Refusing protected name: " + name)
    return name


def parse_admin(value):
    value = value.strip()
    if "," in value or "=" in value:
        parts = []
        for item in value.split(","):
            if "=" not in item:
                fail("Invalid admin DN.")
            k, v = item.strip().split("=", 1)
            parts.append((k.lower(), v))
    else:
        vals = value.split(".")
        if len(vals) < 2:
            fail("Admin must look like admin.system or cn=admin,o=system.")
        parts = [("cn" if i == 0 else "o" if i == len(vals)-1 else "ou", v)
                 for i, v in enumerate(vals)]
    if len(parts) < 2 or parts[0][0] != "cn" or parts[-1][0] != "o":
        fail("Admin must be cn=<user>,[ou=<unit>,...]o=<organization>.")
    if any(k != "ou" for k, _ in parts[1:-1]):
        fail("Only OU components are supported between the admin CN and organization.")
    for _, v in parts:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", v):
            fail("Admin DN components may contain letters, digits, hyphens and underscores.")
    nds = ".".join(k + "=" + v for k, v in parts)
    ldap = ",".join(k + "=" + v for k, v in parts)
    if len(nds) > 64:
        fail("Admin FDN exceeds eDirectory's 64-character limit.")
    return {"admin_nds": nds, "admin_dn": ldap, "org": parts[-1][1]}


def validate_password(pw):
    if not (8 <= len(pw) <= 64):
        fail("Password must contain 8-64 characters.")
    # Avoid whitespace, quotes, backslashes and control characters.
    allowed = set(string.ascii_letters + string.digits + "!@#%^*_+-=.,:?~")
    if any(c not in allowed for c in pw):
        fail("Password contains an unsupported character. Use letters, digits, or !@#%^*_+-=.,:?~")
    return pw


def generate_password():
    alphabet = string.ascii_letters + string.digits
    chars = [secrets.choice(string.ascii_uppercase), secrets.choice(string.ascii_lowercase),
             secrets.choice(string.digits), "!"]
    chars += [secrets.choice(alphabet) for _ in range(19)]
    secrets.SystemRandom().shuffle(chars)
    return "A" + "".join(chars)


def expand_base(spec):
    """Expand a base directory on the machine that runs Docker."""
    spec = spec or DEFAULT_DIR
    if spec == "~":
        path = Path.home()
    elif spec.startswith("~/"):
        path = Path.home() / spec[2:]
    else:
        path = Path(spec)
    if not path.is_absolute():
        fail("Instance base directory must be absolute or start with ~/: " + spec)
    return path


def base_dir(target=None):
    if BASE is None:
        fail("Instance base directory was not set.")
    return BASE


def instance_dir(target, name):
    validate_name(name)
    return base_dir(target) / name


def project_name(name):
    return "edir-standalone-" + validate_name(name)


def keychain_path():
    return str(Path.home() / "Library" / "Keychains" / "login.keychain-db")


def key_service(name):
    return "edir-test-" + name


def key_exists(name):
    # Search by service only, so an item with a different account is also protected.
    p = run(["/usr/bin/security", "find-generic-password", "-s", key_service(name), keychain_path()], check=False)
    if p.returncode == 0:
        return True
    if p.returncode == 44:
        return False
    fail("Unable to check the macOS login Keychain (security exit %d). Unlock the login Keychain and retry." % p.returncode)


def key_get(service, account):
    p = run(["/usr/bin/security", "find-generic-password", "-s", service, "-a", account,
             "-w", keychain_path()], check=False)
    if p.returncode:
        fail("Keychain item not found or inaccessible: service=%s account=%s" % (service, account))
    return p.stdout.decode().rstrip("\n")


def key_put(name, account, pw):
    # security -i reads commands from stdin; the password never appears in process arguments.
    def quoted(s):
        if any(c in s for c in ['"', "\\", "\n", "\r"]):
            fail("Unsupported character in Keychain command.")
        return '"' + s + '"'
    args = ["add-generic-password", "-a", quoted(account), "-s", quoted(key_service(name)),
            "-l", quoted(key_service(name)), "-w", quoted(pw), quoted(keychain_path())]
    p = run(["/usr/bin/security", "-i"], input=" ".join(args) + "\n", check=False)
    if p.returncode:
        fail("Could not save the admin password to the macOS login Keychain.")
    if key_get(key_service(name), account) != pw:
        fail("Keychain verification failed.")


def key_delete(name, account):
    p = run(["/usr/bin/security", "delete-generic-password", "-s", key_service(name),
             "-a", account, keychain_path()], check=False)
    if p.returncode not in (0, 44):
        fail("Could not delete Keychain item " + key_service(name))


def setup_local_docker():
    # Pin --target local to a local Docker daemon, even if the shell has a remote context.
    host = os.environ.pop("DOCKER_HOST", None)
    if host and not host.startswith("unix://"):
        fail("DOCKER_HOST points to a non-local Docker daemon; use --target ssh for a remote host.")
    os.environ.pop("DOCKER_CONTEXT", None)
    contexts = out(["docker", "context", "ls", "--format", "{{.Name}}"]).splitlines()
    candidates = [c for c in ("desktop-linux", "default", "orbstack", "colima") if c in contexts] + contexts
    for context in candidates:
        endpoint = out(["docker", "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"])
        if endpoint.startswith("unix://"):
            os.environ["DOCKER_CONTEXT"] = context
            return
    if host and host.startswith("unix://"):
        os.environ["DOCKER_HOST"] = host
        return
    fail("No local Docker context with a unix:// socket was found for --target local.")


def clear_compose_env():
    for k in list(os.environ):
        if k.startswith("COMPOSE_"):
            del os.environ[k]


# ---------------- Target-side operations ----------------

def docker_json(kind, ident):
    return json.loads(out(["docker", kind, "inspect", ident]))[0]


def image_exists(image):
    return run(["docker", "image", "inspect", image], check=False).returncode == 0


def load_command(target, archive=None):
    archive = archive or "/path/to/eDirectory_933_P2_Container.tar.gz"
    a = '"$HOME/' + archive[2:] + '"' if archive.startswith("~/") else q(archive)
    prefix = "tar -xOzf " + a + " " + INNER + " | "
    if target == "ssh":
        return prefix + "ssh -o BatchMode=yes " + q(SSH_DEST or "user@docker-host") + " 'docker load'"
    return prefix + "docker load"


def check_target(target):
    if target == "local":
        setup_local_docker()
    clear_compose_env()
    p = run(["docker", "info", "--format", "{{.OSType}}"], check=False)
    if p.returncode:
        fail("Docker is not running or not accessible on this " + target + " target." +
             (" Start Docker Desktop (or your local Docker engine) and retry." if target == "local" else ""))
    if p.stdout.decode().strip() != "linux":
        fail("Docker must be running Linux containers.")
    run(["docker", "compose", "version"])


def all_containers():
    ids = out(["docker", "ps", "-aq", "--no-trunc"]).split()
    if not ids:
        return []
    return json.loads(out(["docker", "inspect"] + ids))


def used_ports(target):
    used = set()

    def add_endpoint(s):
        m = re.search(r":(\d+)$", s)
        if m:
            used.add(int(m.group(1)))

    if shutil.which("ss"):
        for proto in ("-lntH", "-lnuH"):
            for line in out(["ss", proto]).splitlines():
                fields = line.split()
                if len(fields) >= 5:
                    add_endpoint(fields[4])
    elif os.path.exists("/usr/sbin/lsof") or shutil.which("lsof"):
        lsof = "/usr/sbin/lsof" if os.path.exists("/usr/sbin/lsof") else shutil.which("lsof")
        for args in (
            [lsof, "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"],
            [lsof, "-nP", "-iUDP", "-Fn"],
        ):
            p = run(args, check=False)
            if p.returncode not in (0, 1):
                fail("Could not check local listening ports with lsof.")
            for line in p.stdout.decode(errors="replace").splitlines():
                if line.startswith("n"):
                    add_endpoint(line[1:].split("->")[0])

    for c in all_containers():
        bindings = (c.get("HostConfig") or {}).get("PortBindings") or {}
        for vals in bindings.values():
            for b in vals or []:
                hp = b.get("HostPort", "")
                if hp.isdigit():
                    used.add(int(hp))
                elif "-" in hp:
                    lo, hi = hp.split("-", 1)
                    if lo.isdigit() and hi.isdigit():
                        used.update(range(int(lo), int(hi) + 1))

    base = base_dir(target)
    if base.is_dir():
        for d in base.iterdir():
            marker = d / MARKER
            if marker.is_file() and not d.is_symlink():
                try:
                    meta = json.loads(marker.read_text())
                    used.update(int(v) for v in meta.get("ports", {}).values())
                except (ValueError, OSError):
                    fail("Cannot read instance metadata: " + str(marker))
    return used


def socket_free(bind, port):
    # Additional check for ports owned by processes that lsof cannot show.
    for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(socket.AF_INET, typ)
        try:
            s.bind((bind, port))
        except PermissionError:
            pass
        except OSError:
            return False
        finally:
            s.close()
    return True


def allocate_ports(target, opts):
    bind = opts["bind"]
    used = used_ports(target)
    explicit = opts.get("ports") or {}
    offset = opts.get("offset")

    def free(p):
        return 1024 <= p <= 65535 and p not in used and socket_free(bind, p)

    for svc, p in explicit.items():
        if not free(p):
            fail("Requested %s port %d is unavailable or reserved by a retained instance." % (svc, p))

    if offset is not None:
        candidates = [{s: STANDARD[s] + offset for s in SERVICES}]
    else:
        candidates = []
        for k in range(0, 50):
            candidates.append({
                "ldap": 10389 + 1000 * k,
                "ldaps": 10636 + 1000 * k,
                "ncp": 10524 + 1000 * k,
                "http": 10028 + 1000 * k,
                "https": 10030 + 1000 * k,
            })

    for candidate in candidates:
        chosen = dict(candidate)
        chosen.update(explicit)
        if len(set(chosen.values())) != len(SERVICES):
            if offset is not None and not explicit:
                fail("Requested ports must be distinct.")
            if offset is not None:
                fail("Requested ports conflict with each other.")
            # Fill unspecified services from other free ports below.
            pass
        ok = True
        for s in SERVICES:
            if s in explicit:
                continue
            if not free(chosen[s]) or list(chosen.values()).count(chosen[s]) > 1:
                ok = False
                break
        if ok and len(set(chosen.values())) == len(SERVICES):
            return chosen
        if offset is not None:
            bad = [str(chosen[s]) for s in SERVICES if s not in explicit and not free(chosen[s])]
            fail("Port offset is unavailable" + (": " + ", ".join(bad) if bad else "") +
                 ". Choose another offset or omit --port-offset for automatic allocation.")

    # Partial explicit mappings: assemble a set from any available automatic ports.
    if explicit:
        chosen = dict(explicit)
        for s in SERVICES:
            if s in chosen:
                continue
            for candidate in candidates:
                p = candidate[s]
                if p not in chosen.values() and free(p):
                    chosen[s] = p
                    break
            else:
                fail("No free port found for " + s)
        return chosen
    fail("No free port set found.")


@contextlib.contextmanager
def target_lock(target):
    base = base_dir(target)
    if base.is_symlink():
        fail("Refusing symlinked base directory: " + str(base))
    if not base.exists():
        base.mkdir(parents=True, mode=0o700)
    fd = os.open(str(base), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def render_compose(template, meta):
    vals = {
        "PROJECT": meta["project"],
        "IMAGE": json.dumps(meta["image"]),
        "TREE": json.dumps(meta["tree"]),
        "SERVER_CONTEXT": json.dumps("o=" + meta["org"]),
        "ADMIN_NDS": json.dumps(meta["admin_nds"]),
        "EBA": json.dumps(meta["eba"]),
        "BIND": meta["bind"],
        "CONFIG": json.dumps(str(Path(meta["path"]) / "config")),
        "NAME": json.dumps(meta["name"]),
        "ID": json.dumps(meta["id"]),
    }
    for s in SERVICES:
        vals[s.upper()] = str(meta["ports"][s])
    for k, v in vals.items():
        template = template.replace("@@" + k + "@@", v)
    if re.search(r"@@[A-Z_]+@@", template):
        fail("Unresolved Compose template placeholder.")
    return template


def compose(meta, *args, **kw):
    d = Path(meta["path"])
    return run(["docker", "compose", "--project-name", meta["project"],
                "--project-directory", str(d), "-f", str(d / "compose.yaml")] + list(args), **kw)


def check_new(target, name):
    d = instance_dir(target, name)
    project = project_name(name)
    if os.path.lexists(str(d)):
        fail("Instance directory already exists: " + str(d) + ". Choose another name or tear down that instance.")
    for c in all_containers():
        labels = (c.get("Config") or {}).get("Labels") or {}
        if c.get("Name", "").lstrip("/") == project or labels.get("com.docker.compose.project") == project:
            fail("A container or Compose project already uses " + project)
    nets = out(["docker", "network", "ls", "--format", "{{.Name}}"]).splitlines()
    if project + "_default" in nets:
        fail("A Docker network already uses " + project + "_default")
    return d


def sudo(args):
    return run(["sudo", "-n"] + args)


def redact(data, pw):
    s = data.decode(errors="replace") if isinstance(data, bytes) else data
    return s.replace(pw, "[REDACTED]") if pw else s


def save_log(d, filename, content):
    p = Path(d) / filename
    if p.is_symlink():
        fail("Refusing to write symlink: " + str(p))
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.chmod(str(p), 0o600)


PROMPT = re.compile(r"(?:Re-enter|Enter) the password for [^\r\n]*:[ \t]*", re.I)
DONE = "Press ctrl+p ctrl+q to continue."


def initialize_container(meta, pw, timeout):
    """Start the vendor entrypoint and answer its documented password prompts."""
    project = meta["project"]
    d = Path(meta["path"])
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp("docker", ["docker", "start", "--attach", "--interactive",
                                 "--detach-keys", "ctrl-p,ctrl-q", project])
        except BaseException:
            os._exit(127)

    buf = b""
    consumed = 0
    sent = 0
    deadline = time.time() + timeout
    finished = False
    reaped = False
    error = None
    try:
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 1.0)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    error = "Container exited or closed its console during initialization."
                    break
                buf += chunk
                if len(buf) > 2 * 1024 * 1024:
                    error = "Unexpectedly large initialization output."
                    break
            text = buf.decode(errors="replace")
            # Search only the unconsumed suffix.
            suffix = text[consumed:]
            matches = list(PROMPT.finditer(suffix))
            base_offset = consumed
            for m in matches:
                if sent >= 2:
                    error = "eDirectory requested the admin password more than twice."
                    break
                time.sleep(0.2)
                os.write(fd, pw.encode() + b"\n")
                sent += 1
                consumed = base_offset + m.end()
            if error:
                break
            if re.search(r"Not a Valid Password|Passwords don't match|ERROR: Invalid password", text, re.I):
                error = "eDirectory rejected the admin password."
                break
            if DONE in text:
                finished = True
                break
        if not finished and not error:
            error = "Timed out waiting for eDirectory initialization."
    finally:
        if finished:
            with contextlib.suppress(OSError):
                os.write(fd, b"\x10\x11")
            end = time.time() + 5
            while time.time() < end:
                w, _ = os.waitpid(pid, os.WNOHANG)
                if w:
                    reaped = True
                    break
                # Drain output so the client cannot block writing to the pty.
                if select.select([fd], [], [], 0.1)[0]:
                    with contextlib.suppress(OSError):
                        os.read(fd, 65536)
        if not reaped:
            # Do not forward a termination signal into the container.
            # SIGKILL only terminates this attached Docker client.
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
            with contextlib.suppress(ChildProcessError):
                os.waitpid(pid, 0)
        with contextlib.suppress(OSError):
            os.close(fd)
        save_log(d, "startup.log", redact(buf, pw))
    if error:
        fail(error + " See " + str(d / "startup.log"))
    if sent == 0:
        fail("eDirectory started without requesting the expected admin password. See " + str(d / "startup.log"))


LDAP_SCRIPT = r'''
set -eu
umask 077
f=$(mktemp /tmp/edir-bind.XXXXXX)
trap 'rm -f "$f"' EXIT HUP INT TERM
cat > "$f"
LDAPTLS_REQCERT=never /opt/novell/eDirectory/bin/ldapsearch -x -H "$1" -D "$2" -y "$f" -s base -b "$3" dn
'''


def ldap_bind(meta, pw, external=False):
    project = meta["project"]
    if external:
        bind = meta["bind"]
        host = "127.0.0.1" if bind == "0.0.0.0" else bind
        url = "ldaps://%s:%d" % (host, meta["ports"]["ldaps"])
    else:
        url = "ldaps://127.0.0.1:636"
    base = "o=" + meta["org"]
    # The password is sent only through stdin to a temporary 0600 file in the container.
    p = run(["docker", "exec", "-i", project, "/bin/bash", "-c", LDAP_SCRIPT,
             "edir-bind", url, meta["admin_dn"], base],
            input=pw, check=False, timeout=30)
    text = redact(p.stdout + p.stderr, pw)
    ok = p.returncode == 0 and re.search(r"(?im)^dn:\s*" + re.escape(base) + r"\s*$", text) is not None
    return ok, text


def host_tls_check(meta):
    import ssl
    bind = meta["bind"]
    host = "127.0.0.1" if bind == "0.0.0.0" else bind
    # Each new test tree creates its own CA. This checks the published TLS endpoint;
    # the authenticated bind is performed separately by ldapsearch.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, meta["ports"]["ldaps"]), timeout=5) as s:
        with ctx.wrap_socket(s, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True)


def wait_ready(meta, pw, timeout):
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        c = docker_json("container", meta["project"])
        state = c.get("State") or {}
        if state.get("Status") in ("exited", "dead"):
            fail("Container stopped during startup. Inspect the instance and its startup.log.")
        health = (state.get("Health") or {}).get("Status")
        if state.get("Running") and health in (None, "healthy"):
            try:
                ok, last = ldap_bind(meta, pw)
                if ok:
                    host_tls_check(meta)
                    return
            except (OSError, Error) as e:
                last = redact(str(e), pw)
        time.sleep(5)
    fail("Timed out waiting for healthy eDirectory and LDAPS. " + last[-1000:])


def read_meta(target, name):
    d = instance_dir(target, name)
    base = base_dir(target)
    if base.is_symlink() or d.is_symlink():
        fail("Refusing symlinked instance path: " + str(d))
    if not d.is_dir():
        fail("No managed instance found at " + str(d))
    if d.resolve() != base.resolve() / d.name:
        fail("Unexpected instance path: " + str(d))
    marker = d / MARKER
    if marker.is_symlink() or not marker.is_file():
        fail("Refusing to touch an unmanaged directory: " + str(d))
    meta = json.loads(marker.read_text())
    expected = {
        "managed_by": MANAGED_BY,
        "name": name,
        "target": target,
        "project": project_name(name),
        "path": str(d),
        "keychain_service": key_service(name),
    }
    for k, v in expected.items():
        if meta.get(k) != v:
            fail("Instance metadata mismatch for " + k + "; refusing to continue.")
    if not re.fullmatch(r"[a-f0-9]{32}", meta.get("id", "")):
        fail("Invalid instance identifier.")
    return meta


def owned_resources(meta):
    project = meta["project"]
    d = Path(meta["path"])
    containers = []
    for c in all_containers():
        labels = (c.get("Config") or {}).get("Labels") or {}
        cname = c.get("Name", "").lstrip("/")
        if cname != project and labels.get("com.docker.compose.project") != project:
            continue
        if (cname != project or labels.get(LABEL) != LABEL_VALUE
                or labels.get("dev.edir-test.instance") != meta["name"]
                or labels.get("dev.edir-test.id") != meta["id"]
                or labels.get("com.docker.compose.project") != project):
            fail("Refusing to touch container with unexpected ownership: " + cname)
        for m in c.get("Mounts") or []:
            if m.get("Type") != "bind" or m.get("Source") != str(d / "config") or m.get("Destination") != "/config":
                fail("Refusing to touch container with an unexpected mount: " + cname)
        containers.append(c["Id"])

    networks = []
    ids = out(["docker", "network", "ls", "-q", "--no-trunc"]).splitlines()
    if ids:
        for n in json.loads(out(["docker", "network", "inspect"] + ids)):
            labels = n.get("Labels") or {}
            if n.get("Name") != project + "_default" and labels.get("com.docker.compose.project") != project:
                continue
            if (n.get("Name") != project + "_default"
                    or labels.get(LABEL) != LABEL_VALUE
                    or labels.get("dev.edir-test.id") != meta["id"]):
                fail("Refusing to touch network with unexpected ownership: " + str(n.get("Name")))
            for cid in (n.get("Containers") or {}):
                if cid not in containers:
                    fail("Refusing to remove a network used by another container.")
            networks.append(n["Id"])
    return containers, networks


def check_tree_mounts(d):
    # Never recursively delete through a mounted filesystem.
    d = Path(d)
    dev = d.stat().st_dev
    mounts = set()
    if sys.platform.startswith("linux"):
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            fields = line.split()
            if len(fields) > 4:
                mounts.add(fields[4].replace("\\040", " "))
    else:
        for line in out(["/sbin/mount"]).splitlines():
            if " on " in line:
                mounts.add(line.split(" on ", 1)[1].split(" (", 1)[0])
    root = str(d.resolve())
    for m in mounts:
        if m == root or m.startswith(root + "/"):
            fail("Refusing to purge a directory containing a mount point: " + m)
    # The directory may contain files unreadable by the host user; mount checks above
    # still cover those. Walk accessible directories as an additional check.
    for current, dirs, files in os.walk(str(d), followlinks=False):
        for name in dirs:
            p = Path(current) / name
            if not p.is_symlink():
                try:
                    if p.stat().st_dev != dev:
                        fail("Refusing to purge across filesystems: " + str(p))
                except FileNotFoundError:
                    pass


def prepare_config_dir(config):
    """Make the bind-mounted config directory writable by the image's nds user (UID 35753)."""
    config = str(config)
    if sys.platform == "darwin":
        # Docker Desktop maps bind-mount ownership for the container user.
        os.chmod(config, 0o777)
        return
    try:
        os.chown(config, NDS_UID, NDS_UID)
        return
    except PermissionError:
        pass
    if shutil.which("sudo") and run(["sudo", "-n", "chown", "%d:%d" % (NDS_UID, NDS_UID), config], check=False).returncode == 0:
        return
    # Fall back to a world-writable directory; the parent instance directory stays 0700.
    os.chmod(config, 0o777)


def config_file_exists(path):
    try:
        if Path(path).is_file():
            return True
    except PermissionError:
        pass
    if shutil.which("sudo"):
        return run(["sudo", "-n", "test", "-f", str(path)], check=False).returncode == 0
    return False


def remove_tree(d, image):
    try:
        shutil.rmtree(str(d))
        return
    except PermissionError:
        pass
    if shutil.which("sudo") and run(["sudo", "-n", "rm", "-rf", "--", str(d)], check=False).returncode == 0:
        return
    # Remove only this instance's contents using a short-lived helper.
    # Keep metadata until the end so a failed purge can be retried.
    if not image_exists(image):
        fail("Some files are not removable by this user, and the helper image is missing.")
    run(["docker", "run", "--rm", "--pull", "never", "--platform", "linux/amd64",
         "--network", "none", "--user", "0:0", "--entrypoint", "/bin/bash",
         "--mount", "type=bind,source=%s,target=/purge" % d,
         image, "-c",
         'find /purge -mindepth 1 -maxdepth 1 ! -name "$1" -exec rm -rf -- {} +',
         "purge", MARKER], timeout=120)
    shutil.rmtree(str(d))


def target_action(req):
    global BASE, PROTECTED
    target = req["target"]
    action = req["action"]
    BASE = expand_base(req.get("base_dir"))
    PROTECTED = set(req.get("protected") or [])
    name = validate_name(req["name"])
    check_target(target)

    if action == "preflight":
        d = check_new(target, name)
        opts = req["options"]
        present = image_exists(opts["image"])
        ports = allocate_ports(target, opts)
        return {"present": present, "ports": ports, "path": str(d)}

    if action == "image-status":
        return {"present": image_exists(req["image"])}

    if action == "pull":
        run(["docker", "pull", "--platform", "linux/amd64", req["image"]], timeout=900)
        return {"present": image_exists(req["image"])}

    if action == "create":
        meta = req["meta"]
        pw = req["password"]
        with target_lock(target):
            d = check_new(target, name)
            if str(d) != meta["path"]:
                fail("Unexpected target path.")
            if not image_exists(meta["image"]):
                fail("Image is not loaded: " + meta["image"])
            info = docker_json("image", meta["image"])
            if info.get("Architecture") != "amd64" or info.get("Os") != "linux":
                fail("Expected a linux/amd64 eDirectory image.")
            opts = {"bind": meta["bind"], "ports": meta["ports"], "offset": None}
            # Recheck the exact allocation while holding the lock.
            allocate_ports(target, opts)
            d.mkdir(mode=0o700)
            write_private(d / MARKER, json.dumps(meta, indent=2) + "\n")
            (d / "config").mkdir(mode=0o750)
            write_private(d / "admin-password", pw + "\n")
            write_private(d / "compose.yaml", render_compose(req["template"], meta))
            prepare_config_dir(d / "config")
            compose(meta, "config", "--quiet")
            compose(meta, "create", "--pull", "never")
            initialize_container(meta, pw, req["timeout"])
            wait_ready(meta, pw, req["timeout"])
            logs = run(["docker", "logs", meta["project"]], check=False)
            if pw.encode() in logs.stdout + logs.stderr:
                # Stop only this new container if the vendor unexpectedly logged the secret.
                run(["docker", "stop", "--time", "180", meta["project"]], timeout=200, check=False)
                fail("The container log contained the admin password. The new container was stopped; purge this instance and investigate.")
        return {"meta": meta}

    if action == "exists":
        return {"exists": os.path.lexists(str(instance_dir(target, name)))}

    if action == "inspect":
        meta = read_meta(target, name)
        owned_resources(meta)
        return {"meta": meta}

    if action == "credential":
        # Return the stored admin password to the controller over the existing
        # channel (local call or SSH stdin/stdout). It is never printed.
        meta = read_meta(target, name)
        pwfile = Path(meta["path"]) / "admin-password"
        if pwfile.is_symlink() or not pwfile.is_file():
            fail("Credential file is missing: " + str(pwfile))
        if pwfile.stat().st_mode & 0o077:
            fail("Credential file is readable by others; refusing to use it: " + str(pwfile))
        return {"password": pwfile.read_text().rstrip("\r\n")}

    if action == "verify":
        meta = read_meta(target, name)
        containers, _ = owned_resources(meta)
        if not containers:
            fail("The instance container does not exist.")
        pw = req["password"]
        ok, text = ldap_bind(meta, pw)
        if not ok:
            fail("LDAPS bind failed. " + text[-1000:])
        host_tls_check(meta)
        return {"ok": True}

    if action == "start":
        meta = read_meta(target, name)
        containers, _ = owned_resources(meta)
        if not containers:
            fail("The instance container does not exist.")
        c = docker_json("container", containers[0])
        if not (c.get("State") or {}).get("Running"):
            # Use the vendor's existing-configuration path only.
            # Check persistent configuration without starting the container.
            if not config_file_exists(Path(meta["path"]) / "config/eDirectory/inst/conf/nds.conf"):
                fail("Initial configuration is incomplete or unreadable. Purge this failed instance and create it again.")
            for port in meta["ports"].values():
                if not socket_free(meta["bind"], int(port)):
                    fail("Cannot start: port %s is in use." % port)
            run(["docker", "start", containers[0]])
        wait_ready(meta, req["password"], req["timeout"])
        return {"ok": True}

    if action == "destroy":
        with target_lock(target):
            meta = read_meta(target, name)
            containers, networks = owned_resources(meta)
            d = Path(meta["path"])
            if req["purge"]:
                check_tree_mounts(d)
            if req["dry_run"]:
                return {"meta": meta, "containers": len(containers), "networks": len(networks)}
            for cid in containers:
                run(["docker", "stop", "--time", "180", cid], timeout=210)
                run(["docker", "rm", cid])
            for nid in networks:
                run(["docker", "network", "rm", nid])
            if req["purge"]:
                remove_tree(d, meta["image"])
            return {"meta": meta}
    fail("Unknown action: " + action)


# ---------------- Controller on the Mac ----------------

def ssh_args():
    if not SSH_DEST:
        fail("--target ssh requires --ssh <user@host> (or EDIR_TEST_SSH).")
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SSH_DEST]

BOOTSTRAP = (
    "import sys,json\n"
    "p=json.load(sys.stdin)\n"
    "g={'__name__':'edir_remote'}\n"
    "exec(compile(p['source'],'edir_recipe.py','exec'),g)\n"
    "g['remote_main'](p['request'])\n"
)


def remote_main(req):
    try:
        result = target_action(req)
        response = {"ok": True, "result": result}
    except Exception as e:
        msg = str(e)
        pw = req.get("password")
        if pw:
            msg = msg.replace(pw, "[REDACTED]")
        response = {"ok": False, "error": msg}
    sys.stdout.write("\nEDIR_RESULT=" + json.dumps(response) + "\n")
    sys.stdout.flush()


def call(target, action, name, **kwargs):
    req = dict(kwargs, target=target, action=action, name=name,
               base_dir=BASE_SPEC, protected=sorted(PROTECTED))
    if target == "local":
        return target_action(req)
    source = Path(__file__).resolve().read_text()
    payload = json.dumps({"source": source, "request": req})
    p = run(ssh_args() + ["python3 -c " + q(BOOTSTRAP)], input=payload, check=False, timeout=2400)
    marker = "EDIR_RESULT="
    for line in reversed(p.stdout.decode(errors="replace").splitlines()):
        if line.startswith(marker):
            response = json.loads(line[len(marker):])
            if not response["ok"]:
                fail(response["error"])
            return response["result"]
    err = clean(p.stderr.decode(errors="replace"))
    pw = req.get("password")
    if pw:
        err = err.replace(pw, "[REDACTED]")
    fail("SSH operation failed: " + (err[-1500:] or "no response from " + str(SSH_DEST)))


def archive_kind(path):
    if not path.is_file():
        fail("Image archive not found: " + str(path))
    try:
        with tarfile.open(str(path), "r:*") as t:
            for m in t:
                if m.name == INNER and m.isfile():
                    return "bundle"
                if m.name in ("manifest.json", "index.json") and m.isfile():
                    return "docker"
                # Stop before scanning an entire unrelated archive.
            fail("Archive is neither the expected eDirectory bundle nor a Docker image archive.")
    except tarfile.TarError:
        fail("Cannot read image archive: " + str(path))


def load_image(target, archive, image):
    path = Path(archive).expanduser().absolute()
    kind = archive_kind(path)
    if image != DEFAULT_IMAGE:
        fail("--load-image loads the supplied archive as " + DEFAULT_IMAGE +
             ". Do not combine it with a different --image; use --pull to fetch another image from a registry.")
    print("Loading eDirectory image on " + target + "...", file=sys.stderr)
    if target == "local":
        setup_local_docker()
        dest = ["docker", "load"]
    else:
        dest = ssh_args() + ["docker load"]

    if kind == "bundle":
        # Stream the inner archive without extracting it to disk.
        with tarfile.open(str(path), "r:*") as t:
            member = t.getmember(INNER)
            src = t.extractfile(member)
            p = subprocess.Popen(dest, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            import threading
            collected = {"stdout": b"", "stderr": b""}

            def drain(name, stream):
                collected[name] = stream.read()

            threads = [
                threading.Thread(target=drain, args=("stdout", p.stdout)),
                threading.Thread(target=drain, args=("stderr", p.stderr)),
            ]
            for th in threads:
                th.start()
            copy_error = None
            try:
                shutil.copyfileobj(src, p.stdin, 1024 * 1024)
            except (BrokenPipeError, OSError) as e:
                copy_error = e
            finally:
                with contextlib.suppress(BrokenPipeError):
                    p.stdin.close()
                for th in threads:
                    th.join()
            rc = p.wait()
            if rc or copy_error:
                fail("Image load failed: " + clean(collected["stderr"].decode(errors="replace"))[-1500:])
    else:
        with path.open("rb") as f:
            p = subprocess.run(dest, stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode:
            fail("Image load failed: " + clean(p.stderr.decode(errors="replace"))[-1500:])
    if not call(target, "image-status", "load-check", image=image)["present"]:
        fail("Archive loaded, but expected image was not found: " + image)
    print("Image available: " + image, file=sys.stderr)


def parse_port(value):
    try:
        p = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Port must be an integer.")
    if not 1024 <= p <= 65535:
        raise argparse.ArgumentTypeError("Host ports must be between 1024 and 65535.")
    return p


def env_or(value, env_name, default=None):
    if value is not None:
        return value
    env = os.environ.get(env_name)
    if env:
        return env
    return default


def parser_for(action):
    p = argparse.ArgumentParser(
        prog=action + "-edir-test.sh",
        description="Standalone test eDirectory container: " + action,
        allow_abbrev=False,
    )
    p.add_argument("name", nargs="?" if action == "create" else None,
                   help="Instance name, e.g. demo1 or edir-933-a")
    p.add_argument("--target", choices=["local", "ssh"], default="local",
                   help="local: Docker on this machine (default). ssh: Docker on a remote host over SSH.")
    p.add_argument("--ssh", metavar="USER@HOST",
                   help="SSH destination for --target ssh (or EDIR_TEST_SSH)")
    p.add_argument("--remote-dir", metavar="PATH",
                   help="Instance base directory on the SSH host (or EDIR_TEST_REMOTE_DIR; default: ~/edir-test-instances)")
    p.add_argument("--local-dir", metavar="PATH",
                   help="Instance base directory for --target local (or EDIR_TEST_LOCAL_DIR; default: ~/edir-test-instances)")
    p.add_argument("--protect", metavar="NAMES",
                   help="Comma-separated container/instance names this recipe must refuse to touch (or EDIR_TEST_PROTECTED)")
    p.add_argument("--no-keychain", action="store_true",
                   help="On macOS, do not use the login Keychain; rely on the 0600 admin-password file")
    if action == "create":
        p.add_argument("--port-offset", type=int,
                       help="Add this offset to 389, 636, 524, 8028 and 8030; fail if any resulting port is busy.")
        p.add_argument("--ports", help="Five explicit host ports: LDAP,LDAPS,NCP,HTTP,HTTPS")
        for s in SERVICES:
            p.add_argument("--" + s + "-port", type=parse_port, dest=s + "_port")
        p.add_argument("--tree", help="Tree name (default: EDIR_<NAME>_TREE)")
        p.add_argument("--admin", "--admin-dn", dest="admin", default="admin.system",
                       help="Admin in dotted or LDAP form (default: admin.system)")
        p.add_argument("--bind", metavar="IPV4",
                       help="IPv4 address to publish ports on (or EDIR_TEST_BIND; default: 127.0.0.1 for local, 0.0.0.0 for ssh)")
        p.add_argument("--eba", choices=["yes", "no"], default="no",
                       help="Configure Enhanced Background Authentication (default: no)")
        pw = p.add_mutually_exclusive_group()
        pw.add_argument("--password-stdin", action="store_true", help="Read one password line from stdin")
        pw.add_argument("--password-keychain", metavar="SERVICE",
                        help="Copy password from an existing macOS login Keychain service")
        p.add_argument("--password-keychain-account", metavar="ACCOUNT",
                       help="Account for --password-keychain")
        load = p.add_mutually_exclusive_group()
        load.add_argument("--load-image", action="store_true", help="Load --archive if the image is missing")
        load.add_argument("--load-image-only", action="store_true", help="Only load --archive; do not create an instance")
        load.add_argument("--pull", action="store_true", help="Pull --image from its registry if it is not present locally")
        p.add_argument("--archive", default=os.environ.get("EDIR_TEST_ARCHIVE"),
                       help="Your OpenText eDirectory container bundle or a Docker image archive (or EDIR_TEST_ARCHIVE)")
        p.add_argument("--image", default=os.environ.get("EDIR_TEST_IMAGE") or DEFAULT_IMAGE,
                       help="Image reference, e.g. registry.example.com/idm/edirectory:9.3.3.0200 (or EDIR_TEST_IMAGE; default: %(default)s)")
        p.add_argument("--timeout", type=int, default=600, help="Seconds to wait for initialization and for readiness (default: 600)")
        p.add_argument("--dry-run", action="store_true", help="Check availability and show the plan without changing anything")
    elif action == "destroy":
        p.add_argument("--purge", action="store_true", help="Also delete this instance's data, credential file and Keychain entry")
        p.add_argument("--dry-run", action="store_true", help="Check ownership and show what would be removed")
    elif action == "verify":
        p.add_argument("--start", action="store_true", help="Start this existing instance if stopped, then verify LDAPS")
        p.add_argument("--timeout", type=int, default=600)
    return p


BASE_SPEC = DEFAULT_DIR
USE_KEYCHAIN = False


def configure(a):
    """Resolve target, SSH destination, base directory and protected names."""
    global SSH_DEST, BASE_SPEC, PROTECTED, USE_KEYCHAIN
    target = a.target
    ssh_dest = env_or(a.ssh, "EDIR_TEST_SSH")
    remote_dir = env_or(a.remote_dir, "EDIR_TEST_REMOTE_DIR")
    local_dir = env_or(a.local_dir, "EDIR_TEST_LOCAL_DIR")
    if target == "ssh":
        if not ssh_dest:
            fail("--target ssh requires --ssh <user@host> (or EDIR_TEST_SSH).")
        if not re.fullmatch(r"(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+", ssh_dest) or ssh_dest.startswith("-"):
            fail("--ssh must look like user@host or host.")
        if local_dir and a.local_dir:
            fail("--local-dir applies only to --target local.")
        SSH_DEST = ssh_dest
        BASE_SPEC = remote_dir or DEFAULT_DIR
    else:
        if a.ssh or a.remote_dir:
            fail("--ssh and --remote-dir apply only to --target ssh.")
        BASE_SPEC = local_dir or DEFAULT_DIR
    protected = env_or(a.protect, "EDIR_TEST_PROTECTED", "")
    names = set()
    for item in protected.split(","):
        item = item.strip().lstrip("/")
        if not item:
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", item):
            fail("Invalid protected name: " + item)
        names.add(item)
        if item.startswith("edir-standalone-"):
            names.add(item[len("edir-standalone-"):])
    PROTECTED = names
    USE_KEYCHAIN = sys.platform == "darwin" and not a.no_keychain
    return target


def target_flags(meta):
    flags = " --target " + meta["target"]
    if meta["target"] == "ssh" and SSH_DEST:
        flags += " --ssh " + q(SSH_DEST)
    return flags


def summary(meta):
    target = meta["target"]
    name = meta["name"]
    bind = meta["bind"]
    if bind != "0.0.0.0":
        host = bind
    elif target == "ssh" and SSH_DEST:
        host = SSH_DEST.split("@")[-1]
    else:
        host = "127.0.0.1"
    ports = meta["ports"]
    script_dir = str(HERE)
    print("Instance:       " + name)
    print("Target:         " + target + (" (" + SSH_DEST + ")" if target == "ssh" and SSH_DEST else ""))
    print("Image:          " + meta["image"])
    print("Tree:           " + meta["tree"])
    print("Host:           " + host)
    print("Bind address:   " + bind)
    print("LDAP:           %d -> 389" % ports["ldap"])
    print("LDAPS:          %d -> 636" % ports["ldaps"])
    print("NCP:            %d -> 524 (TCP/UDP)" % ports["ncp"])
    print("iMonitor HTTP:  %d -> 8028" % ports["http"])
    print("iMonitor HTTPS: %d -> 8030" % ports["https"])
    print("Admin DN:       " + meta["admin_dn"])
    if meta.get("keychain"):
        lookup = "security find-generic-password -s %s -a %s -w %s" % (
            q(meta["keychain_service"]), q(meta["admin_dn"]), q(keychain_path()))
        print("Keychain:       service=%s account=%s" % (meta["keychain_service"], meta["admin_dn"]))
        print("Capture secret: PW=$(" + lookup + ")  # do not print PW")
    print("Project path:   " + meta["path"])
    print("Credential file: " + str(Path(meta["path"]) / "admin-password") + " (0600)")
    print("Verify:         " + q(script_dir + "/verify-edir-test.sh") + target_flags(meta) + " " + name)
    print("Teardown:       " + q(script_dir + "/destroy-edir-test.sh") + target_flags(meta) + " " + name)
    print("Purge:          " + q(script_dir + "/destroy-edir-test.sh") + target_flags(meta) + " " + name + " --purge")


def read_password(target, name, meta):
    """Keychain on macOS when the instance used it; otherwise the 0600 admin-password file."""
    if USE_KEYCHAIN and meta.get("keychain"):
        try:
            return key_get(meta["keychain_service"], meta["admin_dn"])
        except Error:
            print("Keychain item unavailable; falling back to the instance credential file.", file=sys.stderr)
    return call(target, "credential", name)["password"]


def keychain_item_state(meta):
    """Return 'present', 'absent' or 'error' for this instance's Keychain item on this Mac."""
    if sys.platform != "darwin":
        return "absent"
    check = run(["/usr/bin/security", "find-generic-password", "-s", meta["keychain_service"],
                 "-a", meta["admin_dn"], keychain_path()], check=False)
    return {0: "present", 44: "absent"}.get(check.returncode, "error")


def create(a):
    target = a.target
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", a.image):
        fail("Invalid image reference.")
    if (a.load_image or a.load_image_only) and not a.archive:
        fail("--load-image and --load-image-only require --archive <path> (or EDIR_TEST_ARCHIVE).")
    if a.load_image_only:
        if a.dry_run:
            fail("--dry-run cannot be combined with --load-image-only.")
        load_image(target, a.archive, a.image)
        return
    if not a.name:
        fail("An instance name is required.")
    name = validate_name(a.name)
    if a.timeout < 30:
        fail("--timeout must be at least 30 seconds.")
    tree = (a.tree or ("EDIR_" + name.upper().replace("-", "_") + "_TREE")).upper()
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", tree):
        fail("Tree name must start with a letter and contain at most 32 letters, digits or underscores.")
    admin = parse_admin(a.admin)
    bind = env_or(a.bind, "EDIR_TEST_BIND", "0.0.0.0" if target == "ssh" else "127.0.0.1")
    try:
        bind = str(ipaddress.IPv4Address(bind))
    except ipaddress.AddressValueError:
        fail("--bind must be an IPv4 address.")

    ports = {}
    if a.ports:
        vals = a.ports.split(",")
        if len(vals) != 5:
            fail("--ports requires five comma-separated ports: LDAP,LDAPS,NCP,HTTP,HTTPS")
        try:
            ports = {s: parse_port(v) for s, v in zip(SERVICES, vals)}
        except argparse.ArgumentTypeError as e:
            fail(str(e))
    for s in SERVICES:
        v = getattr(a, s + "_port")
        if v is not None:
            if s in ports:
                fail("Duplicate specification for " + s + " port.")
            ports[s] = v
    if len(set(ports.values())) != len(ports):
        fail("Explicit ports must be distinct.")
    if a.port_offset is not None:
        if ports:
            fail("Use either --port-offset or explicit ports, not both.")
        if any(not 1024 <= STANDARD[s] + a.port_offset <= 65535 for s in SERVICES):
            fail("--port-offset must produce host ports between 1024 and 65535 (valid range: 635-57495).")
    if a.password_keychain_account and not a.password_keychain:
        fail("--password-keychain-account requires --password-keychain.")
    if a.password_keychain and not a.password_keychain_account:
        fail("--password-keychain requires --password-keychain-account.")
    if a.password_keychain and not USE_KEYCHAIN:
        fail("--password-keychain requires the macOS login Keychain (macOS, without --no-keychain).")

    options = {"bind": bind, "ports": ports, "offset": a.port_offset, "image": a.image}
    pre = call(target, "preflight", name, options=options)
    if USE_KEYCHAIN and key_exists(name):
        fail("Keychain service already exists: " + key_service(name) +
             ". Choose another instance name; existing credentials will not be overwritten.")

    meta = dict(admin)
    meta.update({
        "managed_by": MANAGED_BY,
        "id": uuid.uuid4().hex,
        "name": name,
        "target": target,
        "project": project_name(name),
        "path": pre["path"],
        "tree": tree,
        "image": a.image,
        "bind": bind,
        "ports": pre["ports"],
        "eba": a.eba,
        "keychain": USE_KEYCHAIN,
        "keychain_service": key_service(name),
    })
    template = (HERE / "compose.yaml.tmpl").read_text()
    rendered = render_compose(template, meta)

    if a.dry_run:
        print("Dry run: no changes made.")
        print("Target: " + target + (" (" + SSH_DEST + ")" if target == "ssh" else ""))
        print("Bind address: " + bind)
        print("Image: " + a.image)
        print("Image present: " + ("yes" if pre["present"] else "no"))
        print("Project path: " + meta["path"])
        print("Password storage: " + ("macOS login Keychain + " if USE_KEYCHAIN else "") + "0600 admin-password file")
        print(rendered, end="")
        if not pre["present"]:
            if a.pull:
                print("Image would be pulled from its registry.")
            elif a.archive:
                print("Load image with:\n  " + load_command(target, a.archive))
            else:
                print("Image is missing. Use --pull with a registry image, or --load-image --archive <path>.")
        return

    if not pre["present"]:
        if a.load_image:
            load_image(target, a.archive, a.image)
        elif a.pull:
            call(target, "pull", name, image=a.image)
            if not call(target, "image-status", name, image=a.image)["present"]:
                fail("Pulled, but expected image was not found: " + a.image)
        else:
            hint = ("load it from your OpenText bundle with --load-image --archive <path>"
                    if a.image == DEFAULT_IMAGE else "pull it from its registry with --pull")
            if a.archive:
                hint += ", or load it manually:\n  " + load_command(target, a.archive)
            else:
                hint += "."
            fail("Image %s is not present on the %s target. Rerun with --pull if it is in a registry, or %s" %
                 (a.image, target, hint))

    if a.password_stdin:
        if sys.stdin.isatty():
            import getpass
            pw = getpass.getpass("Admin password: ")
        else:
            pw = sys.stdin.readline().rstrip("\r\n")
    elif a.password_keychain:
        pw = key_get(a.password_keychain, a.password_keychain_account)
    else:
        pw = generate_password()
    validate_password(pw)

    if USE_KEYCHAIN:
        key_put(name, meta["admin_dn"], pw)
    print("Creating " + meta["project"] + " on " + target + "; waiting for eDirectory and LDAPS...", file=sys.stderr)
    try:
        result = call(target, "create", name, meta=meta, password=pw,
                      template=template, timeout=a.timeout)
    except Exception:
        # If the target confirms that no instance directory exists, remove the
        # Keychain item created by this attempt. Otherwise retain it for recovery.
        try:
            absent = not call(target, "exists", name)["exists"]
        except Exception:
            absent = False
        if absent and USE_KEYCHAIN:
            try:
                key_delete(name, meta["admin_dn"])
                print("Creation failed before an instance directory was created; removed the new Keychain entry.", file=sys.stderr)
            except Exception:
                print("Creation failed; could not remove Keychain service " + key_service(name), file=sys.stderr)
            raise
        if absent:
            raise
        print("Creation did not complete. Credentials and any created instance were retained for diagnosis.", file=sys.stderr)
        if USE_KEYCHAIN:
            print("Keychain service: " + key_service(name), file=sys.stderr)
        print("Check: " + meta["path"], file=sys.stderr)
        print("To remove this instance: " + q(str(HERE / "destroy-edir-test.sh")) +
              target_flags(meta) + " " + name + " --purge", file=sys.stderr)
        raise
    print("LDAPS bind verification: success")
    summary(result["meta"])


def main():
    os.umask(0o077)
    if len(sys.argv) < 2 or sys.argv[1] not in ("create", "destroy", "verify"):
        print("Use create-edir-test.sh, verify-edir-test.sh or destroy-edir-test.sh.", file=sys.stderr)
        return 2
    action = sys.argv[1]
    p = parser_for(action)
    a = p.parse_args(sys.argv[2:])
    try:
        extra = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".docker" / "bin"),
                 str(Path.home() / ".orbstack" / "bin"), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        os.environ["PATH"] = os.pathsep.join([os.environ.get("PATH", "")] + extra)
        clear_compose_env()
        configure(a)
        if action == "create":
            create(a)
        else:
            name = validate_name(a.name)
            target = a.target
            if action == "verify":
                meta = call(target, "inspect", name)["meta"]
                pw = read_password(target, name, meta)
                if a.start:
                    call(target, "start", name, password=pw, timeout=a.timeout)
                else:
                    call(target, "verify", name, password=pw)
                print("LDAPS bind verification: success (%s, %s)" % (name, target))
            else:
                result = call(target, "destroy", name, purge=a.purge, dry_run=a.dry_run)
                meta = result["meta"]
                if a.dry_run:
                    print("Dry run: would remove container and network for " + meta["project"] +
                          (" and purge data and credentials." if a.purge else "; data and credentials would be retained."))
                elif a.purge:
                    state = keychain_item_state(meta) if meta.get("keychain", True) else "absent"
                    if state == "present":
                        key_delete(name, meta["admin_dn"])
                        print("Purged instance data and its Keychain entry on this Mac.")
                    elif state == "absent":
                        print("Purged instance data and its credential file.")
                    else:
                        fail("Instance data was purged, but the Keychain could not be checked. Remove service " +
                             meta["keychain_service"] + " manually.")
                else:
                    print("Removed container and network for " + meta["project"] + ".")
                    print("Retained data and credentials: " + meta["path"])
                    if meta.get("keychain"):
                        print("Retained Keychain service: " + meta["keychain_service"])
                    print("Run the same destroy command with --purge to delete retained data and credentials.")
        return 0
    except (Error, OSError, ValueError) as e:
        print("ERROR: " + str(e), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted. Check the instance directory before retrying.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
