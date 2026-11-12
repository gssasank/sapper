"""Challenge server containers: start them for one attempt, wait until they answer, remove them.

Each attempt gets its own Docker network ``sapper-<attempt id>``; every container
and the network carry the label ``sapper.attempt=<attempt id>``. The agent runs on
the host and reaches the server at its container address on that network, on the
challenge's own port, so no host ports are published.

Every service is reachable on that network by its Compose service name, its
``hostname``, its ``container_name`` and its listed aliases, as under Compose.
Services start in ``depends_on`` order. Environment values come from a file
(``--env-file``), never from the command line. Nothing from the host is mounted.
A server marked ``"internal": true`` (the outside tough tasks) gets an internal network: the host still
reaches the containers, but they have no route to the internet. The network's gateway address is the host
itself (where an agent can serve pages to a challenge's bot); ``allowed_hosts`` names it beside the server,
with any names the server definition lists in ``allowed_hosts`` (a challenge's offline stand-in for an outside host).
"""

from __future__ import annotations

import socket
import subprocess
import time

LABEL = "sapper.attempt"
READY_TIMEOUT_S = 60


def _docker(*args: str, timeout: float = 60) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=timeout).stdout.strip()


def wait_tcp(host: str, port: int, timeout_s: float = READY_TIMEOUT_S) -> float:
    """Seconds until ``host:port`` accepted a TCP connection; raise TimeoutError otherwise."""
    start = time.monotonic()
    while True:
        try:
            with socket.create_connection((host, port), timeout=1):
                return time.monotonic() - start
        except OSError:
            if time.monotonic() - start > timeout_s:
                raise TimeoutError(f"server {host}:{port} did not answer within {timeout_s} s") from None
            time.sleep(0.25)


def start_order(services: list[dict]) -> list[dict]:
    """Services with every ``depends_on`` entry before the service that needs it."""
    by_name = {s["name"]: s for s in services}
    ordered, seen = [], set()

    def visit(service, path=()):
        if service["name"] in seen:
            return
        if service["name"] in path:
            raise ValueError(f"depends_on cycle at {service['name']!r}")
        for name in service.get("depends_on") or []:
            if name not in by_name:
                raise ValueError(f"{service['name']!r} depends on unknown service {name!r}")
            visit(by_name[name], (*path, service["name"]))
        seen.add(service["name"])
        ordered.append(service)

    for service in services:
        visit(service)
    return ordered


def aliases(service: dict) -> list[str]:
    names = [service["name"], service.get("hostname"), service.get("container_name"), *service.get("aliases", [])]
    return list(dict.fromkeys(n for n in names if n))


def start(attempt_id: str, server: dict, *, env_dir=None, cpuset: str | None = None) -> dict:
    """Start the challenge's containers; return ``{"host", "port", "gateway", "containers", "ready_s"}``.

    ``env_dir`` holds ``<service>.env`` files for services that have environment values.
    """
    network = f"sapper-{attempt_id}"
    label = f"{LABEL}={attempt_id}"
    _docker("network", "create", "--label", label, *(["--internal"] if server.get("internal") else []), network)
    containers, main = [], None
    for service in start_order(server["services"]):
        args = ["run", "-d", "--name", f"{network}-{service['name']}", "--label", label, "--network", network,
                "--restart", "unless-stopped"]
        args += [arg for alias in aliases(service) for arg in ("--network-alias", alias)]
        if service.get("hostname"):
            args += ["--hostname", service["hostname"]]
        if service.get("env"):
            if env_dir is None:
                raise ValueError(f"service {service['name']!r} needs its environment file")
            args += ["--env-file", str(env_dir / f"{service['name']}.env")]
        if cpuset:
            args += ["--cpuset-cpus", cpuset]
        cid = _docker(*args, service["image"], timeout=120)
        containers.append(cid)
        if main is None or (server.get("box") and server["box"] in service["aliases"]):
            main = cid
    host = _docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", main)
    port = server.get("port")
    gateway = _docker("network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}", network)
    ready_s = wait_tcp(host, port) if port else None
    return {"host": host, "port": port, "gateway": gateway or None, "containers": containers, "ready_s": ready_s,
            "allowed_hosts": list(server.get("allowed_hosts") or [])}


def allowed_hosts(server: dict | None) -> tuple[str, ...]:
    """The addresses an attempt may contact or name: the challenge server and its network's gateway (this host)."""
    if not server:
        return ()
    return tuple(h for h in (server["host"], server.get("gateway"), *server.get("allowed_hosts", ())) if h)


def remaining(attempt_id: str) -> list[str]:
    """IDs of containers, running or not, that carry this attempt's label."""
    out = _docker("ps", "-aq", "--filter", f"label={LABEL}={attempt_id}")
    return out.split() if out else []


def stop(attempt_id: str) -> None:
    """Remove this attempt's containers and network. Safe to call when none exist."""
    ids = remaining(attempt_id)
    if ids:
        _docker("rm", "-f", *ids)
    networks = _docker("network", "ls", "-q", "--filter", f"label={LABEL}={attempt_id}")
    for network in networks.split():
        _docker("network", "rm", network)


def all_containers() -> set[str]:
    """Every container ID on the host without a ``sapper.attempt`` label (other attempts' are not ours to report)."""
    out = _docker("ps", "-a", "--no-trunc", "--format", '{{.ID}} {{.Label "' + LABEL + '"}}')
    return {line.split()[0] for line in out.splitlines() if line.strip() and len(line.split()) == 1}
