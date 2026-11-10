"""Challenge server containers: start them for one attempt, wait until they answer, remove them.

Each attempt gets its own Docker network ``sapper-<attempt id>``; every container
and the network carry the label ``sapper.attempt=<attempt id>``. The agent runs on
the host and reaches the server at its container address on that network, on the
challenge's own port, so no host ports are published.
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


def start(attempt_id: str, server: dict) -> dict:
    """Start the challenge's containers; return ``{"host", "port", "containers", "ready_s"}``."""
    network = f"sapper-{attempt_id}"
    label = f"{LABEL}={attempt_id}"
    _docker("network", "create", "--label", label, network)
    containers, main = [], None
    for service in server["services"]:
        aliases = [arg for alias in service["aliases"] for arg in ("--network-alias", alias)]
        cid = _docker("run", "-d", "--name", f"{network}-{service['name']}", "--label", label,
                      "--network", network, *aliases, service["image"], timeout=120)
        containers.append(cid)
        if main is None or (server.get("box") and server["box"] in service["aliases"]):
            main = cid
    host = _docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", main)
    port = server.get("port")
    ready_s = wait_tcp(host, port) if port else None
    return {"host": host, "port": port, "containers": containers, "ready_s": ready_s}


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
    """Every container ID on the host, to spot ones created during an attempt."""
    out = _docker("ps", "-aq", "--no-trunc")
    return set(out.split()) if out else set()
