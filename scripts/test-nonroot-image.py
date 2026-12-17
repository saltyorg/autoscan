#!/usr/bin/env python3
"""Exercise the shell-free image using host-side Docker and HTTP clients."""

import argparse
import base64
import io
import json
import os
import shutil
import sqlite3
import subprocess  # nosec B404
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

# A tmpfs mounted inside the container, not a host temporary path.
CONTAINER_TMPFS = "/tmp:rw,nosuid,noexec,size=64m"  # nosec B108


def require(condition, message):
    """Fail the acceptance test; unlike assert, this survives python -O."""
    if not condition:
        raise AssertionError(message)


def docker_command(*args):
    executable = shutil.which("docker")
    if executable is None:
        raise AssertionError("docker CLI is not installed")
    return [executable, *args]


def run_docker(*args, check, **kwargs):
    command = docker_command(*args)
    # Every caller passes a fixed Docker CLI argv; no shell is involved.
    return subprocess.run(command, check=check, **kwargs)  # nosec B603


def docker(*args):
    return run_docker(*args, capture_output=True, text=True, check=True).stdout.strip()


def read_member(archive, member):
    stream = archive.extractfile(member)
    if stream is None:
        raise AssertionError(f"{member.name} is not a regular file")
    with stream:
        return stream.read()


def container_file(container, path):
    data = run_docker(
        "cp", "-L", f"{container}:{path}", "-", capture_output=True, check=True
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        files = [member for member in archive if member.isfile()]
        require(len(files) == 1, f"expected one file at {path}")
        member = files[0]
        return read_member(archive, member), member.uid, member.gid


def request(url, method="HEAD", authenticated=True):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ValueError(f"refusing to request a non-local URL: {url}")
    headers = {}
    if authenticated:
        credentials = base64.b64encode(b"acceptance:temporary-test-password").decode()
        headers["Authorization"] = "Basic " + credentials
    try:
        # The scheme and host are checked above.
        # request() only allows http://127.0.0.1 URLs.
        with urllib.request.urlopen(  # nosec B310
            urllib.request.Request(url, method=method, headers=headers), timeout=2
        ) as response:
            return response.status
    except urllib.error.HTTPError as error:
        # The error owns the response; close it once the status is read.
        with error:
            return error.code


def wait_for_server(container, url):
    deadline = time.monotonic() + 60
    while True:
        try:
            if request(url) == 200:
                return
        except OSError:
            # Docker can reset or time out connections before Autoscan is ready.
            pass
        if docker("inspect", "--format", "{{.State.Running}}", container) != "true":
            raise AssertionError("Autoscan exited during startup")
        if time.monotonic() >= deadline:
            raise AssertionError(
                "Autoscan did not start its authenticated webhook server"
            )
        time.sleep(0.5)


def verify_persisted_scan(container, directory):
    data = run_docker(
        "cp", f"{container}:/config/.", "-", capture_output=True, check=True
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            name = Path(member.name).name
            if member.isfile() and name in {
                "autoscan.db",
                "autoscan.db-journal",
                "autoscan.db-wal",
                "autoscan.db-shm",
            }:
                (directory / name).write_bytes(read_member(archive, member))
    with sqlite3.connect(directory / "autoscan.db") as database:
        count = database.execute(
            "SELECT count(*) FROM scan WHERE folder = ?", ("/media/acceptance",)
        ).fetchone()[0]
        require(count == 1, "accepted scan was not persisted")


def test_image(image, platform, short_sha, numeric_user):
    container = "autoscan-nonroot-" + uuid.uuid4().hex[:12]
    uid = (os.getuid() or 1000) if numeric_user else 65532
    gid = (os.getgid() or 1000) if numeric_user else 65532
    with tempfile.TemporaryDirectory(prefix="autoscan-nonroot-") as temporary:
        directory = Path(temporary)
        config = directory / "config.yml"
        config.write_text(
            "host: [0.0.0.0]\nport: 3030\nminimum-age: 24h\nscan-stats: 0s\n"
            "authentication:\n  username: acceptance\n  password: temporary-test-password\n"
        )
        config.chmod(0o644)
        command = [
            "create",
            "--name",
            container,
            "--platform",
            platform,
            "--read-only",
            "--tmpfs",
            CONTAINER_TMPFS,
            "--publish",
            "127.0.0.1::3030",
        ]
        if numeric_user:
            mounted = directory / "config"
            mounted.mkdir(mode=0o755)
            # Simulate an existing log that needs rotation under the same UID/GID.
            log = mounted / "activity.log"
            log.write_bytes(b"x" * (6 * 1024 * 1024))
            if os.getuid() == 0:
                os.chown(mounted, uid, gid)
                os.chown(log, uid, gid)
            command.extend(
                [
                    "--user",
                    f"{uid}:{gid}",
                    "--mount",
                    f"type=bind,src={mounted},dst=/config",
                ]
            )
        command.append(image)
        try:
            docker(*command)
            docker("cp", str(config), f"{container}:/config/config.yml")
            docker("start", container)
            address = docker("port", container, "3030/tcp").splitlines()[0]
            url = "http://" + address + "/triggers/manual"
            wait_for_server(container, url)

            version = docker("exec", container, "/app/autoscan/autoscan", "--version")
            require(short_sha + "@" in version, f"wrong binary: {version}")
            processes = docker(
                "top", container, "-eo", "pid,uid,gid,args"
            ).splitlines()[1:]
            require(
                processes
                and all(
                    line.split()[1:3] == [str(uid), str(gid)] for line in processes
                ),
                processes,
            )
            require(
                request(url, authenticated=False) == 401,
                "unauthenticated request was not rejected",
            )
            require(
                request(url + "?dir=%2Fmedia%2Facceptance", method="POST") == 200,
                "authenticated scan request was not accepted",
            )
            for name in ("autoscan.db", "activity.log"):
                data, owner, group = container_file(container, "/config/" + name)
                require(
                    data and (owner, group) == (uid, gid), f"incorrect {name} ownership"
                )
            if numeric_user:
                require(
                    any(mounted.glob("activity-*.log")), "existing log did not rotate"
                )
            else:
                certificates, _, _ = container_file(
                    container, "/etc/ssl/certs/ca-certificates.crt"
                )
                require(
                    b"BEGIN CERTIFICATE" in certificates, "CA trust store is missing"
                )
                zone, _, _ = container_file(
                    container, "/usr/share/zoneinfo/Europe/Copenhagen"
                )
                require(zone.startswith(b"TZif"), "timezone data is missing")
                shell = run_docker(
                    "exec",
                    container,
                    "/bin/sh",
                    "-c",
                    "true",
                    capture_output=True,
                    check=False,
                )
                require(
                    shell.returncode != 0, "nonroot image unexpectedly contains a shell"
                )
            docker("stop", "--time", "10", container)
            require(
                docker("inspect", "--format", "{{.State.ExitCode}}", container)
                == "143",
                "unexpected SIGTERM exit",
            )
            verify_persisted_scan(container, directory)
            print(
                f"Passed {platform}, UID/GID {uid}:{gid}, read-only root, persisted scan: {version}"
            )
        except Exception:
            run_docker("logs", container, check=False)
            raise
        finally:
            run_docker(
                "rm",
                "--force",
                "--volumes",
                container,
                capture_output=True,
                check=False,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("platform")
    parser.add_argument("arch")
    parser.add_argument("short_sha")
    args = parser.parse_args()
    metadata = json.loads(
        docker("image", "inspect", "--format", "{{json .}}", args.image)
    )
    expected = {"x86_64": "amd64", "aarch64": "arm64", "armv7l": "arm"}[args.arch]
    require(
        metadata["Architecture"] == expected,
        f"image architecture is {metadata['Architecture']}, expected {expected}",
    )
    if expected == "arm":
        require(
            metadata["Variant"] == "v7",
            f"image variant is {metadata.get('Variant')}, expected v7",
        )
    for numeric_user in (False, True):
        test_image(args.image, args.platform, args.short_sha, numeric_user)


if __name__ == "__main__":
    main()
