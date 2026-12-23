#!/usr/bin/env python3
"""List untagged Meridian builds. Removal requires an explicit list of full IDs.

Run on the Docker host between builds. Never prune volumes, tagged images,
other applications, parents or build caches. Abort if a rollback pair is broken.
"""
import argparse
import datetime
import fcntl
import os
from pathlib import Path
import subprocess
import json


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def image(ref):
    return json.loads(docker("image", "inspect", ref))[0]


def protected(root):
    keep = set()
    dirs = list(root.iterdir())
    for d in dirs:
        if not d.is_dir():
            continue
        if not (d / "meta.env").is_file() or not (d / "SHA256SUMS").is_file():
            raise RuntimeError("incomplete backup " + d.name)
        subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=d, check=True)
        meta = dict(line.split("=", 1) for line in (d / "meta.env").read_text().splitlines() if "=" in line)
        ref = "meridian-rollback:" + d.name
        if image(ref)["Id"] != meta["IMAGE_ID"]:
            raise RuntimeError("inconsistent backup " + d.name)
        keep.add(meta["IMAGE_ID"])
    containers = docker("ps", "-aq", "--no-trunc").split()
    if containers:
        keep.update(docker("inspect", "--type", "container", "--format", "{{.Image}}", *containers).split())
    return keep


def eligible(item, base, cutoff):
    cfg = item["Config"]
    return (not item.get("RepoTags") and not item.get("RepoDigests")
            and item["RootFS"]["Layers"][:2] == base
            and cfg.get("Entrypoint") == ["/usr/local/bin/meridian"]
            and "MERIDIAN_WEB_DIR=/usr/share/meridian/web" in (cfg.get("Env") or [])
            and item["Created"][:10] < cutoff)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, help="trusted source image for the runtime layers")
    parser.add_argument("--remove", nargs="+", metavar="sha256:ID")
    args = parser.parse_args()
    lock = open(os.getenv("MERIDIAN_LOCK_FILE") or "/run/meridian-upgrade.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    reference = image(args.reference)
    base = reference["RootFS"]["Layers"][:2]
    if len(base) != 2:
        parser.error("missing runtime layers")
    keep = protected(Path(os.getenv("MERIDIAN_BACKUP_DIR") or "/var/lib/meridian-backups"))
    keep.add(reference["Id"])
    cutoff = (datetime.date.today() - datetime.timedelta(days=2)).isoformat()
    dangling = set(docker("image", "ls", "--no-trunc", "-q", "-f", "dangling=true").split())
    candidates = dangling - keep
    if args.remove and not set(args.remove) <= candidates:
        parser.error("ID is protected or no longer dangling")
    for ident in sorted(set(args.remove) if args.remove else candidates):
        item = image(ident)
        if not eligible(item, base, cutoff):
            if args.remove:
                parser.error("not an unused Meridian build: " + ident)
            continue
        if args.remove:
            # No --force: Docker must still refuse dependencies and in-use images.
            docker("image", "rm", "--no-prune", ident)
        print(ident, flush=True)


if __name__ == "__main__":
    main()
