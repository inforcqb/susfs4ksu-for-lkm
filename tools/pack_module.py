#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack a flashable KernelSU module from a build's .ko set and susfs_insmod.

Bundles the module scripts, every susfs_guard_lkm-<kmi>.ko found and the loader
into one ZIP, with a generated kmis list, module.prop and provenance.json. The
module picks the .ko matching the device kernel at boot and insmods it once; an
optional --kmi-override writes the same file the loader reads first, which lets a
kernel-specific ZIP (or an advanced operator) skip automatic KMI detection.
"""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ko-dir", required=True, help="directory holding susfs_guard_lkm-*.ko")
    ap.add_argument("--insmod", required=True, help="path to the susfs_insmod binary")
    ap.add_argument("--tag", required=True,
                    help="git tag the version is named after; empty only with --version-name")
    ap.add_argument("--version-name", default="",
                    help="module.prop version string for display; defaults to --tag")
    ap.add_argument("--out", required=True, help="output ZIP path")
    ap.add_argument("--sha", default="", help="commit the module was built from")
    ap.add_argument("--run-id", default="", help="build-lkm-ddk workflow run id")
    ap.add_argument("--ddk-images", default="",
                    help="file holding the JSON list of DDK image references (name@sha256:...)")
    ap.add_argument("--kmi-override", default="",
                    help="force this packaged KMI at install/load time (one of the built KMIs)")
    args = ap.parse_args()
    # module.prop is one key per line, so a newline in either would add a line of its own.
    if any(ord(c) < 0x20 for c in args.tag) or not (args.tag or args.version_name):
        raise SystemExit(f"--tag must be a non-empty single line: {args.tag!r}")
    version = args.version_name or args.tag
    if any(ord(c) < 0x20 for c in version):
        raise SystemExit(f"--version-name must be a single line: {version!r}")

    ko_dir = Path(args.ko_dir)
    insmod = Path(args.insmod)
    kos = sorted(ko_dir.glob("susfs_guard_lkm-*.ko"))
    if not kos:
        raise SystemExit(f"no susfs_guard_lkm-*.ko in {ko_dir}")
    if not insmod.is_file():
        raise SystemExit(f"loader not found: {insmod}")

    kmis = [re.sub(r"^susfs_guard_lkm-|\.ko$", "", p.name) for p in kos]
    for kmi in kmis:
        # module/kmi.sh splits a KMI on the last hyphen, so this is the only usable shape.
        if not re.fullmatch(r"android[0-9]+-[0-9]+(?:\.[0-9]+)*", kmi):
            raise SystemExit(f"unexpected KMI name {kmi!r} in {ko_dir}: expected "
                             f"susfs_guard_lkm-android<release>-<kernel>.ko")
    if args.kmi_override and args.kmi_override not in kmis:
        raise SystemExit(f"--kmi-override {args.kmi_override!r} is not one of {kmis}")
    # epoch seconds: monotonic so two builds on one day still differ, and within int32 until 2038.
    version_code = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    low = min(kmis, key=lambda k: tuple(int(n) for n in k.split("-", 1)[1].split("."))).split("-", 1)[1]
    high = max(kmis, key=lambda k: tuple(int(n) for n in k.split("-", 1)[1].split("."))).split("-", 1)[1]

    # The description is the status line on the KernelSU module card, so it starts out saying
    # the module has not run yet and load.sh replaces it with the outcome of the boot - a
    # device where the load failed and one where it worked should not look the same.
    module_prop = (
        "id=susfs_guard_lkm\n"
        "name=SUSFS Guard (LKM)\n"
        f"version={version}\n"
        f"versionCode={version_code}\n"
        "author=inforcqb\n"
        f"description=not loaded yet - loads the matching .ko on boot "
        f"({len(kmis)} arm64 KMIs, {low}-{high}). Loader only, no rules.\n"
    )
    ddk_images = []
    if args.ddk_images:
        ddk_images = json.loads(Path(args.ddk_images).read_text())
        if not isinstance(ddk_images, list):
            raise SystemExit(f"ddk images file is not a JSON list: {args.ddk_images}")

    provenance = {
        "repository": "https://github.com/inforcqb/susfs4ksu-lkm",
        # A real git tag or null, never a build string: a build off a branch is named after a
        # release tag it is not at, and github_sha below is what says which tree it came from.
        "tag": args.tag or None,
        "version_name": version,
        # The provenance has to say which source and which toolchain produced these
        # bytes; the tag alone ties the ZIP to a name, not to a tree.  Both are
        # recorded only when the caller supplies them (the host pack test does not).
        "github_sha": args.sha or None,
        "github_run_id": int(args.run_id) if args.run_id.isdigit() else None,
        "build_workflow": ".github/workflows/build-ddk.yml",
        "ddk_images": ddk_images,
        "architecture": "arm64",
        "supported_kmis": kmis,
        "kmi_override": args.kmi_override or None,
        "assets_sha256": {p.name: sha256(p) for p in kos} | {insmod.name: sha256(insmod)},
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name in ("post-fs-data.sh", "customize.sh", "kmi.sh", "early-dispatch.sh", "load.sh", "uninstall.sh"):
            z.write(ROOT / "module" / name, name)
        z.writestr("kmis", "".join(k + "\n" for k in kmis))
        z.writestr("kmi_override", args.kmi_override + "\n" if args.kmi_override else "")
        z.writestr("module.prop", module_prop)
        z.write(insmod, "bin/susfs_insmod")
        for p in kos:
            z.write(p, "lib/" + p.name)
        z.write(ROOT / "LICENSE", "LICENSE")
        z.writestr("provenance.json", json.dumps(provenance, indent=2) + "\n")
    print(out)
    print("sha256:", sha256(out))


if __name__ == "__main__":
    main()
