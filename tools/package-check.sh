#!/usr/bin/env bash
# Fail unless the workspace is fit to publish to crates.io: every crate is named quicst or
# quicst-*, each publishable one carries its metadata and licence files, and cargo can package
# and build them all from the package contents alone.
#
#   tools/package-check.sh
set -eu -o pipefail
cd "$(dirname "$0")/.."
python3 -I - <<'PY'
import glob, json, os, re, shutil, subprocess, sys, tempfile

def cargo(*args):
    return subprocess.run(["cargo", *args], check=True, capture_output=True, text=True).stdout

meta = json.loads(cargo("metadata", "--no-deps", "--format-version", "1"))
bad, publishable = [], []
# A crate name without the prefix, but not a directory such as crates/quic-wt.
OLD_NAME = re.compile(r"(?<![\w/-])quic-(?:wire|crypto|recovery|udp|proto|driver|wt|capi|jni|harness)\b")
for p in sorted(meta["packages"], key=lambda p: p["name"]):
    name, directory = p["name"], os.path.dirname(p["manifest_path"])
    if name != "quicst" and not name.startswith("quicst-"):
        bad.append(f"{name}: the name lacks the quicst- prefix")
    if p["publish"] == []:
        continue
    publishable.append(name)
    for field in ("description", "license", "repository", "readme", "keywords", "categories"):
        if not p[field]:
            bad.append(f"{name}: no {field}")
    listed = cargo("package", "--list", "--allow-dirty", "-p", name).split()
    # The description and the packaged text must not call our crates by their old names.
    packaged = [f for f in listed if os.path.isfile(os.path.join(directory, f))]
    for f, text in [("description", p["description"] or "")] + [
        (f, open(os.path.join(directory, f), encoding="utf-8", errors="replace").read()) for f in packaged
    ]:
        for old in sorted(set(OLD_NAME.findall(text))):
            bad.append(f"{name}: {f} mentions {old}")
    wanted = ["LICENSE", "README.md"] + (["NOTICE"] if name == "quicst-wt" else [])
    for f in wanted:
        if f not in listed:
            bad.append(f"{name}: {f} is not in the package")
        elif f != "README.md" and open(os.path.join(directory, f), "rb").read() != open(f, "rb").read():
            bad.append(f"{name}: {f} differs from the one at the top of the repository")
    for dep in p["dependencies"]:
        if dep["name"].startswith("quicst") and dep["kind"] != "dev" and dep["req"] == "*":
            bad.append(f"{name}: dependency {dep['name']} has no version")
if bad:
    sys.exit("package-check:\n  " + "\n  ".join(bad))
args = [a for n in publishable for a in ("-p", n)]
# Cargo unpacks the sibling crates of a dry run into its source cache under the version number
# and never refreshes them, so a second run would build against the first run's code. Drop our
# own crates from the caches of local registries (names start with "-"; crates.io's do not),
# and build in a new target directory so that no old artifact is reused either.
home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
for stale in glob.glob(os.path.join(glob.escape(home), "registry", "*", "-*", "quicst*")):
    shutil.rmtree(stale) if os.path.isdir(stale) else os.remove(stale)
with tempfile.TemporaryDirectory(prefix="package-check-") as target:
    built = subprocess.run(["cargo", "package", "--allow-dirty", "--quiet", *args],
                           env={**os.environ, "CARGO_TARGET_DIR": target})
if built.returncode:
    sys.exit("package-check: the packages do not build")
print(f"package-check: {len(publishable)} crates package and build: {', '.join(publishable)}")
PY
