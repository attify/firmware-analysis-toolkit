#!/usr/bin/env python3
"""Prepare one isolated FAT project for the real Archer C20 v4 LuCI case.

Four hash-pinned local inputs; no downloads, QEMU or server. FAT stages and analyzes the project.
"""
import argparse
import hashlib
import json
import os
import posixpath
import shlex
import shutil
import subprocess
import tarfile
from pathlib import Path

SHA = {
    "sysupgrade": "d9666c4cb842bda5169730b4e191c5c2d121a5d0b40c7ee29cb04ce9a5d79059",
    "kernel": "865d6e9054635ccd92c56c736f5d4fcd837988411f490060752f8cb0d106105c",
    "rootfs": "9a62f76e09293e473a8bbeb574c5d2e66f88f1c5db1009b90c016f298ce00e63",
    "e1000": "76ad1c8b9919ff525584581f54925bfbf832b5c95bcf9e78f80d8e9360f68b4c",
}

# Pinned shipped LuCI files. Only disposable staged lab copies are rewritten;
# no vendor JavaScript, firmware asset or lab path is stored in this repo.
LUCI_JS = "www/luci-static/resources/luci.js"
CBI_JS = "www/luci-static/resources/cbi.js"
LUCI_HEADER = "usr/share/ucode/luci/template/header.ut"
THEME_HEADER = "usr/share/ucode/luci/template/themes/bootstrap/header.ut"

LUCI_JS_SHA256 = "c2df9f2291cdc6f4c74f8ec819545fbf44957053033f3362e80eff3794a96e1b"
CBI_JS_SHA256 = "0102055c56e2e0bf7e190eb1df37f5bc4e3be13afe1fb11e4d1276d3d35859de"
LUCI_HEADER_SHA256 = "565b46948eec24b579210bbaa4b63ce517e44ef63c6da757db4db2a6620a32d5"
THEME_HEADER_SHA256 = "ff7b617ed5bccdfc19dc415d86d0ef34d67e1b97f8440eac443b58a6a3ac2308"

# Expected digests of the three patched staged files, computed offline on safe
# copies of the real pinned bytes. These are guards, not editable inputs.
LUCI_JS_PATCHED_SHA256 = "fcec7f261381302bef3fb511319b9da15f02aa35554d9fdd283e4c3253853c00"
LUCI_HEADER_PATCHED_SHA256 = "cd64f6aacc989045540c4c4aa8bba3fb835c632d3cb0ccd1a83463aa8868b990"
THEME_HEADER_PATCHED_SHA256 = "cbedf156cd448e4f04a3c5b4338829c47335b9814f5036d4491d282fe1c796d3"

# Case 1: blocking bootstrap scripts. Keep the original stock tag and startup
# order, add a dedicated onerror flag, then an immediately following inline
# check that writes the identical static tag exactly once on failure only.
# The escaped closing tag keeps the HTML parser from ending the inline script.
LUCI_HEADER_OLD = b'<script src="{{ resource }}/luci.js?v=26.288.56989~75a306d-{{ pkgs_update_time }}"></script>'
LUCI_HEADER_NEW = (
    b'<script onerror="window.__luciNavLuciFailed=true" src="{{ resource }}/luci.js?v=26.288.56989~75a306d-{{ pkgs_update_time }}"></script>\n'
    b'<script>if(window.__luciNavLuciFailed){window.__luciNavLuciFailed=false;document.write(\'<script src="{{ resource }}/luci.js?v=26.288.56989~75a306d-{{ pkgs_update_time }}"><\\/script>\')}</script>\n'
)
THEME_HEADER_OLD = b'<script src="{{ resource }}/cbi.js?v=26.288.56989~75a306d"></script>'
THEME_HEADER_NEW = (
    b'<script onerror="window.__luciNavCbiFailed=true" src="{{ resource }}/cbi.js?v=26.288.56989~75a306d"></script>\n'
    b'<script>if(window.__luciNavCbiFailed){window.__luciNavCbiFailed=false;document.write(\'<script src="{{ resource }}/cbi.js?v=26.288.56989~75a306d"><\\/script>\')}</script>\n'
)

# Case 2: dynamic class/view module loading. Retry only the static same-origin
# module GET inside LuCI.require() when the transport rejects with status 0.
# HTTP errors, compile/parse errors, RPC, form, sign-in and POST are untouched.
LUCI_JS_OLD = b"classes[name]=Request.get(url,{cache:true}).then(compileClass);return classes[name];}"
LUCI_JS_NEW = (
    b"classes[name]=Request.get(url,{cache:true}).catch(e=>{"
    b"if(e instanceof Error&&(e.message=='XHR request timed out'||e.message=='XHR request aborted by browser'))"
    b"return Request.get(url,{cache:true});throw e;}).then(compileClass);return classes[name];}"
)

ALLOWED = ("lib/modules/6.12.112", "etc/modules.d", "etc/modules-boot.d")
MAX_MEMBER = 4 << 20
MAX_TOTAL = 96 << 20
MAX_ENTRIES = 512
NETWORK = """config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config interface 'lan'
\toption device 'eth0'
\toption proto 'static'
\toption ipaddr '10.0.2.15'
\toption netmask '255.255.255.0'
"""


def fail(message):
    raise SystemExit("prepare: " + message)


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pinned(label, value, expected):
    path = Path(value)
    if not path.is_file():
        fail(f"{label} is not a file: {path}")
    actual = digest(path)
    if actual != expected:
        fail(f"{label} SHA-256 mismatch: expected {expected}, got {actual}: {path}")
    return path.resolve()


def member_name(name):
    if name.startswith("./"):
        name = name[2:]
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return None
    normalized = posixpath.normpath(name)
    if normalized != name or normalized == ".." or normalized.startswith("../"):
        return None
    if not any(normalized == root or normalized.startswith(root + "/") for root in ALLOWED):
        return None
    return normalized


def extract_modules(tar_path, root):
    total = entries = 0
    with tarfile.open(tar_path, "r:gz") as archive:
        for member in archive:
            name = member_name(member.name)
            if name is None:
                continue
            out = root / name
            if member.isdir():
                out.mkdir(parents=True, exist_ok=True)
                continue
            if member.issym():
                target = member.linkname
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
                if target.startswith("/") or "\\" in target or "\x00" in target or not any(
                    resolved == allowed or resolved.startswith(allowed + "/") for allowed in ALLOWED
                ):
                    fail(f"unsafe symlink in Malta tar: {member.name} -> {target}")
                out.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(target, out)
                continue
            if not member.isfile() or member.size > MAX_MEMBER:
                fail(f"unexpected or oversized tar member: {member.name}")
            total += member.size
            entries += 1
            if total > MAX_TOTAL or entries > MAX_ENTRIES:
                fail("Malta tar extraction budget exceeded")
            out.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, open(out, "xb") as destination:
                shutil.copyfileobj(source, destination, 1 << 20)


def staged_file(root, relative):
    parts = Path(relative).parts
    walk = root.resolve()
    for part in parts[:-1]:
        walk = walk / part
        if walk.is_symlink():
            fail(f"unsafe symlink in staged guest path: {walk}")
    path = walk / parts[-1]
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        fail(f"unsafe or missing staged guest file: {relative}")
    return path


def patch_luci_nav(root, stock=False):
    """Apply the two bounded LuCI load fixes to the staged lab copy only."""
    targets = (
        (LUCI_HEADER, LUCI_HEADER_SHA256, LUCI_HEADER_PATCHED_SHA256, LUCI_HEADER_OLD, LUCI_HEADER_NEW),
        (THEME_HEADER, THEME_HEADER_SHA256, THEME_HEADER_PATCHED_SHA256, THEME_HEADER_OLD, THEME_HEADER_NEW),
        (LUCI_JS, LUCI_JS_SHA256, LUCI_JS_PATCHED_SHA256, LUCI_JS_OLD, LUCI_JS_NEW),
    )
    # cbi.js is not rewritten; pin it so a mismatched shipped pair is refused.
    cbi = staged_file(root, CBI_JS)
    cbi_digest = digest(cbi)
    if cbi_digest != CBI_JS_SHA256:
        fail(f"LuCI cbi.js SHA-256 mismatch: expected {CBI_JS_SHA256}, got {cbi_digest}: {CBI_JS}")

    checked = []
    for relative, before, after, old, new in targets:
        path = staged_file(root, relative)
        actual = digest(path)
        if actual != before:
            fail(f"{relative} SHA-256 mismatch: expected {before}, got {actual}")
        checked.append((relative, actual))

    if stock:
        print("luci nav: stock script tags and module loader preserved (--stock-luci)")
        for relative, actual in checked + [(CBI_JS, cbi_digest)]:
            print(f"  {relative} SHA-256: {actual} (unchanged)")
        return

    for relative, before, after, old, new in targets:
        path = staged_file(root, relative)
        data = path.read_bytes()
        count = data.count(old)
        if count != 1:
            fail(f"expected exactly one patch site in {relative}, found {count}")
        patched = data.replace(old, new, 1)
        result_digest = hashlib.sha256(patched).hexdigest()
        if result_digest != after:
            fail(f"patched SHA-256 mismatch for {relative}: expected {after}, got {result_digest}")
        temporary = path.with_name(path.name + ".luci-nav.tmp")
        if temporary.is_symlink():
            fail(f"unsafe temporary path: {temporary}")
        with open(temporary, "wb") as destination:
            destination.write(patched)
        os.replace(temporary, path)
        print(f"luci nav: patched {relative} ({before} -> {result_digest})")
    print(f"  {CBI_JS} SHA-256: {cbi_digest} (unchanged)")
    print("  one-time onerror fallback on luci.js/cbi.js; single status-0 retry in LuCI.require")
    print("  auth, ASP, polling, server config and all other staged bytes unchanged")


def write_guest_file(root, relative, data):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        fail(f"unsafe existing guest path: {relative}")
    with open(path, "xb") as destination:
        destination.write(data)


def run(binary, *arguments):
    command = [binary, *map(str, arguments)]
    print("+", " ".join(shlex.quote(part) for part in command), flush=True)
    subprocess.run(command, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysupgrade", required=True, help="local Archer C20 v4 25.12.6 sysupgrade")
    parser.add_argument("--kernel", required=True, help="local Malta/LE 6.12.112 vmlinux ELF")
    parser.add_argument("--rootfs-tar", required=True, help="local official Malta/LE rootfs tar.gz")
    parser.add_argument("--e1000-ko", required=True, help="local matching 6.12.112 e1000.ko")
    parser.add_argument("--output", required=True, help="new directory; must not exist")
    parser.add_argument("--fat-bin", help="FAT CLI (default: $FAT_BIN or fat on PATH)")
    parser.add_argument("--stock-luci", action="store_true",
                        help="keep stock LuCI script tags and module loader in the staged guest (validation only)")
    args = parser.parse_args()

    firmware = pinned("sysupgrade", args.sysupgrade, SHA["sysupgrade"])
    kernel = pinned("kernel", args.kernel, SHA["kernel"])
    tar_path = pinned("rootfs tar", args.rootfs_tar, SHA["rootfs"])
    e1000 = pinned("e1000.ko", args.e1000_ko, SHA["e1000"])
    autoload = b"e1000\n"

    fat = args.fat_bin or os.environ.get("FAT_BIN") or "fat"
    fat_path = shutil.which(fat) if "/" not in fat else fat
    if not fat_path or not Path(fat_path).is_file() or not os.access(fat_path, os.X_OK):
        fail(f"FAT CLI is not executable: {fat} (set FAT_BIN or use --fat-bin)")
    fat = os.path.abspath(fat_path)
    pack_template = Path(__file__).resolve().parents[1] / "tests/fixtures/archer-c20-luci.yaml"
    if not pack_template.is_file():
        fail(f"pack template missing: {pack_template}")

    output = Path(args.output).absolute()
    try:
        output.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        fail(f"output already exists: {output} (use a new directory)")

    run(fat, "new", firmware, "--name", "archer-c20-luci", "--projects-dir", output)
    project = output / "archer-c20-luci"
    run(fat, "extract", project, "--extractor", "native")
    run(fat, "analyze", project)

    manifest_path = project / "work/extraction-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    source_root = Path(manifest["rootfs_path"])
    if not source_root.is_dir():
        fail(f"extracted rootfs missing: {source_root}")
    lab = project / "work/extractions/native/lab/squashfs-root"
    shutil.copytree(source_root, lab, symlinks=True)
    for relative in ALLOWED:
        old = lab / relative
        if old.is_symlink():
            old.unlink()
        elif old.exists():
            shutil.rmtree(old)
    extract_modules(tar_path, lab)
    with open(e1000, "rb") as source, open(lab / "lib/modules/6.12.112/e1000.ko", "xb") as target:
        shutil.copyfileobj(source, target, 1 << 20)
    write_guest_file(lab, "etc/modules.d/35-e1000", autoload)
    write_guest_file(lab, "etc/config/network", NETWORK.encode())
    patch_luci_nav(lab, stock=args.stock_luci)

    link = project / "extracted"
    if not link.is_symlink():
        fail(f"expected FAT extracted symlink: {link}")
    link.unlink()
    link.symlink_to(lab)
    manifest["rootfs_path"] = str(lab)
    for artifact in manifest.get("artifacts", []):
        if artifact.get("format") == "squashfs":
            artifact["output"] = str(lab)
    for tree in manifest.get("filesystem_trees", []):
        if tree.get("role") == "rootfs":
            tree["path"] = str(lab)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

    kernel_dir = output / "kernel"
    kernel_dir.mkdir()
    (kernel_dir / "vmlinux.mipsel.4").symlink_to(kernel)
    (output / "fat-data").mkdir()
    shutil.copyfile(pack_template, output / "pack.yaml")

    suffix = "".join(c if c.isalnum() or c in "-_" else "-" for c in output.name)[:32]
    sid = f"archer-c20-luci-{suffix}"
    q = lambda value: shlex.quote(str(value))
    print(f"""
Prepared {output}/archer-c20-luci (lab rootfs {lab}).
LuCI staging: {'stock script tags and module loader preserved (--stock-luci)' if args.stock_luci else 'one-time status-0 fallbacks on luci.js/cbi.js; single status-0 module GET retry in LuCI.require'}.
No firmware asset, vendor source or file outside the staged guest copy was changed.
Next, in this shell:
  OUT={q(output)}
  FAT={q(fat)}
  PROJ="$OUT/archer-c20-luci"
  PACK="$OUT/pack.yaml"
  SID={q(sid)}

  # Launch; stdout prints "session: ..." and "endpoint http-80: http://127.0.0.1:<port>".
  FAT_DATA_DIR="$OUT/fat-data" \\
  FAT_SYSTEM_KERNEL_DIR="$OUT/kernel" \\
  FAT_SYSTEM_KERNEL_SHA256={SHA['kernel']} \\
    "$FAT" emulate --project "$PROJ" --pack "$PACK" --backend qemu-direct \\
      --substrate-policy system-first --session-id "$SID"

  # After the launch returns, in the same shell, read the live endpoint (port is dynamic):
  "$FAT" emulate --project "$PROJ" --status --session-id "$SID"
  # Open the endpoint http-80 URL from that output in a browser.

  # Stop this session:
  "$FAT" emulate --project "$PROJ" --stop --session-id "$SID"
""")


if __name__ == "__main__":
    main()
