#!/usr/bin/env python3
"""Static validation on the GitHub runner. Never executes installer code."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import zipfile
import zlib


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def config(text):
    result = {}
    for line in text.splitlines():
        m = re.fullmatch(r"(CONFIG_\w+)=(.*)", line)
        off = re.fullmatch(r"# (CONFIG_\w+) is not set", line)
        if m:
            result[m[1]] = m[2]
        elif off:
            result[off[1]] = "n"
    return result


out = Path("out")
cfg = config((out / ".config").read_text())
base = config(Path("baseline-out/.config").read_text())
diff = {k: [base.get(k, "n"), cfg.get(k, "n")]
        for k in sorted(base.keys() | cfg.keys())
        if base.get(k, "n") != cfg.get(k, "n")}
check(diff == {"CONFIG_NETFILTER_XT_MATCH_OWNER": ["y", "n"],
               "CONFIG_NETFILTER_XT_MATCH_QTAGUID": ["n", "y"]},
      "Unexpected final config changes: " + repr(diff))
for name in ("NETFILTER_XT_MATCH_QTAGUID", "NETFILTER_XT_MATCH_SOCKET", "PROC_FS",
             "BPF", "BPF_SYSCALL", "CGROUP_BPF", "NET_CLS_BPF", "BPF_JIT",
             "BPF_JIT_ALWAYS_ON", "KSU", "KSU_SUSFS", "LTO", "LTO_CLANG",
             "THINLTO", "MACH_XIAOMI_E10"):
    check(cfg.get("CONFIG_" + name) == "y", "Required config missing: " + name)
image_path = out / "arch/arm64/boot/Image.gz-dtb"
packed = image_path.read_bytes()
gz = zlib.decompressobj(16 + zlib.MAX_WBITS)
image = gz.decompress(packed) + gz.flush()
check(gz.eof and len(image) > 10000000, "Invalid kernel gzip")
check(image[56:60] == b"ARM\x64", "Invalid arm64 Image header")
for marker in (b"xt_qtaguid", b"iface_stat_fmt", b"iface_stat_all"):
    check(marker in image, "qtaguid binary marker missing: " + repr(marker))
symbols = subprocess.check_output(["llvm-nm", "-a", "out/vmlinux"], text=True)
(out / "vmlinux.symbols").write_text(symbols)
check(re.search(r"\bksu_\w+", symbols), "No KernelSU symbols")
qtaguid_symbols = sorted(set(re.findall(r"\b\w*qtaguid\w*", symbols)))
check(qtaguid_symbols, "No qtaguid ELF symbols")
# Parse the concatenated flattened device trees in the packaged kernel.
rest = gz.unused_data
nodes_seen = 0
models = []
gpu = set()
while rest:
    check(rest[:4] == b"\xd0\x0d\xfe\xed", "Invalid appended DTB magic")
    h = struct.unpack_from(">10I", rest)
    size, so, strings_off = h[1], h[2], h[3]
    check(40 <= size <= len(rest), "Invalid DTB length")
    dt = rest[:size]
    strings = dt[strings_off:strings_off+h[8]]
    pos = so
    stack = []
    props = {}
    while True:
        token = struct.unpack_from(">I", dt, pos)[0]; pos += 4
        if token == 1:
            end = dt.index(b"\0", pos)
            stack.append(dt[pos:end].decode()); pos = (end + 4) & ~3
        elif token == 2:
            stack.pop()
        elif token == 3:
            length, off = struct.unpack_from(">II", dt, pos); pos += 8
            name = strings[off:strings.index(b"\0", off)].decode()
            value = dt[pos:pos+length]; pos = (pos+length+3) & ~3
            props[("/".join(stack), name)] = value
        elif token == 4:
            pass
        elif token == 9:
            break
        else:
            raise SystemExit("Bad FDT token " + str(token))
    model = props.get(("", "model"), b"").rstrip(b"\0").decode()
    models.append(model)
    check("beryllium" in model.lower() or "poco" in model.lower(),
          "Unexpected DTB model: " + model)
    for part in ("system", "vendor"):
        prefix = "/firmware/android/fstab/" + part
        check(props.get((prefix, "compatible")) == ("android,"+part).encode()+b"\0",
              "Missing NSE fstab: " + part)
        check(props.get((prefix, "dev")) ==
              ("/dev/block/platform/soc/1d84000.ufshc/by-name/"+part).encode()+b"\0",
              "Wrong NSE partition: " + part)
    check(not any("fstab/system_ext" in p for p, n in props), "SE DTB in NSE package")
    freqs = [struct.unpack(">I", v)[0] for (p, n), v in props.items()
             if n == "qcom,gpu-freq" and len(v) == 4]
    check(freqs and max(freqs) == 805000000, "Wrong GPU OC DTB")
    gpu.update(freqs)
    nodes_seen += 1
    rest = rest[size:]
check(nodes_seen > 0, "No appended DTBs")
zip_path = out / "zip/Chimera-V5-NSE-OC805.zip"
installer = Path("tools/AnyKernel3")
with zipfile.ZipFile(zip_path) as z:
    check(z.testzip() is None, "ZIP CRC failed")
    files = [n for n in z.namelist() if not n.endswith("/")]
    check(len(files) == len(set(files)), "Duplicate ZIP entries")
    for n in files:
        check(not n.startswith("/") and ".." not in Path(n).parts, "Unsafe ZIP path")
        if n == "Image.gz-dtb":
            check(z.read(n) == packed, "ZIP kernel differs from build output")
        else:
            check((installer / n).is_file(), "Unexpected ZIP file: " + n)
            check(z.read(n) == (installer / n).read_bytes(), "Installer differs: " + n)
    required = ["anykernel.sh", "tools/ak3-core.sh", "tools/busybox", "tools/magiskboot",
                "META-INF/com/google/android/update-binary",
                "META-INF/com/google/android/updater-script", "Image.gz-dtb"]
    check(all(n in files for n in required), "Incomplete recovery installer")
    # Upstream tracks the recovery entry point and tools as mode 0644.
    # Recovery launches update-binary; it makes busybox/tools executable itself.
    updater = z.read("META-INF/com/google/android/update-binary").decode()
    check(updater.startswith("#!/sbin/sh"), "Wrong recovery entry point")
    busybox_assignment = updater.index("BB=$AKHOME/tools/busybox;")
    busybox_chmod = updater.index("chmod 755 $BB;", busybox_assignment)
    tools_chmod = updater.index("$BB chmod -R 755 tools bin;", busybox_chmod)
    busybox_use = updater.index("$BB --install -s bin;", tools_chmod)
    check(busybox_assignment < busybox_chmod < tools_chmod < busybox_use,
          "AnyKernel tool permissions are not prepared before execution")
    ak = z.read("anykernel.sh").decode()
    for text in ("do.devicecheck=1", "device.name1=beryllium",
                 "block=/dev/block/bootdevice/by-name/boot;", "is_slot_device=0;", "write_boot;"):
        check(text in ak, "Incorrect installer target: " + text)
(out / "installer-files.txt").write_text("\n".join(files) + "\n")
shutil.copyfile(out / ".config", out / "final.config")
shutil.copyfile("baseline-out/.config", out / "baseline.config")
(out / "ksu-applied.patch").write_bytes(subprocess.check_output(["git", "-C", "KernelSU", "diff"]))
manifest = {
    "upstream_tag": os.environ["UPSTREAM_TAG"], "upstream_commit": os.environ["UPSTREAM_COMMIT"],
    "build_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    "ksu_commit": subprocess.check_output(["git", "-C", "KernelSU", "rev-parse", "HEAD"], text=True).strip(),
    "anykernel_commit": os.environ["ANYKERNEL_COMMIT"], "clang_tag": os.environ["CLANG_TAG"],
    "device": "beryllium", "variant": "NSE", "gpu_mhz": 805,
    "config_changes": diff, "dtb_count": nodes_seen, "dtb_models": models,
    "gpu_frequencies": sorted(gpu, reverse=True), "qtaguid_symbols": qtaguid_symbols,
    "sha256": {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in [image_path, zip_path, out / "final.config"]},
    "runtime_tested": False,
}
check(manifest["ksu_commit"] == os.environ["KSU_COMMIT"], "KSU commit moved")
(out / "validation.json").write_text(json.dumps(manifest, indent=2) + "\n")
(out / "build-validation.txt").write_text(json.dumps(manifest, indent=2) + "\n")
print(json.dumps(manifest, indent=2))
