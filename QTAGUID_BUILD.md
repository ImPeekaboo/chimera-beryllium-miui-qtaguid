# Chimera V5: MIUI Android 10 qtaguid build

This branch preserves the running Poco F1 kernel's source release and restores the legacy Android xt_qtaguid accounting path. It builds one recovery ZIP for beryllium, NSE (non-system-ext), GPU OC805.

## Pinned inputs

- Kernel source: xMikkkaa/chimera_kernel_beryllium, tag V5-PGO-Thin-LTO, commit 535026c1a9afe26fce75c66ece3a142d5e0df7bd. The tag's Image.gz-dtb was byte-identical to the running boot image and the local official Chimera-V5-NSE-OC805.zip payload.
- KernelSU submodule: Baka-SU/BakaSU, commit 61e2ce83055e015e97e1e0f5b303b060b6c6a01f; pinned so the build does not silently move KSU. This is the KSU commit selected to match the active kernel's BakaSU generation and version code.
- Toolchain: Neutron Clang catalogue tag 06092026 (Clang 24.0.0git), downloaded directly as the 06092026 archive and checked against SHA-256 531083928c8e37f6b31e324dbfd0b5a8323f989b1c57ff2c1368b889b5b1bd30. The workflow uses the GitHub-hosted ubuntu-24.04 runner; an upstream Actions run installed this same Clang build on that runner version.
- Installer: xMikkkaa/AnyKernel3 commit aaaf75fb80793f9cc341e3f64d1c52d2364b7a1c, the Beryllium installer used by the upstream build. It checks beryllium and writes the boot partition via /dev/block/bootdevice/by-name/boot.

## Kernel changes

Only arch/arm64/configs/chimera_defconfig changes. The kernel source already contains the Linux 4.9 qtaguid implementation, its headers, netfilter build entry, and qtaguid_untag() socket hook. The config now enables CONFIG_NETFILTER_XT_MATCH_QTAGUID=y. The tag's Kconfig intentionally makes qtaguid replace the standard owner matcher: both expose the owner iptables match and qtaguid supports the same owner arguments plus UID/tag accounting. Therefore CONFIG_NETFILTER_XT_MATCH_OWNER is set to n, as required by the source Kconfig; the qtaguid implementation supplies that match interface. This is not a simultaneous registration of duplicate owner matches.

The existing BPF/eBPF settings are kept enabled (CONFIG_BPF, CONFIG_BPF_SYSCALL, CONFIG_CGROUP_BPF, CONFIG_NET_CLS_BPF, and CONFIG_BPF_JIT). KSU/SUSFS and all other Chimera settings remain as pinned. No userspace, SELinux, netd, or unrelated kernel source changes are included.

## Build and checks

.github/workflows/build.yml follows the source release script's build parameters and NSE fstab/GPU-OC patching, but invokes release.sh --nse --805 once so the checked-in PGO profile is used and no unrelated variants are built. It runs on pushes to this branch or through workflow_dispatch; the inherited multi-variant build and KernelSU auto-sync workflows are replaced/removed in this branch to keep the build pinned to the source and KSU commits; all compilation, ZIP packaging, and checks run on GitHub-hosted Actions. The workflow checks the final .config, qtaguid markers in vmlinux, expected AnyKernel recovery scripts/device/boot target, ZIP integrity, KSU symbols in vmlinux, and that the packaged kernel image equals the compiled output. It uploads the ZIP, final config, build log, and symbol/validation records as a 30-day Actions artifact.

The build validates packaging and static kernel contents. It cannot prove MIUI runtime counters work until the kernel is independently tested on a device; this workflow does not flash or modify any device.

The CI validator compares resolved upstream and final configurations: only OWNER y-to-n and QTAGUID n-to-y may differ. It parses the packaged arm64 Image and appended DTBs, verifies NSE system/vendor paths, GPU 805 MHz, and compares installer files to the pinned AnyKernel checkout. It saves final.config separately because this source embeds a static stock defconfig in /proc/config.gz for beryllium.

Installer validation compares packaged files byte-for-byte with pinned AnyKernel3. Its update-binary and tools are tracked as mode 0644 upstream; the recovery entry point sets busybox to 0755 and then tools/bin recursively before invoking the installer. The validator checks this initialization sequence rather than requiring non-upstream ZIP permissions.

The first Actions run compiled and packaged successfully. Its validation incorrectly required pre-set execute bits in the ZIP; that validator-only issue is corrected without changing kernel source or the installer. Existing upstream compiler/PGO warnings remain visible in the build log, including profile hash mismatches and LZ4 stack-frame warnings. Static success does not establish boot/runtime safety.
