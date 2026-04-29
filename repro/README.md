# `repro/test-pkg-store-process-survival.sh`

A `tart`-VM-based reproducer for the SIGBUS-on-`/nix/store`-resident-processes
bug fixed by [`encrypt-apfs-skip-unmount-when-already-mounted`](https://github.com/johannschweyer-shopify/nix-installer/tree/encrypt-apfs-skip-unmount-when-already-mounted)
on this fork.

## What it tests

The trailing `diskutil unmount force <name>` in `EncryptApfsVolume::execute`
runs unconditionally. On a host where `/nix` is already correctly mounted
and processes are actively executing from `/nix/store`, the force-unmount
severs the backing for their mmap'd executable text and shared libraries;
macOS then delivers `SIGBUS` to each affected process the next time it
touches a page in the severed mapping — terminals, editors, GUI apps die
mid-install.

The harness:

1. Boots a vanilla macOS VM in [`tart`](https://github.com/cirruslabs/tart).
2. Installs vanilla nix via a pinned upstream `nix-installer` release —
   i.e. sets up the pre-state you'd see on a host that bootstrapped its
   `/nix` volume with a vanilla nix install before being upgraded to
   Determinate.
3. Spawns 4 long-running probe processes designed to isolate which
   relationship to `/nix/store` triggers the kill (mmap'd executable
   from `/nix/store`, system bash with cwd in `/nix/store`, etc.).
4. Captures pre-state, runs a chosen test case, captures post-state.
5. Reports which probes died, with decoded exit codes (138 = `SIGBUS`).

## Prerequisites

- macOS with `tart` and `sshpass`. From a Nix shell:

  ```sh
  NIXPKGS_ALLOW_UNFREE=1 nix-shell -p tart -p sshpass
  ```

- A `macos-tahoe-vanilla` (or compatible) base image. The default is
  `ghcr.io/cirruslabs/macos-tahoe-vanilla:latest`; override with
  `--image`.

## Cases

| `--case` | What it does |
|---|---|
| `unmount` | `sudo diskutil unmount force /nix` then remount. Mechanism check, no installer involved. |
| `pkg` | `sudo installer -verboseR -pkg Determinate.pkg -tgt /`. The real-world trigger. |
| `installer-cli` | Open-source `nix-installer` directly, replicating the `.pkg`'s `split-receipt → uninstall-phase1 → install` orchestration. With `--installer-binary <path>` you can swap in a host-built binary to validate a patch end-to-end through the same code path the `.pkg` invokes internally. |
| `pkg-patched` | Same as `pkg` but takes `--installer-pkg <path>` to a re-flattened patched `.pkg`. |
| `prep-installer-cli` / `prep-pkg` | Demonstrate a state-based mitigation that satisfies `EncryptApfsVolume::plan`'s `Completed` short-circuit, skipping the unmount without an upstream patch. |
| `lsof-preflight` | Scan `lsof` for `/nix/store` users and emit a SAFE/UNSAFE verdict. No installer. |

## Common invocations

```sh
# Mechanism check — does a forced unmount of /nix alone kill /nix/store-resident
# processes? (No installer, no closed-source code involved.)
./test-pkg-store-process-survival.sh --case unmount --keep

# Confirm the .pkg actually unmounts /nix via fs_usage syscall trace.
./test-pkg-store-process-survival.sh --case pkg \
    --capture-syslog --capture-fs-usage --keep

# Same, via the open-source CLI directly (the .pkg is a wrapper around it).
./test-pkg-store-process-survival.sh --case installer-cli \
    --capture-syslog --capture-fs-usage --keep

# Validate a patched nix-installer end-to-end via the open-source CLI:
./test-pkg-store-process-survival.sh --case installer-cli \
    --installer-binary /path/to/host-built/nix-installer \
    --capture-syslog --capture-fs-usage --keep

# Validate a patched binary via the production .pkg path: re-flatten
# Determinate.pkg with the patched nix-installer swapped into Scripts/,
# then install via installer(8) (signature is lost, but installer(8)
# from the CLI accepts unsigned pkgs):
./test-pkg-store-process-survival.sh --case pkg-patched \
    --installer-pkg /path/to/Determinate-patched.pkg \
    --capture-syslog --capture-fs-usage --keep
```

## Verdicts

- The `unmount`, `pkg`, and `installer-cli` (without `--installer-binary`)
  cases are **diagnostic** — they capture probe outcomes and the
  `unmount <FORCE> /nix` syscall via `fs_usage`, but don't emit a
  PASS/FAIL.
- The `installer-cli --installer-binary`, `pkg-patched`, `prep-*`
  cases emit a **PASS/FAIL** verdict (`verdict_no_unmount_install`)
  based on whether the install completed with 4/4 probes alive and
  zero `unmount` syscalls against `/nix`.

## Probes

| Probe | Executable | Relationship to `/nix/store` | Expected to die? |
|---|---|---|---|
| 1 | `coreutils sleep` from `/nix/store` | Executable mmap'd from volume; no I/O while sleeping | Survives if kernel only kills on next page touch |
| 2 | `bash` from `/nix/store` in a write loop | Active interpreter, touches text pages every loop | Dies if mappings are severed |
| 3 | `python3Minimal` from `/nix/store` in a write loop | Interpreter + many `.so` files mmap'd | Dies, closest analog to ghostty/logseq |
| 4 | system `/bin/bash` with cwd inside `/nix/store` | Only its cwd entry is on the volume | **Control:** survives unless cause is broader than mmap |

The probe wrapper is a system `/bin/bash` (so the supervisor itself can
report exit codes after the volume goes away). Exit codes >128 decode
to the killing signal: 137=`SIGKILL`, 138=`SIGBUS`, 139=`SIGSEGV`.

## What it captures (with `--capture-fs-usage --capture-syslog`)

- `/tmp/fs_usage.log` — `fs_usage -w -f filesys` system-wide trace,
  post-processed at end of run for `mount` / `unmount` opcodes and
  any line mentioning `/nix`.
- `/tmp/log-stream.ndjson` — `log stream` filtered for diskmanagement,
  diskarbitration, installer, and `/nix` events.

These are the most direct way to confirm a closed-source installer's
mount behaviour without disabling SIP or attaching `dtrace` / `dtruss`.

## Notes

- Some prerequisite tools are macOS-only (`fs_usage`, `diskutil`,
  `tart`). The harness only runs on macOS hosts.
- The harness assumes the host can pull the upstream Determinate `.pkg`
  and the upstream `nix-installer` from `install.determinate.systems`.
- `--keep` preserves the VM after the run; SSH details are printed at
  the end.
