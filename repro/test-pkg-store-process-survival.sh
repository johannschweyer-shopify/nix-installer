#!/usr/bin/env bash
#
# test-pkg-store-process-survival.sh — Reproduce the "Determinate Nix .pkg
#                                       installer kills processes running
#                                       from /nix/store" bug.
#
# Hypothesis: the Determinate Nix .pkg installer force-unmounts (and then
# remounts) the /nix APFS volume during install. Any process whose
# executable text pages or shared libraries are mmap'd from that volume
# either gets SIGKILL'd or eventually faults with SIGBUS.
#
# This script reproduces the failure inside a tart VM:
#
#   1. Boot a vanilla macOS VM (no nix preinstalled).
#   2. Install vanilla nix using a pinned upstream Determinate Systems
#      nix-installer (no --determinate flag) — i.e. set up the pre-state
#      that an org bootstrapping macOS dev machines with vanilla nix
#      would have today.
#   3. Spawn 4 long-running "probe" processes with different relationships
#      to /nix/store and capture their PIDs.
#   4. Capture the pre-state of /nix (mount info, device id, lsof for each
#      probe).
#   5. Run the chosen test case:
#
#        unmount        → sudo diskutil unmount force /nix
#                         [observe probe state]
#                         sudo diskutil mount <device>
#                         [observe probe state]
#                         Independently confirms whether forced unmount
#                         alone is sufficient to kill /nix/store-resident
#                         processes. Bypasses the closed-source .pkg.
#
#        pkg            → curl + sudo installer -verboseR -pkg
#                         Determinate.pkg -tgt /
#                         The actual real-world trigger.
#
#        installer-cli  → sh nix-installer.sh install --determinate
#                         --no-confirm
#                         The open-source DetSys nix-installer binary
#                         (the same binary the .pkg wraps). Useful for
#                         deciding whether the CLI variant is a viable
#                         drop-in replacement for the .pkg when shipped
#                         via an MDM-deployed install script.
#
#        prep-installer-cli
#                       → manually encrypt the existing "Nix Store"
#                         volume + add a matching System Keychain
#                         entry + strip vanilla state (receipt-aside,
#                         LaunchDaemon bootout, dscl-clean nixbld),
#                         THEN run the open-source CLI installer.
#                         The Keychain entry causes
#                         EncryptApfsVolume::plan to return Completed
#                         via Path A1 (find-generic-password matches +
#                         the volume already exists), which makes
#                         try_execute() a no-op — including the trailing
#                         `diskutil unmount force "Nix Store"` line.
#                         Expected outcome: install completes without
#                         any /nix unmount and all 4 probes survive.
#                         Candidate MDM-deployable mitigation that
#                         doesn't wait on an upstream fix.
#
#        prep-pkg       → same Keychain + encryption prep as
#                         prep-installer-cli, then run the proprietary
#                         Determinate .pkg via `installer -pkg ...`.
#                         Skips the manual receipt/launchdaemon/nixbld
#                         cleanup because the .pkg's postinstall
#                         handles that itself (and does it more
#                         correctly, via the on-disk v3.10.0 binary's
#                         own phase1-uninstall logic). The .pkg flows
#                         through to the same `nix-installer install`
#                         binary, so Path A1 fires the same way — no
#                         unmount. This is the path an MDM rollout
#                         would actually ship: prep + the existing .pkg.
#
#        lsof-preflight → (no install) Demonstrate a preflight check
#                         that scans `lsof` for processes holding
#                         /nix/store references and decides whether the
#                         install is safe to run right now. Doesn't
#                         actually run any installer. Pattern is meant
#                         to be lifted into the MDM install script.
#
#        both           → Run unmount first; re-spawn probes; then run
#                         pkg. Useful when you want both signals from
#                         one VM. Doesn't include the newer cases.
#
#   6. Capture the post-state of /nix and report which probes died, with
#      the captured exit code (>128 ⇒ killed by signal: 137=SIGKILL,
#      138=SIGBUS, 139=SIGSEGV, etc.).
#
# The 4 probes are designed to isolate which kind of /nix relationship
# matters:
#
#   probe 1 — coreutils `sleep` from /nix/store. Static-ish executable,
#             no I/O while sleeping. If this dies, the kernel is being
#             aggressive about evicting mmap'd backing on unmount.
#   probe 2 — bash from /nix/store running a busy loop that writes a tick
#             file every second. Active interpreter from the volume.
#   probe 3 — python3Minimal from /nix/store running a write loop. The
#             interpreter has many dlopen'd .so files mmap'd from
#             /nix/store — closest to ghostty/logseq.
#   probe 4 — system /bin/bash with cwd inside /nix/store. CONTROL CASE:
#             nothing about the executable lives in /nix; only the cwd
#             entry is on the unmounted volume. If even this dies, the
#             cause is broader than mmap'd pages.
#
# Prerequisites:
#   - tart and sshpass on the host
#     (e.g. NIXPKGS_ALLOW_UNFREE=1 nix-shell -p tart -p sshpass)
#   - macos-tahoe-vanilla VM image already pulled, or pullable on demand
#
# Usage:
#   ./test-pkg-store-process-survival.sh [options]
#
# Options:
#   --case <case>         "unmount", "pkg" (default), "installer-cli",
#                         "prep-installer-cli", "prep-pkg",
#                         "pkg-patched", "lsof-preflight", or "both"
#   --installer-binary <path>
#                         Host path to a locally-built nix-installer
#                         binary. When set with --case installer-cli,
#                         the binary is scp'd into the VM as
#                         /tmp/nix-installer-from-host and used in
#                         place of the curl'd upstream release. Used
#                         to validate a patched nix-installer end-to-
#                         end through the same install code path the
#                         .pkg invokes internally.
#   --installer-pkg <path>
#                         Host path to a locally-built (and
#                         re-flattened, hence unsigned) Determinate
#                         .pkg. Required by --case pkg-patched. The
#                         file is scp'd into the VM as
#                         /tmp/Determinate-from-host.pkg and installed
#                         via `sudo installer -pkg ... -tgt /` (which
#                         doesn't enforce pkg signing from the CLI).
#   --name <name>         VM name (default: store-survival-<case>-<ts>)
#   --image <image>       Base image (default:
#                         ghcr.io/cirruslabs/macos-tahoe-vanilla:latest)
#   --keep                Don't delete the VM on exit
#   --pkg-version <ver>   Determinate .pkg version to install
#                         (default: v3.17.3)
#   --nix-installer-version <ver>
#                         Upstream DetSys nix-installer version used to
#                         set up vanilla nix (default: v3.10.0 — a
#                         pinned upstream release representative of
#                         what a vanilla-nix bootstrap script in the
#                         field would have installed)
#   --capture-syslog      Stream `log stream` filtered for diskmanagement
#                         /diskarbitration/installer messages during the
#                         case to /tmp/log-stream.ndjson on the VM
#   --capture-fs-usage    Capture `fs_usage` syscall trace (filesystem
#                         events only) during the case to
#                         /tmp/fs_usage.log on the VM. After the case
#                         runs, prints a summary of unmount/mount
#                         opcodes and /nix-related activity. This is the
#                         most direct way to confirm whether a closed-
#                         source installer unmounts /nix.
#
#                         Recommended for --case pkg and
#                         --case installer-cli investigations.
#   --settle-seconds <n>  Seconds to wait after spawning probes (and
#                         after running the case) before observing
#                         (default: 10)
#   --help                Show this help
#
# Examples:
#   # Default: just run the .pkg installer and see what dies
#   ./test-pkg-store-process-survival.sh
#
#   # Independent theory test — does a forced unmount alone kill processes?
#   ./test-pkg-store-process-survival.sh --case unmount --keep
#
#   # Confirm the .pkg actually unmounts /nix via fs_usage syscall trace
#   ./test-pkg-store-process-survival.sh --case pkg \
#       --capture-syslog --capture-fs-usage --keep
#
#   # Is the open-source CLI a viable drop-in for the .pkg?
#   ./test-pkg-store-process-survival.sh --case installer-cli \
#       --capture-syslog --capture-fs-usage --keep
#
#   # Validate the encryption-prep-based unmount-skip path with the
#   # open-source CLI installer (full manual cleanup of vanilla state)
#   ./test-pkg-store-process-survival.sh --case prep-installer-cli \
#       --capture-syslog --capture-fs-usage --keep
#
#   # Validate the same mitigation through the actual production path:
#   # prep + the proprietary Determinate .pkg (which handles its own
#   # receipt/launchdaemon/nixbld cleanup via phase1-uninstall)
#   ./test-pkg-store-process-survival.sh --case prep-pkg \
#       --capture-syslog --capture-fs-usage --keep
#
#   # Demonstrate the lsof-based preflight mitigation
#   ./test-pkg-store-process-survival.sh --case lsof-preflight --keep

set -euo pipefail

# ─── Defaults ──────────────────────────────────────────────────────────────
MODE="pkg"
VM_NAME=""
IMAGE="ghcr.io/cirruslabs/macos-tahoe-vanilla:latest"
KEEP_VM=false
PKG_VERSION="v3.17.3"
NIX_INSTALLER_VERSION="v3.10.0"
CAPTURE_SYSLOG=false
CAPTURE_FS_USAGE=false
SETTLE_SECONDS=10
INSTALLER_BINARY=""   # host path to a locally-built nix-installer binary; scp'd to /tmp/nix-installer-from-host on the VM
INSTALLER_PKG=""      # host path to a locally-built Determinate.pkg;     scp'd to /tmp/Determinate-from-host.pkg on the VM

SSH_USER="admin"
SSH_PASS="admin"
SSH_CONTROL_DIR=$(mktemp -d)
SSH_CONTROL_PATH="$SSH_CONTROL_DIR/vm-control"
SSH_OPTS=(
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o PreferredAuthentications=password
  -o PubkeyAuthentication=no
  -o ControlMaster=auto
  -o "ControlPath=$SSH_CONTROL_PATH"
  -o ControlPersist=120
)

BOOT_WAIT=45
SSH_RETRIES=20
SSH_RETRY_DELAY=5
TART_PID=""
VM_IP=""

# ─── Helpers (copied from test-determinate-nix.sh; kept self-contained) ────
log()  { echo "==> $*"; }
warn() { echo "WARNING: $*" >&2; }

ssh_vm() {
  local vm_ip="$1"; shift
  sshpass -p "$SSH_PASS" ssh "${SSH_OPTS[@]}" "$SSH_USER@$vm_ip" "$@"
}

scp_vm() {
  local vm_ip="$1"; shift
  sshpass -p "$SSH_PASS" scp "${SSH_OPTS[@]}" "$@"
}

wait_for_ssh() {
  local vm_ip="$1"
  local attempt=1
  log "Waiting for SSH to become available at $vm_ip..."
  while [ "$attempt" -le "$SSH_RETRIES" ]; do
    if ssh_vm "$vm_ip" "echo ok" &>/dev/null; then
      log "SSH is ready."
      return 0
    fi
    echo "  Attempt $attempt/$SSH_RETRIES failed, retrying in ${SSH_RETRY_DELAY}s..."
    sleep "$SSH_RETRY_DELAY"
    attempt=$((attempt + 1))
  done
  echo "ERROR: SSH not available after $SSH_RETRIES attempts." >&2
  return 1
}

cleanup() {
  log "Cleaning up..."
  if [ -n "$VM_IP" ]; then
    ssh "${SSH_OPTS[@]}" -O exit "$SSH_USER@$VM_IP" 2>/dev/null || true
  fi
  rm -rf "$SSH_CONTROL_DIR"

  if [ -n "$TART_PID" ] && kill -0 "$TART_PID" 2>/dev/null; then
    log "Stopping VM (PID $TART_PID)..."
    tart stop "$VM_NAME" 2>/dev/null || true
    wait "$TART_PID" 2>/dev/null || true
  fi

  if [ "$KEEP_VM" = false ] && [ -n "$VM_NAME" ]; then
    log "Deleting VM '$VM_NAME'..."
    tart delete "$VM_NAME" 2>/dev/null || true
  else
    log "Keeping VM '$VM_NAME' for inspection."
    echo "  To boot:    tart run $VM_NAME --no-graphics &"
    echo "  To SSH in:  sshpass -p admin ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null admin@\$(tart ip $VM_NAME)"
    echo "  To delete:  tart delete $VM_NAME"
  fi
}

usage() {
  sed -En '2,/^[^#]/{ /^#/s/^# ?//p; }' "$0"
  exit 0
}

# ─── Parse args ────────────────────────────────────────────────────────────
while [ $# -gt 0 ]; do
  case "$1" in
    --case)                   MODE="$2"; shift 2 ;;
    --name)                   VM_NAME="$2"; shift 2 ;;
    --image)                  IMAGE="$2"; shift 2 ;;
    --keep)                   KEEP_VM=true; shift ;;
    --pkg-version)            PKG_VERSION="$2"; shift 2 ;;
    --nix-installer-version)  NIX_INSTALLER_VERSION="$2"; shift 2 ;;
    --capture-syslog)         CAPTURE_SYSLOG=true; shift ;;
    --capture-fs-usage)       CAPTURE_FS_USAGE=true; shift ;;
    --settle-seconds)         SETTLE_SECONDS="$2"; shift 2 ;;
    --installer-binary)       INSTALLER_BINARY="$2"; shift 2 ;;
    --installer-pkg)          INSTALLER_PKG="$2"; shift 2 ;;
    --help)                   usage ;;
    *)                        echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

case "$MODE" in
  unmount|pkg|both|installer-cli|prep-installer-cli|prep-pkg|pkg-patched|lsof-preflight) ;;
  *) echo "ERROR: --case must be 'unmount', 'pkg', 'installer-cli', 'prep-installer-cli', 'prep-pkg', 'pkg-patched', 'lsof-preflight', or 'both' (got '$MODE')" >&2; exit 1 ;;
esac

# --case pkg-patched is only meaningful with --installer-pkg.
if [ "$MODE" = "pkg-patched" ] && [ -z "$INSTALLER_PKG" ]; then
  echo "ERROR: --case pkg-patched requires --installer-pkg <path-to-patched.pkg>" >&2
  exit 1
fi

# When set, both --installer-* paths must point at existing files on
# the host. Catch typos early so we don't waste a 6-8 minute VM boot
# discovering the file isn't there.
if [ -n "$INSTALLER_BINARY" ] && [ ! -f "$INSTALLER_BINARY" ]; then
  echo "ERROR: --installer-binary path does not exist: $INSTALLER_BINARY" >&2
  exit 1
fi
if [ -n "$INSTALLER_PKG" ] && [ ! -f "$INSTALLER_PKG" ]; then
  echo "ERROR: --installer-pkg path does not exist: $INSTALLER_PKG" >&2
  exit 1
fi

if [ -z "$VM_NAME" ]; then
  VM_NAME="store-survival-${MODE}-$(date +%Y%m%d-%H%M%S)"
fi

# ─── Preflight ─────────────────────────────────────────────────────────────
for tool in tart sshpass; do
  command -v "$tool" >/dev/null || {
    echo "ERROR: $tool not in PATH" >&2
    echo "  nix-shell -p tart -p sshpass     (sshpass needs NIXPKGS_ALLOW_UNFREE=1)" >&2
    exit 1
  }
done

if tart list | awk '{print $2}' | grep -qx "$VM_NAME"; then
  echo "ERROR: VM '$VM_NAME' already exists. Delete it: tart delete $VM_NAME" >&2
  exit 1
fi

log "Mode: $MODE"
log "VM: $VM_NAME"
log "Image: $IMAGE"
log "Vanilla nix-installer: $NIX_INSTALLER_VERSION"
log "Determinate .pkg: $PKG_VERSION"

trap cleanup EXIT

# ═══════════════════════════════════════════════════════════════════════════
# Phase 1: Clone & boot
# ═══════════════════════════════════════════════════════════════════════════
log "Phase 1: Creating VM '$VM_NAME' from $IMAGE"
tart clone "$IMAGE" "$VM_NAME"
log "Booting VM in headless mode..."
tart run "$VM_NAME" --no-graphics &
TART_PID=$!

sleep "$BOOT_WAIT"

VM_IP=$(tart ip "$VM_NAME" 2>/dev/null || true)
if [ -z "$VM_IP" ]; then
  log "Could not get VM IP yet, waiting longer..."
  sleep 30
  VM_IP=$(tart ip "$VM_NAME")
fi
log "VM IP: $VM_IP"

wait_for_ssh "$VM_IP"

# ═══════════════════════════════════════════════════════════════════════════
# Phase 2: Configure passwordless sudo so the nix-installer doesn't prompt.
# ═══════════════════════════════════════════════════════════════════════════
log "Phase 2: Enabling passwordless sudo for $SSH_USER"
ssh_vm "$VM_IP" "echo '$SSH_PASS' | sudo -S sh -c 'echo \"%admin ALL=(ALL) NOPASSWD: ALL\" > /etc/sudoers.d/nopasswd && chmod 440 /etc/sudoers.d/nopasswd'"

# ═══════════════════════════════════════════════════════════════════════════
# Phase 3: Install vanilla nix using a pinned upstream DetSys nix-installer.
# Mirrors what a vanilla-nix bootstrap script that pins a specific
# nix-installer release would do — produces a vanilla nix install on a
# separate /nix APFS volume, which is the pre-state we want to validate
# the upgrade path against.
# ═══════════════════════════════════════════════════════════════════════════
log "Phase 3: Installing vanilla nix (DetSys nix-installer $NIX_INSTALLER_VERSION)"
ssh_vm "$VM_IP" /bin/bash <<EOF
set -e
curl --proto '=https' --tlsv1.2 -sSf -L \
  "https://install.determinate.systems/nix/tag/$NIX_INSTALLER_VERSION" \
  -o /tmp/install-nix.sh
sh /tmp/install-nix.sh install --no-confirm
EOF

log "Verifying nix install..."
ssh_vm "$VM_IP" /bin/bash <<'EOF'
set -e
. /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh
nix --version
mount | grep -E '/nix( |$)' || true
diskutil info /nix | grep -E 'Device Node|Volume Name|Mount Point' || true
EOF

# ═══════════════════════════════════════════════════════════════════════════
# Phase 4: Deploy the remote helper. This script defines all the probe
# management + case-running functions and is sourced by every subsequent
# ssh call.
# ═══════════════════════════════════════════════════════════════════════════
log "Phase 4: Deploying remote helper"
REMOTE_HELPER=$(mktemp)
cat > "$REMOTE_HELPER" <<'REMOTE_HELPER_EOF'
#!/usr/bin/env bash
# Sourced into a /bin/bash on the VM. Defines functions used by the
# orchestrator: prebuild_probes, spawn_all_probes, verify_all_probes_alive,
# inspect_probes, capture_mount_state, report_probes, and the case_*
# drivers.

set -uo pipefail

# Source nix daemon profile so nix-build, nix-store, etc. are on PATH.
. /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh 2>/dev/null || true

PROBE_DIR=/tmp/probes
mkdir -p "$PROBE_DIR"

prebuild_probes() {
  # Bypass the GitHub API by pointing NIX_PATH at a CDN-backed channel
  # tarball. By default the DetSys installer wires `<nixpkgs>` through the
  # flakes-compat layer to `github:NixOS/nixpkgs/nixpkgs-unstable`, which
  # resolves the branch tip via api.github.com and is aggressively rate-
  # limited for unauthenticated requests. The channel URL below is served
  # from channels.nixos.org's CDN — no GitHub API, no token needed.
  export NIX_PATH="nixpkgs=https://nixos.org/channels/nixpkgs-unstable/nixexprs.tar.xz"
  echo "Pre-building nix derivations for probes (NIX_PATH=$NIX_PATH)..."
  COREUTILS=$(nix-build '<nixpkgs>' -A coreutils      --no-out-link)
  BASH_PKG=$( nix-build '<nixpkgs>' -A bash           --no-out-link)
  PYTHON=$(   nix-build '<nixpkgs>' -A python3Minimal --no-out-link)
  HELLO=$(    nix-build '<nixpkgs>' -A hello          --no-out-link)

  echo "$COREUTILS" > "$PROBE_DIR/coreutils.path"
  echo "$BASH_PKG"  > "$PROBE_DIR/bash.path"
  echo "$PYTHON"    > "$PROBE_DIR/python.path"
  echo "$HELLO"     > "$PROBE_DIR/hello.path"

  echo "  coreutils: $COREUTILS"
  echo "  bash:      $BASH_PKG"
  echo "  python:    $PYTHON"
  echo "  hello:     $HELLO"
}

# spawn_probe NUM DESCRIPTION COMMAND [args...]
#
# Wraps the command in a /bin/bash supervisor (the SYSTEM bash, not the nix
# bash — the supervisor must NOT be in /nix/store, otherwise it might die
# alongside the probe and we'd lose the exit code) that:
#   - records the probe's PID to $PROBE_DIR/probe-N.pid
#   - waits for the probe to exit
#   - records exit_code + died_at_unix to $PROBE_DIR/probe-N.exit
spawn_probe() {
  local num=$1; shift
  local desc=$1; shift
  rm -f "$PROBE_DIR/probe-$num."{pid,out,exit,desc,cmd,tick}
  echo "$desc" > "$PROBE_DIR/probe-$num.desc"
  printf '%q ' "$@" > "$PROBE_DIR/probe-$num.cmd"
  printf '\n' >> "$PROBE_DIR/probe-$num.cmd"

  local supervisor
  supervisor='
    "$@" >> "$0/probe-NUM.out" 2>&1 &
    pid=$!
    echo $pid > "$0/probe-NUM.pid"
    wait $pid
    rc=$?
    {
      echo "exit_code=$rc"
      echo "died_at_unix=$(date +%s)"
    } > "$0/probe-NUM.exit"
  '
  supervisor=${supervisor//NUM/$num}

  /usr/bin/nohup /bin/bash -c "$supervisor" "$PROBE_DIR" "$@" \
    >/dev/null 2>&1 &
  disown

  # Wait briefly for the supervisor to write the pid file
  for _ in $(seq 1 30); do
    [ -f "$PROBE_DIR/probe-$num.pid" ] && return 0
    sleep 0.1
  done
  echo "  WARNING: probe $num supervisor did not write pid file"
  return 1
}

spawn_all_probes() {
  local COREUTILS BASH_PKG PYTHON HELLO
  COREUTILS=$(cat "$PROBE_DIR/coreutils.path")
  BASH_PKG=$( cat "$PROBE_DIR/bash.path")
  PYTHON=$(   cat "$PROBE_DIR/python.path")
  HELLO=$(    cat "$PROBE_DIR/hello.path")

  echo "Spawning probes:"

  spawn_probe 1 \
    "nix coreutils sleep — exec from /nix/store, no I/O while sleeping" \
    "$COREUTILS/bin/sleep" 86400

  spawn_probe 2 \
    "nix bash loop — active interpreter from /nix/store, writes tick every 1s" \
    "$BASH_PKG/bin/bash" -c \
    'while true; do echo "tick $(date +%s)" >> /tmp/probes/probe-2.tick; sleep 1; done'

  spawn_probe 3 \
    "nix python loop — interpreter + libpython from /nix/store, writes tick every 1s" \
    "$PYTHON/bin/python3" -u -c \
    'import time
while True:
    open("/tmp/probes/probe-3.tick", "a").write("tick %d\n" % time.time())
    time.sleep(1)'

  spawn_probe 4 \
    "system /bin/bash with cwd inside /nix/store — CONTROL: no /nix exec/lib" \
    /bin/bash -c "cd '$HELLO/bin' && while true; do sleep 1; done"

  for n in 1 2 3 4; do
    if [ -f "$PROBE_DIR/probe-$n.pid" ]; then
      echo "  probe $n: pid=$(cat "$PROBE_DIR/probe-$n.pid")"
    fi
  done
}

verify_all_probes_alive() {
  local all_ok=true
  for n in 1 2 3 4; do
    if [ ! -f "$PROBE_DIR/probe-$n.pid" ]; then
      echo "  probe $n: NO PID FILE"
      all_ok=false
      continue
    fi
    pid=$(cat "$PROBE_DIR/probe-$n.pid")
    if kill -0 "$pid" 2>/dev/null; then
      echo "  probe $n alive (pid $pid) — $(cat "$PROBE_DIR/probe-$n.desc")"
    else
      echo "  probe $n DEAD (pid $pid) before test even ran — $(cat "$PROBE_DIR/probe-$n.desc")"
      [ -f "$PROBE_DIR/probe-$n.exit" ] && \
        echo "    $(tr '\n' ' ' < "$PROBE_DIR/probe-$n.exit")"
      all_ok=false
    fi
  done
  $all_ok
}

# inspect_probes — show ps line, /nix/store-related lsof entries, and cwd
# for each probe. Useful sanity check that our probes have the relationship
# to /nix/store we expect.
inspect_probes() {
  echo "── probe relationships to /nix/store ──"
  for n in 1 2 3 4; do
    [ -f "$PROBE_DIR/probe-$n.pid" ] || continue
    pid=$(cat "$PROBE_DIR/probe-$n.pid")
    echo "── probe $n (pid=$pid) ── $(cat "$PROBE_DIR/probe-$n.desc")"
    echo "   ps:"
    ps -p "$pid" -o pid,ppid,command 2>&1 | sed 's/^/     /' | head -3
    echo "   lsof entries referencing /nix:"
    /usr/sbin/lsof -p "$pid" 2>/dev/null \
      | grep -E '/nix(/|$)' \
      | head -8 \
      | sed 's/^/     /' \
      || true
    echo "   cwd:"
    /usr/sbin/lsof -p "$pid" -d cwd 2>/dev/null \
      | tail -1 \
      | sed 's/^/     /'
  done
}

capture_mount_state() {
  echo "── mount state for /nix ──"
  echo "[mount]"
  /sbin/mount | grep -E '/nix( |$)' | sed 's/^/  /' || true
  echo "[diskutil info /nix]"
  /usr/sbin/diskutil info /nix 2>&1 \
    | grep -E '(Volume Name|Mount Point|Volume UUID|APFS Volume Disk|Disk / Partition UUID|Device Identifier|Device Node)' \
    | sed 's/^/  /'
  echo "[stat -f device id]"
  echo "  /nix       devid: $(stat -f '%d' /nix       2>/dev/null || echo n/a)"
  echo "  /nix/store devid: $(stat -f '%d' /nix/store 2>/dev/null || echo n/a)"
  echo "[df]"
  /bin/df /nix 2>&1 | sed 's/^/  /'
}

# probe_quick_status — one-line per probe showing alive/dead, used between
# unmount and remount inside case_unmount.
probe_quick_status() {
  local label="$1"
  echo "── probe quick status: $label ──"
  for n in 1 2 3 4; do
    [ -f "$PROBE_DIR/probe-$n.pid" ] || continue
    pid=$(cat "$PROBE_DIR/probe-$n.pid")
    if kill -0 "$pid" 2>/dev/null; then
      echo "  probe $n: ALIVE (pid $pid)"
    else
      ec="?"
      [ -f "$PROBE_DIR/probe-$n.exit" ] && \
        ec=$(grep ^exit_code= "$PROBE_DIR/probe-$n.exit" | cut -d= -f2)
      echo "  probe $n: DEAD (pid $pid, exit_code=$ec)"
    fi
  done
}

report_probes() {
  echo
  echo "════════════════════════════════════════════════════════════════════"
  echo "   PROBE SURVIVAL REPORT"
  echo "════════════════════════════════════════════════════════════════════"
  for n in 1 2 3 4; do
    if [ ! -f "$PROBE_DIR/probe-$n.pid" ]; then
      echo "probe $n: NO PID FILE (spawn failed)"
      continue
    fi
    pid=$(cat "$PROBE_DIR/probe-$n.pid")
    desc=$(cat "$PROBE_DIR/probe-$n.desc")
    cmd=$(cat "$PROBE_DIR/probe-$n.cmd")
    if kill -0 "$pid" 2>/dev/null; then
      printf 'probe %d: ALIVE  pid=%-7s %s\n' "$n" "$pid" "$desc"
    else
      if [ -f "$PROBE_DIR/probe-$n.exit" ]; then
        ec=$(grep ^exit_code=    "$PROBE_DIR/probe-$n.exit" | cut -d= -f2)
        died=$(grep ^died_at_unix= "$PROBE_DIR/probe-$n.exit" | cut -d= -f2)
        sigreason=""
        if [ "$ec" -gt 128 ] 2>/dev/null; then
          signo=$((ec - 128))
          case $signo in
            1)  sigreason=" [SIGHUP]" ;;
            2)  sigreason=" [SIGINT]" ;;
            6)  sigreason=" [SIGABRT]" ;;
            9)  sigreason=" [SIGKILL]" ;;
            10) sigreason=" [SIGBUS]" ;;
            11) sigreason=" [SIGSEGV]" ;;
            13) sigreason=" [SIGPIPE]" ;;
            14) sigreason=" [SIGALRM]" ;;
            15) sigreason=" [SIGTERM]" ;;
            *)  sigreason=" [signal=$signo]" ;;
          esac
        fi
        printf 'probe %d: DEAD   pid=%-7s exit_code=%s%s  died_at_unix=%s\n' \
          "$n" "$pid" "$ec" "$sigreason" "$died"
      else
        printf 'probe %d: DEAD   pid=%-7s (no exit file — the supervisor itself died, almost certainly SIGKILL)\n' \
          "$n" "$pid"
      fi
      printf '         desc: %s\n' "$desc"
      printf '         cmd:  %s' "$cmd"
      if [ -s "$PROBE_DIR/probe-$n.out" ]; then
        printf '         tail of stdout/stderr:\n'
        tail -5 "$PROBE_DIR/probe-$n.out" 2>/dev/null | sed 's/^/           /'
      fi
    fi
  done
}

# case_unmount — force-unmount /nix, observe, then mount it back.
case_unmount() {
  echo
  echo "════════════════════════════════════════════════════════════════════"
  echo "   CASE: force-unmount /nix and remount"
  echo "════════════════════════════════════════════════════════════════════"

  local dev_node
  dev_node=$(/usr/sbin/diskutil info /nix | awk '/Device Node/ {print $3}')
  echo "  Device node before unmount: $dev_node"

  echo "  --- sudo diskutil unmount force /nix ---"
  sudo /usr/sbin/diskutil unmount force /nix 2>&1 | sed 's/^/    /' || true

  sleep 2
  probe_quick_status "after force-unmount, before remount"

  echo "  --- sudo diskutil mount $dev_node ---"
  sudo /usr/sbin/diskutil mount "$dev_node" 2>&1 | sed 's/^/    /' || \
    sudo /usr/sbin/diskutil mount "Nix Store" 2>&1 | sed 's/^/    /' || true

  sleep 2
  probe_quick_status "after remount"
}

# case_installer_cli — run the open-source DetSys nix-installer binary
# (the same binary the .pkg wraps) with --determinate. Used to decide
# whether the CLI variant is a viable drop-in for the .pkg.
#
# Replicates the orchestration the .pkg's postinstall script performs
# when upgrading vanilla → Determinate (extracted from the v3.17.3
# .pkg via `pkgutil --expand-full`):
#
#   1. nix-installer split-receipt --no-confirm
#        # splits existing /nix/receipt.json into uninstall-phase1.json
#        # (daemon plist, nixbld users, nix.conf, etc.) and
#        # uninstall-phase2.json (store contents). Required because the
#        # `install` subcommand parses /nix/receipt.json on startup and
#        # rejects upgrades from incompatible older versions /
#        # different planners ("missing field prefer_upstream" / planner
#        # type mismatch).
#   2. nix-installer uninstall --no-confirm /nix/uninstall-phase1.json
#        # removes upstream nix-daemon's launchd plist + nixbld users +
#        # nix.conf, but leaves /nix/store intact.
#   3. dscl-delete leftover nixbld group/users (paranoia from the pkg).
#   4. rm /nix/receipt.json (will be regenerated by step 6).
#   5. fix /etc/nix/nix.conf perms (the pkg expects 664).
#   6. nix-installer install macos --no-confirm --encrypt true --determinate
#        # the actual install. This is where any unmount of /nix would
#        # happen, via EncryptApfsVolume::execute -> diskutil unmount
#        # force in src/action/macos/encrypt_apfs_volume.rs.
#
# A direct `nix-installer install --determinate` against an existing
# vanilla install fails at step 6's receipt-compatibility check, so
# this dance is the only way to exercise the install code path on top
# of an existing vanilla install — i.e. the only fair comparison to
# `--case pkg`.
case_installer_cli() {
  local installer_version="$1"
  echo
  echo "═════════════════════════════════════════════════════════════════════"
  echo "   CASE: open-source DetSys nix-installer CLI (--determinate, $installer_version)"
  echo "═════════════════════════════════════════════════════════════════════"

  # Download the nix-installer binary directly. nix-installer.sh
  # auto-runs the `install` subcommand for us, but we need access to
  # `split-receipt` and `uninstall` subcommands to mimic the .pkg.
  #
  # NOTE: DetSys's release URLs use `aarch64`, but `uname -m` on
  # Apple Silicon returns `arm64`. Map accordingly.
  local uname_m arch
  uname_m=$(uname -m)
  case "$uname_m" in
    arm64|aarch64) arch=aarch64 ;;
    x86_64)        arch=x86_64 ;;
    *) echo "unsupported arch: $uname_m" >&2; return 1 ;;
  esac
  # If the orchestrator staged a host-built nix-installer (via
  # --installer-binary), prefer it over the upstream release. Lets us
  # validate a patched nix-installer end-to-end through the exact same
  # install code path the .pkg's bundled binary takes.
  if [ -f /tmp/nix-installer-from-host ]; then
    echo "  --- using host-staged nix-installer at /tmp/nix-installer-from-host ---"
    /bin/ls -lh /tmp/nix-installer-from-host | sed 's|^|    |'
    /usr/bin/file /tmp/nix-installer-from-host | sed 's|^|    |'
    /usr/bin/codesign -dv /tmp/nix-installer-from-host 2>&1 | head -3 | sed 's|^|    |' || true
    cp /tmp/nix-installer-from-host /tmp/nix-installer
  else
    echo "  --- downloading nix-installer-${arch}-darwin ($installer_version) ---"
    if ! /usr/bin/curl --proto '=https' --tlsv1.2 -fsSL \
        "https://install.determinate.systems/nix/tag/$installer_version/nix-installer-${arch}-darwin" \
        -o /tmp/nix-installer; then
      echo "  download failed — aborting case_installer_cli" >&2
      return 1
    fi
  fi
  chmod +x /tmp/nix-installer
  ls -lh /tmp/nix-installer
  /tmp/nix-installer --version 2>&1 | sed 's/^/    /' || true

  # Step 1: split the existing vanilla receipt into phase1/phase2 plans.
  echo "  --- step 1: nix-installer split-receipt --no-confirm ---"
  # shellcheck disable=SC2024
  if ! sudo /tmp/nix-installer split-receipt --no-confirm \
      > /tmp/nix-installer-step1-split-receipt.log 2>&1; then
    echo "  (split-receipt exited non-zero — see log)"
  fi
  tail -10 /tmp/nix-installer-step1-split-receipt.log | sed 's/^/    /'
  ls -l /nix/uninstall-phase1.json /nix/uninstall-phase2.json 2>&1 | sed 's/^/    /' || true

  # Step 2: run phase 1 uninstall (clears daemon plist + nix.conf + nixbld
  # users, but leaves /nix/store contents in place).
  echo "  --- step 2: nix-installer uninstall --no-confirm /nix/uninstall-phase1.json ---"
  # shellcheck disable=SC2024
  if ! sudo /tmp/nix-installer uninstall --no-confirm /nix/uninstall-phase1.json \
      > /tmp/nix-installer-step2-uninstall.log 2>&1; then
    echo "  (uninstall phase1 exited non-zero — see log)"
  fi
  tail -10 /tmp/nix-installer-step2-uninstall.log | sed 's/^/    /'

  # Steps 3 & 4: pkg-equivalent cleanup. Phase1 should have removed
  # nixbld users/group, but the pkg defends against leftovers.
  echo "  --- steps 3+4: cleanup nixbld + remove /nix/receipt.json ---"
  sudo dscl . -delete /Groups/nixbld 2>/dev/null || true
  for username in $(sudo dscl . -list /Users 2>/dev/null | grep '^_nixbld' || true); do
    sudo dscl . -delete "/Users/$username" 2>/dev/null || true
  done
  sudo rm -f /nix/receipt.json
  echo "    /nix/receipt.json: $([ -e /nix/receipt.json ] && echo present || echo absent)"

  # Step 5: nix.conf perm fix. nix-installer expects 664; vanilla nix
  # writes it as 644. Skipped if absent or symlink.
  if [ -e /etc/nix/nix.conf ] && [ ! -L /etc/nix/nix.conf ]; then
    echo "  --- step 5: chmod 664 /etc/nix/nix.conf ---"
    sudo chmod 664 /etc/nix/nix.conf
  fi

  # Step 6: the actual install. This is the analog of the .pkg's
  # `./nix-installer install macos --no-confirm --encrypt true --determinate`.
  # We omit --ssl-cert-file because that file is created by the bundled
  # determinate-nixd (not part of the open-source CLI download).
  echo "  --- step 6: nix-installer install macos --no-confirm --encrypt true --determinate ---"
  # shellcheck disable=SC2024
  sudo /tmp/nix-installer install macos --no-confirm --encrypt true --determinate \
    > /tmp/nix-installer.log 2>&1 \
    || echo "  (install exited non-zero — see /tmp/nix-installer.log)"
  echo "  --- last 30 lines of /tmp/nix-installer.log ---"
  tail -30 /tmp/nix-installer.log | sed 's/^/    /'
}

# case_lsof_preflight — demonstrate a mitigation pattern: scan lsof for
# processes holding /nix/store references, decide whether installing now
# would kill user-visible processes, refuse if so. Doesn't actually run
# any installer.
case_lsof_preflight() {
  echo
  echo "═════════════════════════════════════════════════════════════════════"
  echo "   CASE: lsof preflight — would the install be safe to run now?"
  echo "═════════════════════════════════════════════════════════════════════"
  echo "  Premise: scan for processes holding open file descriptors or mmap'd"
  echo "  binaries from /nix/store. If any non-system process holds /nix"
  echo "  references, defer the install — running it now would SIGBUS them."
  echo

  echo "── distinct (USER, PID, COMMAND) holding /nix/store references ──"
  # `sudo lsof` is needed to see fds across all users. -wnP avoids name
  # resolution and warnings. We dedupe by (user, pid, command) which is
  # COMMAND=$1, PID=$2, USER=$3 in lsof's default columns.
  sudo /usr/sbin/lsof -wnP 2>/dev/null \
    | awk '
        NR > 1 && $0 ~ /\/nix\/store/ {
          key=$3" "$2" "$1
          if (!(key in seen)) {
            print key
            seen[key]=1
          }
        }
      ' \
    | sort \
    | head -100

  echo
  echo "── verdict ──"
  # Exclude root-owned processes (system) and _nixbld* (nix build users).
  local count
  count=$(sudo /usr/sbin/lsof -wnP 2>/dev/null \
    | awk '
        NR > 1 && $0 ~ /\/nix\/store/ && $3 != "root" && $3 !~ /^_nixbld/ {
          print $2
        }
      ' \
    | sort -u \
    | wc -l \
    | tr -d ' ')
  echo "Distinct non-system processes with /nix references: $count"
  if [ "$count" -gt 0 ]; then
    echo "VERDICT: UNSAFE — do not run the installer now."
    echo "In production, an MDM install script would exit non-zero here, deferring"
    echo "the install to next reboot or a quiet window."
    return 1
  else
    echo "VERDICT: SAFE — no user processes hold /nix references."
    return 0
  fi
}

# prep_extract_determinate_nixd — [DISABLED, kept for reference]
#
# This function was implemented and validated on 2026-04-28 as
# defensive future-proofing for the Keychain ACL: pre-stage
# determinate-nixd from the Determinate .pkg's payload at
# /usr/local/bin/determinate-nixd so that prep_encrypt_volume's
# `add-generic-password` could include
# `-T /usr/local/bin/determinate-nixd` in the Keychain ACL.
#
# Outcome: the install PASSed (no unmount, probes alive, install
# completed cleanly), but the post-install boot-time
# `determinate-nixd init` invoked by the
# systems.determinate.nix-store LaunchDaemon (RunAtLoad=true)
# HUNG indefinitely in tokio runtime park during the "Updating
# Nix's trusted certificates from Keychain" step. /nix did NOT
# mount on first boot. Same binary runs cleanly in <1s when
# invoked manually from SSH.
#
# Reverted: the function is no longer called by case_prep_*
# functions. prep_encrypt_volume's add-generic-password uses
# the minimum -T list (APFSUserAgent + CSUserAgent + security)
# which has been validated end-to-end including post-install
# boot mount.
#
# Kept here for two reasons: (1) reference for any future
# attempt at this approach with a deeper understanding of the
# boot-context keychain interaction, and (2) the
# `pkgutil --expand-full` + codesign-verify subtask is a
# reasonable building block we may want to reuse independently.
# See the "Pre-extract determinate-nixd" finding in
# test-pkg-store-process-survival.md for the full failed-
# validation write-up.
prep_extract_determinate_nixd() {
  local pkg_version="$1"
  echo
  echo "══════════════════════════════════════════════════════════════════════"
  echo "   PREP: pre-stage determinate-nixd from .pkg for forward-compat ACL"
  echo "══════════════════════════════════════════════════════════════════════"

  # Download the .pkg if it isn't already at the path case_pkg uses.
  # case_prep_pkg's later case_pkg invocation will re-use this file via
  # curl -o (which overwrites by re-downloading). For prep-installer-cli
  # the binary downloaded by `nix-installer install --determinate` will
  # eventually overwrite our staged copy at /usr/local/bin/determinate-
  # nixd; both versions are signed by Determinate Systems with the same
  # team ID, so the ACL DR captured here continues to match.
  if [ ! -f /tmp/Determinate.pkg ]; then
    echo "  --- downloading Determinate.pkg ($pkg_version) ---"
    if ! /usr/bin/curl --proto '=https' --tlsv1.2 -sSf \
        -L "https://install.determinate.systems/determinate-pkg/tag/$pkg_version/Universal" \
        -o /tmp/Determinate.pkg; then
      echo "  ERROR: failed to download Determinate.pkg" >&2
      return 1
    fi
  else
    echo "  --- /tmp/Determinate.pkg already present, skipping download ---"
  fi

  echo "  --- pkgutil --expand-full /tmp/Determinate.pkg ---"
  sudo /bin/rm -rf /tmp/Determinate.pkg.expanded
  if ! sudo /usr/sbin/pkgutil --expand-full /tmp/Determinate.pkg \
      /tmp/Determinate.pkg.expanded; then
    echo "  ERROR: pkgutil --expand-full failed" >&2
    return 1
  fi

  # Locate determinate-nixd in the expanded payload. Constrain the
  # search to a usr/local/bin/ sub-path so we don't accidentally pick
  # up a stray file with the same name elsewhere in the payload.
  # Fall back to a plain name match if the constrained search fails
  # (defensive against future .pkg layout changes).
  local nixd_src
  nixd_src=$(sudo /usr/bin/find /tmp/Determinate.pkg.expanded \
    -type f -path '*/usr/local/bin/determinate-nixd' 2>/dev/null \
    | head -1)
  if [ -z "$nixd_src" ]; then
    echo "  WARN: no determinate-nixd at usr/local/bin/, falling back to name-only search"
    nixd_src=$(sudo /usr/bin/find /tmp/Determinate.pkg.expanded \
      -type f -name 'determinate-nixd' 2>/dev/null | head -1)
  fi
  if [ -z "$nixd_src" ]; then
    echo "  ERROR: determinate-nixd not found in expanded .pkg" >&2
    return 1
  fi
  echo "  --- found determinate-nixd at: $nixd_src ---"

  echo "  --- file metadata (sanity) ---"
  sudo /usr/bin/file "$nixd_src" | sed 's|^|    |'

  # Stage at the install-time path so SecTrustedApplicationCreateFromPath
  # captures the right DR. Match the .pkg's intended ownership/perms
  # (root:wheel 0755). install(1) handles -d and copy with one tool.
  echo "  --- installing to /usr/local/bin/determinate-nixd ---"
  sudo /usr/bin/install -d -m 0755 -o root -g wheel /usr/local/bin
  if ! sudo /usr/bin/install -m 0755 -o root -g wheel \
       "$nixd_src" /usr/local/bin/determinate-nixd; then
    echo "  ERROR: failed to install determinate-nixd to /usr/local/bin" >&2
    return 1
  fi
  /bin/ls -l /usr/local/bin/determinate-nixd | sed 's|^|    |'

  # codesign verification — if the binary lacks a valid signature,
  # SecTrustedApplicationCreateFromPath can't capture a DR and the
  # subsequent add-generic-password -T flag would silently produce
  # an ACL entry that never matches anything. Failing loud here is
  # better than a silent boot-mount break later.
  echo "  --- codesign -dv (must succeed) ---"
  if ! /usr/bin/codesign -dv /usr/local/bin/determinate-nixd 2>&1 \
       | sed 's|^|    |'; then
    echo "  ERROR: codesign verification failed; ACL DR cannot be captured" >&2
    return 1
  fi
}

# prep_encrypt_volume — set up the precise pre-conditions that make
# EncryptApfsVolume::plan return Completed via Path A1, so its execute()
# (and therefore its trailing `diskutil unmount force "Nix Store"`) is
# never invoked.
#
# Source of truth (v3.18.1):
#   src/action/macos/encrypt_apfs_volume.rs::EncryptApfsVolume::plan
#
# Path A1 fires iff:
#   security find-generic-password -a "Nix Store" -s "Nix Store"
#                                  -l "<root_disk> encryption password"
#                                  -D "Encrypted volume password"
#   succeeds, AND
#   CreateApfsVolume::plan returned Completed (i.e. "Nix Store" exists).
#
# The second condition is already true after Phase 3 (vanilla nix
# installed). We arrange the first by calling `add-generic-password`
# with the byte-for-byte tuple plan() looks up.
#
# We also call `diskutil apfs encryptVolume` to actually encrypt the
# volume in-place. This is not strictly required for Path A1 to fire —
# Path A1 only consults the Keychain, not the volume's FileVault state —
# but a real production prep would encrypt the volume so the post-install
# state matches Determinate's mental model. encryptVolume is async and
# does NOT unmount the volume; existing /nix/store-resident processes
# keep running.
prep_encrypt_volume() {
  echo
  echo "═════════════════════════════════════════════════════════════════════"
  echo "   PREP: System Keychain entry + in-place FileVault on 'Nix Store'"
  echo "═════════════════════════════════════════════════════════════════════"

  # Compute root_disk the same way nix-installer's default_root_disk()
  # does: diskutil info -plist / → ParentWholeDisk. On a typical macOS
  # install this is e.g. "disk3" (no /dev/ prefix). The Keychain label
  # produced by EncryptApfsVolume is `format!("{} encryption password",
  # disk.display())`, so it'll be e.g. "disk3 encryption password".
  local root_disk
  root_disk=$(/usr/sbin/diskutil info -plist / \
    | /usr/bin/plutil -extract ParentWholeDisk raw -)
  if [ -z "$root_disk" ]; then
    echo "  ERROR: could not determine root disk" >&2
    return 1
  fi
  echo "  root_disk: $root_disk"

  local kc_account="Nix Store"
  local kc_service="Nix Store"
  local kc_label="$root_disk encryption password"
  local kc_kind="Encrypted volume password"

  # Strong password.
  local password
  password=$(/usr/bin/openssl rand -base64 24)

  # Defensive: remove any prior matching entry so add-generic-password
  # is idempotent. delete-generic-password will print "could not be
  # found" on a clean system; that's fine.
  sudo /usr/bin/security delete-generic-password \
    -a "$kc_account" -s "$kc_service" -l "$kc_label" -D "$kc_kind" \
    /Library/Keychains/System.keychain 2>/dev/null || true

  # Mirror the -T flags EncryptApfsVolume::execute uses (APFSUserAgent,
  # CSUserAgent, security). EncryptApfsVolume::execute also adds
  # /usr/local/bin/determinate-nixd on the Distribution::DeterminateNix
  # branch, but we deliberately omit it here — see the
  # "Pre-extract determinate-nixd" finding in test-pkg-store-process-
  # survival.md for the failed-validation history. tl;dr: we tried
  # adding -T determinate-nixd via a pre-extract step on 2026-04-28;
  # the install PASSed but the post-install boot-time
  # determinate-nixd init hung indefinitely in tokio runtime park
  # during the "Updating Nix's trusted certificates from Keychain"
  # step, which broke /nix mount on first boot. Reverted to the
  # minimum -T list (APFSUserAgent + CSUserAgent + security), which
  # has been validated TWICE end-to-end including post-install boot
  # mount.
  #
  # Step A on 2026-04-28 also empirically confirmed this minimum
  # list is sufficient for today's determinate-nixd: it does the
  # boot mount via DiskArbitration / APFS framework, which dispatches
  # the actual find-generic-password call from APFSUserAgent's
  # process (which IS in our ACL). No -T determinate-nixd needed.
  echo "  --- security add-generic-password (System keychain) ---"
  if ! sudo /usr/bin/security add-generic-password \
      -a "$kc_account" \
      -s "$kc_service" \
      -l "$kc_label" \
      -D "$kc_kind" \
      -j "Added by test harness to skip nix-installer's force-unmount" \
      -w "$password" \
      -T /System/Library/CoreServices/APFSUserAgent \
      -T /System/Library/CoreServices/CSUserAgent \
      -T /usr/bin/security \
      /Library/Keychains/System.keychain; then
    echo "    FAIL — security add-generic-password failed; Path A1 cannot fire. Aborting." >&2
    return 1
  fi
  echo "    OK"
  unset password

  # Sanity-check that EncryptApfsVolume::plan's exact lookup will
  # succeed. If this fails, the install will still hit the unmount.
  echo "  --- verify find-generic-password matches plan() ---"
  if sudo /usr/bin/security find-generic-password \
       -a "$kc_account" -s "$kc_service" \
       -l "$kc_label" -D "$kc_kind" \
       /Library/Keychains/System.keychain >/dev/null 2>&1; then
    echo "    OK — Path A1 in EncryptApfsVolume::plan will fire"
  else
    echo "    FAIL — find-generic-password did not match. Aborting." >&2
    return 1
  fi

  # Encrypt the volume in-place. NOT a force-unmount: APFS encryption
  # runs asynchronously while the volume stays mounted. The probes
  # should keep running through this. (The whole point of the test is
  # to verify that.)
  #
  # We have to read the password back from the Keychain here because
  # we already `unset password` after add-generic-password — we don't
  # want a long-lived plaintext password variable in shell scope.
  echo "  --- diskutil apfs encryptVolume 'Nix Store' (in-place, async) ---"
  local enc_password
  enc_password=$(sudo /usr/bin/security find-generic-password \
    -a "$kc_account" -s "$kc_service" \
    -l "$kc_label" -D "$kc_kind" \
    -w /Library/Keychains/System.keychain)
  if ! sudo /usr/sbin/diskutil apfs encryptVolume "Nix Store" \
       -user disk -passphrase "$enc_password" 2>&1 | sed 's/^/    /'; then
    echo "  (encryptVolume reported an issue; continuing — the Keychain"
    echo "   entry is the actual gate for Path A1)"
  fi
  unset enc_password

  # Show the volume's resulting FileVault state. Should flip to true
  # immediately upon initiation, even though encryption is still
  # converting bytes in the background.
  echo "  --- post-prep volume state ---"
  /usr/sbin/diskutil info "Nix Store" 2>/dev/null \
    | grep -E '(FileVault|Encrypted|Encryption)' \
    | sed 's/^/    /' \
    || true
}

# prep_clean_vanilla_state — strip the bits of vanilla state that would
# otherwise cause `nix-installer install` to refuse the upgrade or race
# with the new daemons on next boot. Mirrors the cleanup the .pkg's
# postinstall performs via split-receipt + phase1-uninstall, but does
# it directly so we don't drag in the .pkg's two-binary dance.
#
# After this:
#   - /nix/receipt.json is moved aside, so install plans fresh and the
#     planner-typetag check (vanilla Nix vs DeterminateNix) doesn't fire.
#   - The vanilla LaunchDaemons are gone, so they don't conflict with
#     systems.determinate.nix-store / org.nixos.determinate-nixd on
#     next boot.
#   - The vanilla nixbld users/group are gone, so CreateUsersAndGroups
#     doesn't trip UserUidMismatch on the upgrade.
#   - /etc/nix/nix.conf has 0664 perms (the value nix-installer expects).
prep_clean_vanilla_state() {
  echo
  echo "═════════════════════════════════════════════════════════════════════"
  echo "   PREP: strip vanilla state so install plans as fresh"
  echo "═════════════════════════════════════════════════════════════════════"

  if [ -e /nix/receipt.json ]; then
    sudo /bin/mv /nix/receipt.json "/nix/.original-receipt.$(date +%s%3N).json"
    echo "  /nix/receipt.json: moved aside"
  else
    echo "  /nix/receipt.json: already absent"
  fi

  for label in org.nixos.nix-daemon org.nixos.darwin-store; do
    sudo /bin/launchctl bootout "system/$label" 2>/dev/null || true
    sudo /bin/rm -f "/Library/LaunchDaemons/$label.plist"
    echo "  $label: booted out + plist removed"
  done

  sudo /usr/bin/dscl . -delete /Groups/nixbld 2>/dev/null || true
  for u in $(sudo /usr/bin/dscl . -list /Users 2>/dev/null | grep '^_nixbld' || true); do
    sudo /usr/bin/dscl . -delete "/Users/$u" 2>/dev/null || true
  done
  echo "  nixbld users/group: deleted"

  if [ -e /etc/nix/nix.conf ] && [ ! -L /etc/nix/nix.conf ]; then
    sudo /bin/chmod 664 /etc/nix/nix.conf
    echo "  /etc/nix/nix.conf: chmod 664"
  fi
}

# case_prep_installer_cli — the candidate MDM-deployable mitigation:
# precondition the system so EncryptApfsVolume::plan returns Completed,
# then run the open-source CLI installer.
#
# Skipped relative to case_installer_cli:
#   - split-receipt subcommand (we just rename the receipt aside)
#   - phase1 uninstall (we do the same cleanup directly via launchctl
#     bootout + dscl + rm)
# Added relative to case_installer_cli:
#   - System Keychain entry matching EncryptApfsVolume::plan's lookup
#   - in-place `diskutil apfs encryptVolume` on "Nix Store"
#
# Expected outcome:
#   - install completes successfully
#   - fs_usage shows ZERO `unmount <FORCE> /nix` syscalls during install
#   - all four probes survive (vs. probes 2 + 3 dying with SIGBUS in
#     --case pkg / --case installer-cli)
case_prep_installer_cli() {
  local installer_version="$1"

  # Hard-fail on prep failure: with the outer script's set -euo
  # pipefail, returning non-zero from this case function aborts the
  # whole run before we reach the install step — which is what we
  # want, because running the install on a system whose Path A1
  # preconditions aren't met would just hit the unmount and produce
  # a misleading false-PASS verdict (no install ran → no unmount
  # syscalls → all probes still alive). The cleanup trap honors
  # --keep so the VM remains for inspection.
  #
  # NOTE: prep_extract_determinate_nixd is intentionally NOT called.
  # See the comment in prep_encrypt_volume and the
  # "Pre-extract determinate-nixd" finding in test-pkg-store-process-
  # survival.md for the failed-validation history.
  prep_encrypt_volume || return 1

  echo
  probe_quick_status "after prep_encrypt_volume, before prep_clean_vanilla_state"

  prep_clean_vanilla_state || return 1

  echo
  probe_quick_status "after prep, before nix-installer install"

  echo
  echo "══════════════════════════════════════════════════════════════════════"
  echo "   CASE: nix-installer install --determinate (post-prep, $installer_version)"
  echo "══════════════════════════════════════════════════════════════════════"

  local uname_m arch
  uname_m=$(uname -m)
  case "$uname_m" in
    arm64|aarch64) arch=aarch64 ;;
    x86_64)        arch=x86_64 ;;
    *) echo "unsupported arch: $uname_m" >&2; return 1 ;;
  esac
  echo "  --- downloading nix-installer-${arch}-darwin ($installer_version) ---"
  if ! /usr/bin/curl --proto '=https' --tlsv1.2 -fsSL \
      "https://install.determinate.systems/nix/tag/$installer_version/nix-installer-${arch}-darwin" \
      -o /tmp/nix-installer; then
    echo "  download failed — aborting case_prep_installer_cli" >&2
    return 1
  fi
  chmod +x /tmp/nix-installer
  /tmp/nix-installer --version 2>&1 | sed 's/^/    /' || true

  echo "  --- nix-installer install macos --no-confirm --encrypt true --determinate ---"
  # shellcheck disable=SC2024
  sudo /tmp/nix-installer install macos --no-confirm --encrypt true --determinate \
    > /tmp/nix-installer.log 2>&1 \
    || echo "  (install exited non-zero — see /tmp/nix-installer.log)"
  echo "  --- last 30 lines of /tmp/nix-installer.log ---"
  tail -30 /tmp/nix-installer.log | sed 's/^/    /'
}

# case_prep_pkg — same Keychain + encryption prep as case_prep_installer_cli,
# but then run the proprietary Determinate .pkg via `installer -pkg ...`
# instead of the open-source CLI binary directly. We DO NOT run
# prep_clean_vanilla_state — the .pkg's postinstall handles that itself,
# and does it more correctly: it invokes the on-disk v3.10.0 binary's
# `uninstall --no-confirm /nix/uninstall-phase1.json`, which knows the
# v3.10.0 receipt schema natively and reverts exactly what the original
# vanilla install added (daemon plist, nixbld users, nix.conf entries).
#
# Both prep-installer-cli and prep-pkg ultimately reach the same
# `nix-installer install` binary, so Path A1 in EncryptApfsVolume::plan
# fires the same way given the same prep state — no unmount, probes
# survive. prep-pkg is the path an MDM rollout would actually ship in production:
# small prep step, then the existing .pkg.
#
# Things that should NOT invalidate Path A1 between prep_encrypt_volume
# and the install step (verified by code review of the .pkg's
# postinstall + nix-installer source; will be re-verified by this case):
#   - split-receipt renames /nix/receipt.json aside; doesn't touch the
#     System Keychain or the volume's mount/encryption state.
#   - phase1-uninstall via on-disk v3.10.0 only removes records that
#     v3.10.0's vanilla plan created; vanilla never created our
#     Keychain entry (encrypt=false), so it isn't touched. The .pkg
#     postinstall doc explicitly states this leaves /nix mounted.
#   - determinate-nixd init --stop-after certificates writes a TLS cert
#     at /etc/nix/macos-keychain.crt; unrelated to volume encryption.
case_prep_pkg() {
  local pkg_version="$1"

  # Hard-fail on prep failure — see comment in case_prep_installer_cli
  # for the rationale.
  #
  # NOTE: prep_extract_determinate_nixd is intentionally NOT called.
  # See the comment in prep_encrypt_volume and the
  # "Pre-extract determinate-nixd" finding in test-pkg-store-process-
  # survival.md for the failed-validation history.
  prep_encrypt_volume || return 1

  echo
  probe_quick_status "after prep_encrypt_volume, before .pkg installer"

  case_pkg "$pkg_version"
}

# verdict_no_unmount_install — explicit pass/fail for cases that ran
# an install and expect zero /nix unmounts (--case prep-installer-cli
# and --case prep-pkg). PASS iff:
#   - all four probes alive at end of run
#   - fs_usage shows zero `unmount` syscalls referencing /nix
# Returns non-zero on FAIL so the orchestrator can react.
verdict_no_unmount_install() {
  local label="${1:-prep install}"
  echo
  echo "═════════════════════════════════════════════════════════════════════"
  echo "   VERDICT — $label: was the install unmount-free?"
  echo "═════════════════════════════════════════════════════════════════════"

  local probes_dead=0
  for n in 1 2 3 4; do
    [ -f "$PROBE_DIR/probe-$n.pid" ] || continue
    pid=$(cat "$PROBE_DIR/probe-$n.pid")
    if ! kill -0 "$pid" 2>/dev/null; then
      probes_dead=$((probes_dead + 1))
    fi
  done

  # Look for any unmount opcode whose argument or follow-on column is /nix.
  # The fs_usage line we saw on `--case pkg` looked like:
  #   ... unmount  <FORCE>            /nix                          ...
  # Match it (and any plain `unmount` on /nix) loosely. Only count if
  # /tmp/fs_usage.log exists — if --capture-fs-usage wasn't used we
  # report N/A and refuse to verdict.
  local unmount_count="n/a"
  if [ -f /tmp/fs_usage.log ]; then
    # `grep -c` already prints "0" to stdout when there are no matches,
    # then exits non-zero. The previous `|| echo 0` fallback caused the
    # captured value to become "0\n0" — which prints fine but trips the
    # `[ "$unmount_count" -gt 0 ]` integer test below. Just swallow
    # grep's non-zero exit with `|| true` and trust the count it printed.
    unmount_count=$(grep -cE 'unmount[[:space:]].*[[:space:]]/nix([[:space:]]|$)' \
      /tmp/fs_usage.log 2>/dev/null || true)
    [ -z "$unmount_count" ] && unmount_count=0
  fi

  echo "  probes alive: $((4 - probes_dead))/4 (want 4/4)"
  echo "  /nix unmount syscalls in fs_usage.log: $unmount_count (want 0)"
  echo

  if [ "$probes_dead" -ne 0 ]; then
    echo "  RESULT: FAIL ($label) — $probes_dead probe(s) died"
    return 1
  fi
  if [ "$unmount_count" = "n/a" ]; then
    echo "  RESULT: INCONCLUSIVE ($label) — re-run with --capture-fs-usage to verdict"
    return 0
  fi
  if [ "$unmount_count" -gt 0 ]; then
    echo "  RESULT: FAIL ($label) — fs_usage saw $unmount_count /nix unmount syscalls"
    return 1
  fi
  echo "  RESULT: PASS ($label) — install completed without unmounting /nix; all probes alive"
  return 0
}

# case_pkg — download the Determinate .pkg and run the installer the same
# way an MDM install script does it.
case_pkg() {
  local pkg_version="$1"
  echo
  echo "════════════════════════════════════════════════════════════════════"
  echo "   CASE: install Determinate Nix .pkg ($pkg_version)"
  echo "════════════════════════════════════════════════════════════════════"

  /usr/bin/curl --proto '=https' --tlsv1.2 -sSf \
    -L "https://install.determinate.systems/determinate-pkg/tag/$pkg_version/Universal" \
    -o /tmp/Determinate.pkg
  ls -lh /tmp/Determinate.pkg

  echo "  --- sudo installer -verboseR -pkg /tmp/Determinate.pkg -tgt / ---"
  # Tail of installer output is enough on stdout; full output goes to
  # /tmp/installer.log. The redirect is intentionally performed by the
  # outer (non-sudo) shell — /tmp is world-writable, the admin user can
  # write there directly, and we don't need root for the redirect.
  # shellcheck disable=SC2024
  sudo /usr/sbin/installer -verboseR -pkg /tmp/Determinate.pkg -tgt / \
    > /tmp/installer.log 2>&1 || echo "  (installer exited non-zero — see /tmp/installer.log)"
  echo "  --- last 20 lines of /tmp/installer.log ---"
  tail -20 /tmp/installer.log | sed 's/^/    /'
}

# case_pkg_patched — install a host-staged Determinate.pkg via the
# standard `installer -pkg` path. Used to validate a locally-built,
# binary-swapped, re-flattened (hence unsigned) .pkg end-to-end. The
# orchestrator places the file at /tmp/Determinate-from-host.pkg via
# scp before running this case (see --installer-pkg in the orchestrator's
# arg parsing). `installer(8)` from the CLI does NOT enforce pkg
# signing, so the unsigned pkg installs cleanly.
#
# Same expectations as case_prep_pkg: zero /nix unmount syscalls during
# install, all four probes alive at end. The verdict block in the
# orchestrator runs `verdict_no_unmount_install pkg-patched` after this
# case finishes.
case_pkg_patched() {
  echo
  echo "════════════════════════════════════════════════════════════════════"
  echo "   CASE: install host-staged Determinate.pkg (patched, unsigned)"
  echo "════════════════════════════════════════════════════════════════════"

  if [ ! -f /tmp/Determinate-from-host.pkg ]; then
    echo "  ERROR: /tmp/Determinate-from-host.pkg not found on VM" >&2
    echo "         (orchestrator should have scp'd it via --installer-pkg)" >&2
    return 1
  fi

  # Stage at the same path case_pkg uses, so any downstream tooling
  # that looks at /tmp/Determinate.pkg is unsurprised.
  cp /tmp/Determinate-from-host.pkg /tmp/Determinate.pkg
  /bin/ls -lh /tmp/Determinate.pkg | sed 's|^|    |'
  echo "  --- pkgutil --check-signature (expected: no signature) ---"
  /usr/sbin/pkgutil --check-signature /tmp/Determinate.pkg 2>&1 | sed 's|^|    |' || true

  echo "  --- sudo installer -verboseR -pkg /tmp/Determinate.pkg -tgt / ---"
  # shellcheck disable=SC2024
  sudo /usr/sbin/installer -verboseR -pkg /tmp/Determinate.pkg -tgt / \
    > /tmp/installer.log 2>&1 || echo "  (installer exited non-zero — see /tmp/installer.log)"
  echo "  --- last 20 lines of /tmp/installer.log ---"
  tail -20 /tmp/installer.log | sed 's/^/    /'
}

# start_fs_usage_capture / stop_fs_usage_capture — captures every
# filesystem syscall on the system to /tmp/fs_usage.log. Used to confirm
# whether the .pkg installer (or the open-source CLI installer) calls
# umount/unmount on the /nix volume during install.
start_fs_usage_capture() {
  # `fs_usage -w -f filesys` is the standard incantation for filesystem-
  # only event tracing on macOS. It must run as root. Output is wide
  # (-w) and limited to filesystem opcodes (-f filesys).
  sudo /bin/sh -c '
    /usr/bin/fs_usage -w -f filesys > /tmp/fs_usage.log 2>&1 &
    echo $! > /tmp/fs_usage.pid
  ' || true
  echo "  fs_usage pid=$(cat /tmp/fs_usage.pid 2>/dev/null || echo n/a)"
}

stop_fs_usage_capture() {
  [ -f /tmp/fs_usage.pid ] || return 0
  pid=$(cat /tmp/fs_usage.pid)
  sudo kill "$pid" 2>/dev/null || true
}

# summarize_fs_usage — post-process the captured fs_usage log and surface
# the events most useful for confirming an unmount/mount cycle:
#   - any line with an unmount/mount opcode
#   - any line that mentions /nix
# Both are printed with line numbers so you can correlate them in the
# raw log if needed.
summarize_fs_usage() {
  if [ ! -f /tmp/fs_usage.log ]; then
    echo "  (fs_usage log not present)"
    return
  fi
  local lines
  lines=$(wc -l < /tmp/fs_usage.log | tr -d ' ')
  echo "── fs_usage summary ($lines total lines in /tmp/fs_usage.log) ──"

  echo
  echo "[mount/unmount opcodes]"
  # macOS fs_usage uses these opcode names for mount syscalls:
  #   unmount, Unmount, mount, Mount, mount_init, fs_unmount
  # We grep loosely to catch all variants. Show line number + content.
  grep -niE 'unmount|^[0-9: .-]+[[:space:]]+(mount|Mount)([[:space:]]|$)|fs_unmount' \
    /tmp/fs_usage.log 2>/dev/null \
    | head -50 \
    | sed 's/^/  /' \
    || echo "  (no mount/unmount opcodes seen)"

  echo
  echo "[any line referencing /nix]"
  grep -ni '/nix' /tmp/fs_usage.log 2>/dev/null \
    | head -50 \
    | sed 's/^/  /' \
    || echo "  (no /nix references seen)"

  echo
  echo "[per-process counts of /nix-touching syscalls]"
  grep '/nix' /tmp/fs_usage.log 2>/dev/null \
    | awk '{ print $NF }' \
    | sort \
    | uniq -c \
    | sort -rn \
    | head -20 \
    | sed 's/^/  /' \
    || true
}

start_log_capture() {
  # `log stream` runs as root and writes ndjson to /tmp/log-stream.ndjson.
  # The predicate is intentionally broad so we catch anything related to
  # diskmanagement, the installer, or events mentioning /nix.
  sudo /bin/sh -c '
    /usr/bin/log stream --style ndjson \
      --predicate "(subsystem CONTAINS \"diskmanagement\") OR \
                   (subsystem CONTAINS \"diskarbitration\") OR \
                   (process == \"installer\") OR \
                   (process == \"diskmanagementd\") OR \
                   (process CONTAINS \"determinate\") OR \
                   (eventMessage CONTAINS \"unmount\") OR \
                   (eventMessage CONTAINS \"/nix\")" \
      > /tmp/log-stream.ndjson 2>&1 &
    echo $! > /tmp/log-stream.pid
  ' || true
  echo "  log stream pid=$(cat /tmp/log-stream.pid 2>/dev/null || echo n/a)"
}

stop_log_capture() {
  [ -f /tmp/log-stream.pid ] || return 0
  pid=$(cat /tmp/log-stream.pid)
  sudo kill "$pid" 2>/dev/null || true
}
REMOTE_HELPER_EOF

scp_vm "$VM_IP" "$REMOTE_HELPER" "$SSH_USER@$VM_IP:/tmp/remote-helper.sh"
ssh_vm "$VM_IP" "chmod +x /tmp/remote-helper.sh"
rm -f "$REMOTE_HELPER"

# Stage host-built artifacts on the VM, if any. The remote case_*
# functions check for these well-known paths and prefer them over the
# default curl-from-upstream path.
if [ -n "$INSTALLER_BINARY" ]; then
  log "Staging host-built nix-installer from $INSTALLER_BINARY -> /tmp/nix-installer-from-host"
  scp_vm "$VM_IP" "$INSTALLER_BINARY" "$SSH_USER@$VM_IP:/tmp/nix-installer-from-host"
  ssh_vm "$VM_IP" "chmod +x /tmp/nix-installer-from-host && /tmp/nix-installer-from-host --version 2>&1 | head -1" || true
fi
if [ -n "$INSTALLER_PKG" ]; then
  log "Staging host-built Determinate.pkg from $INSTALLER_PKG -> /tmp/Determinate-from-host.pkg"
  scp_vm "$VM_IP" "$INSTALLER_PKG" "$SSH_USER@$VM_IP:/tmp/Determinate-from-host.pkg"
  ssh_vm "$VM_IP" "ls -lh /tmp/Determinate-from-host.pkg && pkgutil --check-signature /tmp/Determinate-from-host.pkg 2>&1 | head -3" || true
fi

# Convenience wrapper: every step on the VM runs in /bin/bash (NOT zsh) and
# sources the helper.
remote() {
  ssh_vm "$VM_IP" /bin/bash <<EOF
set -uo pipefail
source /tmp/remote-helper.sh
$1
EOF
}

# ═══════════════════════════════════════════════════════════════════════════
# Phase 5: Pre-build derivations + spawn probes + verify alive
# ═══════════════════════════════════════════════════════════════════════════
log "Phase 5: Pre-building probe derivations"
remote "prebuild_probes"

log "Spawning probes"
remote "spawn_all_probes"

log "Settling for $SETTLE_SECONDS seconds before observing..."
sleep "$SETTLE_SECONDS"

log "Verifying all probes are alive"
if ! remote "verify_all_probes_alive"; then
  warn "Some probes died before the test ran — bailing out"
  exit 1
fi

log "Capturing pre-state"
remote "inspect_probes; echo; capture_mount_state"

# ═══════════════════════════════════════════════════════════════════════════
# Phase 6: Run the case(s)
# ═══════════════════════════════════════════════════════════════════════════
if [ "$CAPTURE_SYSLOG" = true ]; then
  log "Starting background log stream capture"
  remote "start_log_capture"
fi
if [ "$CAPTURE_FS_USAGE" = true ]; then
  log "Starting background fs_usage capture"
  remote "start_fs_usage_capture"
fi

run_case() {
  local case_name="$1"
  case "$case_name" in
    unmount)             remote "case_unmount" ;;
    pkg)                 remote "case_pkg '$PKG_VERSION'" ;;
    installer-cli)       remote "case_installer_cli '$PKG_VERSION'" ;;
    prep-installer-cli)  remote "case_prep_installer_cli '$PKG_VERSION'" ;;
    prep-pkg)            remote "case_prep_pkg '$PKG_VERSION'" ;;
    pkg-patched)         remote "case_pkg_patched" ;;
    lsof-preflight)      remote "case_lsof_preflight" || true ;;
  esac
}

if [ "$MODE" = "both" ]; then
  log "Running 'unmount' case first"
  run_case unmount

  log "Settling for $SETTLE_SECONDS seconds..."
  sleep "$SETTLE_SECONDS"

  log "Reporting probe state after 'unmount' case"
  remote "report_probes; echo; capture_mount_state"

  log "Re-spawning probes for 'pkg' case"
  remote "spawn_all_probes"
  sleep "$SETTLE_SECONDS"
  remote "verify_all_probes_alive" || warn "Re-spawn produced dead probes"

  log "Running 'pkg' case"
  run_case pkg
else
  log "Running case: $MODE"
  run_case "$MODE"
fi

if [ "$CAPTURE_SYSLOG" = true ]; then
  log "Stopping log stream capture"
  remote "stop_log_capture"
fi
if [ "$CAPTURE_FS_USAGE" = true ]; then
  log "Stopping fs_usage capture"
  remote "stop_fs_usage_capture"
fi

log "Settling for $SETTLE_SECONDS seconds before final report..."
sleep "$SETTLE_SECONDS"

# ═══════════════════════════════════════════════════════════════════════════
# Phase 7: Report
# ═══════════════════════════════════════════════════════════════════════════
log "Capturing post-state and reporting"
remote "capture_mount_state; report_probes"

if [ "$CAPTURE_SYSLOG" = true ]; then
  log "First 100 lines of /tmp/log-stream.ndjson:"
  ssh_vm "$VM_IP" "head -100 /tmp/log-stream.ndjson 2>/dev/null" || true
fi
if [ "$CAPTURE_FS_USAGE" = true ]; then
  log "fs_usage summary:"
  remote "summarize_fs_usage"
fi

# Run the case-specific verdict, if there is one. The older cases
# (unmount, pkg, installer-cli, lsof-preflight, both) are
# diagnostic-only and rely on the human reading the probe report;
# prep-installer-cli and prep-pkg both have an explicit pass/fail
# via verdict_no_unmount_install (same assertion: zero /nix unmount
# syscalls + 4/4 probes alive).
VERDICT_RC=0
case "$MODE" in
  prep-installer-cli|prep-pkg|pkg-patched)
    log "Running case-specific verdict"
    remote "verdict_no_unmount_install '$MODE'" || VERDICT_RC=$?
    ;;
  installer-cli)
    # When --installer-binary was passed, we're validating a patched
    # nix-installer and DO expect a clean install (zero /nix unmount
    # syscalls, all probes alive). Without --installer-binary, the
    # case is diagnostic-only — leave the verdict to the human.
    if [ -n "$INSTALLER_BINARY" ]; then
      log "Running case-specific verdict (installer-cli with patched binary)"
      remote "verdict_no_unmount_install 'installer-cli (patched)'" || VERDICT_RC=$?
    fi
    ;;
esac

echo
log "Done. (mode=$MODE, vm=$VM_NAME, verdict_rc=$VERDICT_RC)"

if [ "$KEEP_VM" = true ]; then
  echo
  log "VM is still running. To inspect:"
  echo "  sshpass -p admin ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null admin@$VM_IP"
  echo "  Probe artifacts:    /tmp/probes/probe-{1,2,3,4}.{pid,out,exit,desc,cmd}"
  if [ "$CAPTURE_SYSLOG" = true ]; then
    echo "  log stream:         /tmp/log-stream.ndjson"
  fi
  if [ "$CAPTURE_FS_USAGE" = true ]; then
    echo "  fs_usage:           /tmp/fs_usage.log"
  fi
  echo "  pkg installer log:  /tmp/installer.log (if --case pkg or prep-pkg)"
  echo "  CLI installer log:  /tmp/nix-installer.log (if --case installer-cli or prep-installer-cli)"
  echo
  # Only prompt when stdin is an interactive TTY. When the script is
  # invoked from a CI runner or an agent harness with redirected stdin,
  # `read` returns non-zero immediately and `set -e` would otherwise
  # mask the real $VERDICT_RC by aborting before `exit "$VERDICT_RC"`.
  if [ -t 0 ]; then
    read -r -p "Press Enter when done to shut down and clean up..."
  fi
fi

exit "$VERDICT_RC"
