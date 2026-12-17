#!/bin/sh
# Case study (macOS, Apple Silicon): in-memory techniques reproduced with the system compiler next to the real
# processes of the workstation, then one scan of all processes as root, the report and the analyst's checks.
# Must run as root (memory of other processes needs it) on the analyst's own Mac:
#   sudo -n env NANSHE_CS_BIN=<prebuilt nanshe> sh scripts/case-study-macos.sh docs/examples/case-study-macos
# The background is the real workstation, so unlike the Linux study it is not reproducible run to run; the number
# of ordinary processes and of false alarms describes one host at one moment. Planted processes are cleaned up.
set -eu
OUT="${1:?output directory}"; mkdir -p "$OUT"
# the work directory is NOT under a world-writable path, so only the scenario that deliberately uses /private/tmp
# gets X-TMP; building here (root-owned /usr/local) keeps the planted binaries out of the temporary directories
WORK="$(mktemp -d /usr/local/ns-cs.XXXXXX)"
# nanshe: prebuilt and signed with the debugger entitlement (building as root in a user tree is avoided)
N="${NANSHE_CS_BIN:?set NANSHE_CS_BIN to a prebuilt, entitled nanshe binary}"
PIDS="$WORK/pids.txt"; : > "$PIDS"
note() { echo "$1 $2 $3" >> "$PIDS"; } # kind (planted|evasive), label, pid
planted_pids=""
cleanup() {
    for p in $planted_pids; do kill "$p" 2>/dev/null || true; done
    rm -rf "$WORK" /usr/local/ns-cs.* /private/tmp/ns-cs-tmp.* /private/tmp/ns-cs-tmp-* 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# --- a multi-mode payload: native code in anonymous memory, harmless (the worker thread parks in pause()).
cat > "$WORK/payload.c" <<'EOF'
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
// position-independent stub: sub sp; load absolute target into x9/rax; call it; restore; ret
#if defined(__x86_64__)
static const unsigned char STUB[] = {0x48,0x83,0xec,0x08, 0x48,0xb8,0,0,0,0,0,0,0,0, 0xff,0xd0, 0x48,0x83,0xc4,0x08, 0xc3};
static const int AT = 6;
#else
static const unsigned char STUB[] = {0xfd,0x7b,0xbf,0xa9, 0xfd,0x03,0x00,0x91, 0x89,0x00,0x00,0x58, 0x20,0x01,0x3f,0xd6,
                                      0xfd,0x7b,0xc1,0xa8, 0xc0,0x03,0x5f,0xd6, 0,0,0,0,0,0,0,0};
static const int AT = 24;
#endif
static unsigned char *arm(void) {
    unsigned char code[sizeof STUB];
    memcpy(code, STUB, sizeof STUB);
    void *target = (void *)pause;
    memcpy(code + AT, &target, sizeof target);
    unsigned char *p = mmap(0, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    memcpy(p + 512, code, sizeof code);
    mprotect(p, 0x4000, PROT_READ | PROT_EXEC);
    return p;
}
static void *worker(void *entry) { ((void (*)(void))entry)(); return 0; }
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "run";
    if (!strcmp(mode, "macho")) {
        // a thin arm64 Mach-O header on high-entropy bytes in executable memory not backed by a file (a module
        // mapped by hand). /bin/ls is a universal (fat) binary, whose magic a thin-header check does not match.
        unsigned char *p = mmap(0, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        FILE *u = fopen("/dev/urandom", "rb"); if (u) { fread(p, 1, 0x4000, u); fclose(u); }
        unsigned int h[] = {0xfeedfacf, 0x0100000c, 0, 2, 16, 1024};  // magic, CPU_TYPE_ARM64, 0, MH_EXECUTE, ncmds, sizeofcmds
        memcpy(p, h, sizeof h);
        mprotect(p, 0x4000, PROT_READ | PROT_EXEC);
        pause();
    } else if (!strcmp(mode, "hidden")) {
        // a staged payload: executable code bytes left in writable memory, never run and never made executable
        unsigned char *p = mmap(0, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        memcpy(p + 512, STUB, sizeof STUB);
        pause();
    } else {
        unsigned char *p = arm();
        pthread_t t; pthread_create(&t, 0, worker, p + 512);
        if (!strcmp(mode, "masked")) {
            sleep(1);
            mprotect(p, 0x4000, PROT_READ | PROT_WRITE);
            for (int i = 0; i < 0x4000; i++) p[i] = (unsigned char)rand();
        }
        pause();
    }
    return 0;
}
EOF
cc -O1 -pthread -o "$WORK/payload" "$WORK/payload.c"

# --- 1. code running from memory only (T1620): a worker thread parks in a library call made from anon code
"$WORK/payload" run & note planted running-from-memory $!; planted_pids="$planted_pids $!"

# --- 2. a Mach-O header in executable memory not backed by a file (T1620/T1027)
"$WORK/payload" macho & note planted macho-in-memory $!; planted_pids="$planted_pids $!"

# --- 3. code executed from a world-writable directory (/private/tmp) (T1036)
#        The planted files go into a fresh private directory, not under a fixed name: /private/tmp is
#        writable by everyone, and a fixed path lets a local user pre-create it (a symlink makes root
#        overwrite another file, an own file lets them swap the code root is about to run). The detector
#        matches the /private/tmp/ prefix, so the scenario still counts as a world-writable location.
TMPD="$(mktemp -d /private/tmp/ns-cs-tmp.XXXXXX)"
chmod 700 "$TMPD"
cp "$WORK/payload" "$TMPD/updater"
"$TMPD/updater" run & note planted tmp-exec $!; planted_pids="$planted_pids $!"

# --- 4. a library forced into an ordinary program from a temporary directory (DYLD_INSERT_LIBRARIES, T1574.006).
#        The victim must not have a hardened runtime, otherwise the system ignores the variable; a system program
#        such as /bin/sleep does ignore it. A locally built, ad-hoc signed program loads the library.
cat > "$WORK/hook.c" <<'EOF'
__attribute__((constructor)) static void init(void) {}
int ns_hook(void) { return 7; }
EOF
cc -dynamiclib -o "$TMPD/libhook.dylib" "$WORK/hook.c"
cat > "$WORK/victim.c" <<'EOF'
#include <unistd.h>
int main(void) { pause(); return 0; }
EOF
cc -O1 -o "$WORK/victim" "$WORK/victim.c"
DYLD_INSERT_LIBRARIES="$TMPD/libhook.dylib" "$WORK/victim" &
note planted dyld-insert $!; planted_pids="$planted_pids $!"

# --- 5. a sleeping implant that hides its code: the thread sleeps in a library call made from anon code, then the
#        region loses the execute right and is overwritten; only the chain of stack frames leads to it (T1027)
"$WORK/payload" masked & note planted sleep-masked $!; planted_pids="$planted_pids $!"

# --- 6. evasion: the staged code is left writable and never executed; nothing points at it (expected to be missed)
"$WORK/payload" hidden & note evasive hidden-code $!; planted_pids="$planted_pids $!"

sleep 3

# --- one scan of every process, timed
t0=$(python3 -c 'import time;print(time.time())')
"$N" --lang en scan --all --no-hashes --color never --json "$OUT/scan.json" > "$OUT/scan.txt" 2>&1 && rc=0 || rc=$?
t1=$(python3 -c 'import time;print(time.time())')
"$N" report "$OUT/scan.json" --no-llm --md "$OUT/report.md" --pdf "$OUT/report.pdf" >/dev/null

cp "$PIDS" "$OUT/pids.txt"
# --- the analyst's first checks for every planted process at or above "suspicious"
python3 - "$OUT" "$rc" "$t0" "$t1" <<'EOF'
import json, os, subprocess, sys
out, rc, t0, t1 = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
scan = json.load(open(os.path.join(out, "scan.json")))
planted = {int(l.split()[2]): (l.split()[0], l.split()[1]) for l in open(os.path.join(out, "pids.txt"))}
by_pid = {p["info"].get("pid"): p for p in scan["processes"]}
lines = []
def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception as e:
        return "(" + str(e) + ")"
detected = []
for pid, (kind, label) in sorted(planted.items(), key=lambda x: x[1][1]):
    p = by_pid.get(pid)
    sev = p["max_severity"] if p else "none"
    hit = sev in ("suspicious", "high")
    if kind == "planted" and hit:
        detected.append(label)
    lines.append("=== %s (PID %d, %s, severity %s)" % (label, pid, kind, sev))
    if p:
        tags = sorted({f["tag"] for r in p["regions"] for f in r["findings"]})
        lines.append("findings: " + (", ".join(tags) or "none"))
    lines.append("$ vmmap %d | first mapping of the flagged region" % pid)
    if p and p["regions"]:
        base = p["regions"][0]["region"]["base"]
        lines.append(run(["sh", "-c", "vmmap %d 2>/dev/null | grep -i -m1 %x || true" % (pid, base)]) or "(region not in vmmap listing)")
    lines.append("")
# false alarms among ordinary (non-planted) readable processes
ordinary = [p for p in scan["processes"] if p["info"].get("pid") not in planted and not p.get("error")]
flagged_ord = [p for p in ordinary if p["max_severity"] in ("suspicious", "high")]
readable = len(ordinary)
total = len(scan["processes"])
evasive = [l for k, l in planted.values() if k == "evasive"]
planted_names = [l for k, l in planted.values() if k == "planted"]
open(os.path.join(out, "verification.txt"), "w").write("\n".join(lines))
summ = [
    "- Processes scanned: %d (%d planted, %d readable ordinary, rest protected by the system), exit code %d." % (
        total, len(planted), readable - 0, rc),
    "- Scan time: %.1f s (as root)." % (t1 - t0),
    "- Planted and detected: %d of %d. Evasive variant detected: %d of %d." % (
        len(detected), len(planted_names), 0, len(evasive)),
    "- Ordinary processes at or above \"suspicious\" (false alarms): %d of %d readable." % (len(flagged_ord), readable),
    "- Flagged ordinary processes: " + (", ".join("%s(%s)" % (p["info"].get("name"), p["max_severity"]) for p in flagged_ord) or "none") + ".",
]
open(os.path.join(out, "summary.md"), "w").write("\n".join(summ) + "\n")
print("\n".join(summ))
print("detected:", detected, "| evasive missed:", evasive)
EOF
echo "work dir cleaned on exit"
