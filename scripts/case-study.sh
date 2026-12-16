#!/bin/sh
# Case study: seven well-known in-memory techniques reproduced with standard system tools (no Nanshe samples)
# next to ordinary services, then one scan of all processes, the report and the analyst's checks.
# Runs in the Linux container and changes it (installs packages, starts services):
#   scripts/dev.sh sh scripts/case-study.sh docs/examples/case-study
# Output: scan.json, report.md, report.pdf, verification.txt and summary.md in the given directory.
set -eu
OUT="${1:?output directory}"; mkdir -p "$OUT"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends nginx-light redis-server nodejs python3 procps postgresql openssh-server cron php-fpm gdb >/dev/null 2>&1
cargo build -q --release -p nanshe-cli
N="${CARGO_TARGET_DIR:-target}/release/nanshe"
PIDS="$OUT/pids.txt"; : > "$PIDS"
note() { echo "$1 $2 $3" >> "$PIDS"; } # kind (planted|evasive), label, pid

# --- ordinary background: web server, two databases, remote login, scheduler, PHP workers, JavaScript and Python
nginx
mkdir -p /run/sshd /run/php && /usr/sbin/sshd && cron && php-fpm8.2 -D
for c in /etc/postgresql/*/main; do pg_ctlcluster "$(basename "$(dirname "$c")")" main start; done
redis-server --daemonize yes --save '' >/dev/null
node -e 'require("http").createServer((q,s)=>{let x=0;for(let i=0;i<2e5;i++)x+=i%7;s.end("ok "+x)}).listen(8081,"127.0.0.1")' &
python3 -m http.server 8082 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 600 &
sleep 2
# some traffic, so that the JavaScript engine compiles the handler
python3 - <<'EOF'
import urllib.request
for port in (80, 8081, 8082):
    for _ in range(300 if port == 8081 else 20):
        try: urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=5).read()
        except Exception: pass
EOF

# --- 1. program run from memory only (memfd_create + exec, ATT&CK T1620), posing as a kernel thread
python3 -c '
import os
fd = os.memfd_create("kworker", 0)
os.write(fd, open("/bin/sleep", "rb").read())
os.execv("/proc/self/fd/%d" % fd, ["[kworker/0:1]", "900"])' &
note planted memfd-exec $!

# --- 2. program deleted from disk after start (ATT&CK T1070.004)
cp /bin/sleep /var/tmp/.cache-update
/var/tmp/.cache-update 900 &
note planted deleted-binary $!
sleep 0.5; rm -f /var/tmp/.cache-update

# --- 3. shellcode runner: code written to anonymous memory, switched to executable, run in a thread
#        (ATT&CK T1055 / T1620). The code is a single blocking system call in a loop.
cat > /tmp/sc.py <<'EOF'
import ctypes, mmap, platform, sys, threading, time
CODE = {
    "aarch64": bytes.fromhex("000080d2010080d2020080d2030080d2280980d2010000d4faffff17"),  # ppoll(0,0,0,0); loop
    "x86_64": bytes.fromhex("b8220000000f05ebf7"),                                          # pause(); loop
}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
executable = sys.argv[1] == "run"
addr = libc.mmap(None, 4096, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
ctypes.memmove(addr, CODE, len(CODE))
if executable:
    libc.mprotect(addr, 4096, mmap.PROT_READ | mmap.PROT_EXEC)
    threading.Thread(target=ctypes.CFUNCTYPE(None)(addr), daemon=True).start()
time.sleep(900)
EOF
python3 /tmp/sc.py run &
note planted shellcode-thread $!

# --- 4. library from a temporary directory forced into an ordinary program (LD_PRELOAD, ATT&CK T1574.006)
cp "$(ls /lib/*/libutil.so.1 | head -1)" /tmp/libnss_cache.so
LD_PRELOAD=/tmp/libnss_cache.so sleep 900 &
note planted preload-tmp $!

# --- 6. sleeping implant: native code in anonymous memory calls a library function (pause) and waits there, so
#        the thread's instruction address lies in libc; only the return address on its stack points at the code
cat > /tmp/implant.c <<'EOF2'
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
#if defined(__x86_64__)
    unsigned char code[] = {0x48,0x83,0xec,0x08, 0x48,0xb8,0,0,0,0,0,0,0,0, 0xff,0xd0, 0x48,0x83,0xc4,0x08, 0xc3};
    int at = 6;
#else
    unsigned char code[] = {0xfd,0x7b,0xbf,0xa9, 0xfd,0x03,0x00,0x91, 0x90,0x00,0x00,0x58, 0x00,0x02,0x3f,0xd6,
                            0xfd,0x7b,0xc1,0xa8, 0xc0,0x03,0x5f,0xd6, 0,0,0,0,0,0,0,0};
    int at = 24;
#endif
    void *target = (void *)pause;
    memcpy(code + at, &target, sizeof target);
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(p + 512, code, sizeof code);
    mprotect(p, 4096, PROT_READ | PROT_EXEC);
    ((void (*)(void))(p + 512))();
    return 0;
}
EOF2
cc -O1 -o /usr/local/bin/metrics-agent /tmp/implant.c
/usr/local/bin/metrics-agent &
note planted sleeping-in-library $!

# --- 7. sleeping implant that hides its code: a thread runs native code from anonymous memory, the code calls a
#        library function (pause) and waits there; then the region loses the execute right and is overwritten
#        with noise, as sleep obfuscation does. Only the chain of stack frames still leads to that memory.
cat > /tmp/masked.c <<'EOF3'
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
static void *run(void *entry) { ((void (*)(void))entry)(); return 0; }
int main(void) {
#if defined(__x86_64__)
    unsigned char code[] = {0x48,0x83,0xec,0x08, 0x48,0xb8,0,0,0,0,0,0,0,0, 0xff,0xd0, 0x48,0x83,0xc4,0x08, 0xc3};
    int at = 6;
#else
    unsigned char code[] = {0xfd,0x7b,0xbf,0xa9, 0xfd,0x03,0x00,0x91, 0x90,0x00,0x00,0x58, 0x00,0x02,0x3f,0xd6,
                            0xfd,0x7b,0xc1,0xa8, 0xc0,0x03,0x5f,0xd6, 0,0,0,0,0,0,0,0};
    int at = 24;
#endif
    void *target = (void *)pause;
    memcpy(code + at, &target, sizeof target);
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(p + 512, code, sizeof code);
    mprotect(p, 4096, PROT_READ | PROT_EXEC);
    pthread_t t;
    pthread_create(&t, 0, run, p + 512);
    sleep(1);
    mprotect(p, 4096, PROT_READ | PROT_WRITE);
    for (int i = 0; i < 4096; i++) p[i] = (unsigned char)rand();
    pause();
    return 0;
}
EOF3
cc -O1 -pthread -o /usr/local/bin/telemetryd /tmp/masked.c
/usr/local/bin/telemetryd &
note planted sleep-masked $!

# --- 5. evasion: the same code kept in memory that is not executable, with no thread that ever ran it (a
#        staged payload waiting to be started). Nothing points at it, so this is expected to be missed.
python3 /tmp/sc.py sleep &
note evasive hidden-code $!
sleep 2

# --- one scan of everything, timed
t0=$(date +%s.%N)
"$N" --lang en scan --all --color never --json "$OUT/scan.json" > "$OUT/scan.txt" 2>&1 && rc=0 || rc=$?
t1=$(date +%s.%N)
"$N" report "$OUT/scan.json" --no-llm --md "$OUT/report.md" --pdf "$OUT/report.pdf" >/dev/null

# --- what an analyst checks for every process at or above "suspicious": the commands are the first
#     verification steps the report gives for these findings
python3 - "$OUT" "$rc" "$t0" "$t1" <<'EOF'
import json, os, subprocess, sys
out, rc, t0, t1 = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
scan = json.load(open(os.path.join(out, "scan.json")))
planted = {int(l.split()[2]): (l.split()[0], l.split()[1]) for l in open(os.path.join(out, "pids.txt"))}
order = {"none": 0, "info": 1, "suspicious": 2, "high": 3}
rows, flagged = [], []
for p in scan["processes"]:
    pid, name = p["info"]["pid"], p["info"]["name"]
    tags = sorted({f["tag"] for r in p.get("regions", []) for f in r.get("findings", []) if f["weight"] >= 20}
                  | {f["tag"] for f in p.get("findings", []) if f.get("weight", 0) >= 20})
    sev = p.get("max_severity", "none")
    rows.append((pid, name, sev, tags))
    if order.get(sev, 0) >= 2: flagged.append(pid)
def p_regions(pid):
    return next(x for x in scan["processes"] if x["info"]["pid"] == pid).get("regions", [])
def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return (r.stdout + r.stderr).strip() or "(no output)"
with open(os.path.join(out, "verification.txt"), "w") as v:
    for pid in flagged:
        name = next(r[1] for r in rows if r[0] == pid)
        v.write("=== PID %d (%s)\n" % (pid, name))
        for cmd in ("ls -l /proc/%d/exe" % pid,
                    "tr '\\0' ' ' < /proc/%d/cmdline" % pid,
                    "grep -E ' r.x. | rwx. ' /proc/%d/maps | grep -vE ' /usr/| /lib/|\\[vdso\\]|\\[sigpage\\]'" % pid,
                    "tr '\\0' '\\n' < /proc/%d/environ | grep -E '^LD_' " % pid,
                    "grep -E '^(TracerPid|PPid)' /proc/%d/status" % pid):
            v.write("$ %s\n%s\n" % (cmd, sh(cmd)))
        # a thread whose stack leads to memory without a file: where is that address in the process map, and
        # does an independent tool (the debugger) see the same chain of calls?
        for a in sorted({f["addr"] for r in p_regions(pid) for f in r.get("findings", []) if f["tag"] == "THR-PRIV"}):
            start = next((l.split("-")[0] for l in open("/proc/%d/maps" % pid)
                          if int(l.split("-")[0], 16) <= a < int(l.split("-")[1].split()[0], 16)), "?")
            cmd = "grep '^%s-' /proc/%d/maps" % (start, pid)
            v.write("$ # the region holding the reported address %#x\n$ %s\n%s\n" % (a, cmd, sh(cmd)))
            cmd = "gdb -p %d -batch -ex 'thread apply all bt 4' 2>/dev/null | grep -E '^Thread|^#'" % pid
            v.write("$ %s\n%s\n" % (cmd, sh(cmd)))
            break
        # a finding in code from a packaged file: is the file on disk the one the package installed?
        p = next(x for x in scan["processes"] if x["info"]["pid"] == pid)
        for path in sorted({r["region"].get("backing") or "" for r in p.get("regions", [])
                            if any(f["weight"] >= 30 for f in r.get("findings", []))}):
            if path.startswith(("/usr/", "/lib/")) and os.path.exists(path):
                pkg = sh("dpkg -S '%s' | cut -d: -f1" % path)
                for cmd in ("dpkg -S '%s'" % path, "dpkg --verify %s" % pkg):
                    v.write("$ %s\n%s\n" % (cmd, sh(cmd)))
        v.write("\n")
total = len(scan["processes"])
byk = {k: [(pid, lab) for pid, (kk, lab) in planted.items() if kk == k] for k in ("planted", "evasive")}
sev = {r[0]: r for r in rows}
hit = [pid for pid, _ in byk["planted"] if pid in flagged]
false = [pid for pid in flagged if pid not in planted]
with open(os.path.join(out, "summary.md"), "w") as s:
    s.write("| Scenario | PID | Severity | Findings (weight 20 or more) | Outcome |\n|---|---|---|---|---|\n")
    for kind in ("planted", "evasive"):
        for pid, lab in byk[kind]:
            r = sev.get(pid, (pid, "?", "not scanned", []))
            res = "detected" if pid in flagged else "missed"
            s.write("| %s | %d | %s | %s | %s |\n" % (lab, pid, r[2], ", ".join("`%s`" % t for t in r[3]) or "none", res))
    s.write("\n")
    s.write("- Processes scanned: %d (%d planted, %d ordinary), exit code %d.\n" % (total, len(planted), total - len(planted), rc))
    s.write("- Scan time: %.1f s.\n" % (t1 - t0))
    s.write("- Planted and detected: %d of %d. Evasive variant detected: %d of %d.\n" % (
        len(hit), len(byk["planted"]), len([1 for pid, _ in byk["evasive"] if pid in flagged]), len(byk["evasive"])))
    s.write("- Ordinary processes at or above \"suspicious\" (false alarms): %d of %d%s.\n" % (
        len(false), total - len(planted), "" if not false else ": " + ", ".join("%s (PID %d, %s)" % (sev[p][1], p, ", ".join(sev[p][3])) for p in false)))
    s.write("- Machine: %s, %s CPU, kernel %s.\n" % (os.uname().machine, os.cpu_count(), os.uname().release))
print(open(os.path.join(out, "summary.md")).read())
EOF
rm -f "$PIDS" /tmp/sc.py /tmp/libnss_cache.so /tmp/implant.c /tmp/masked.c
