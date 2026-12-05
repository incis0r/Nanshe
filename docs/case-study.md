# Case study: six in-memory techniques next to ordinary services

One scan, counted honestly: what was planted, what Nanshe reported, what an analyst confirmed by hand, what was missed and how many ordinary processes were flagged. Everything is produced by one script and can be repeated:

```sh
scripts/dev.sh sh scripts/case-study.sh docs/examples/case-study
```

The script runs in the Linux build container (podman, one to two minutes including package installation) and changes only that container. The files it wrote for the run described here are in [examples/case-study/](examples/case-study/): the scan printout, the report (Markdown and PDF), the analyst's commands with their output and the summary table. Process numbers and addresses differ between runs.

Polish version: [pl/studium-przypadku.md](pl/studium-przypadku.md).

## Scenario

The techniques are well known and are reproduced with standard system tools (Python, the C compiler, `cp`, `rm`), not with the test samples of this project. None of them is real malware: each payload is `sleep`, `pause` or a single blocking system call.

| # | Technique | How it is reproduced | ATT&CK |
|---|---|---|---|
| 1 | Program run from memory only, posing as a kernel thread | `memfd_create`, the program is written to the descriptor and started from it under the name `[kworker/0:1]` | T1620, T1036 |
| 2 | Program deleted from disk after start | copy in `/var/tmp`, started, then removed | T1070.004 |
| 3 | Shellcode runner | code written to anonymous memory, switched to executable, run in its own thread, calls the kernel directly | T1620 |
| 4 | Library forced into an ordinary program | `LD_PRELOAD` pointing at a file in `/tmp` | T1574.006 |
| 5 | Evasion: code hidden while asleep | the same code as in 3 kept in memory that is not executable, no thread runs it | no single technique |
| 6 | Sleeping implant | native code in anonymous memory calls a library function (`pause`) and waits there, so the thread's instruction address lies in libc | T1620 |

Background: 19 ordinary processes of a small server, namely nginx (3), PostgreSQL (6), redis, sshd, cron, PHP-FPM (3), Node.js serving HTTP (with compiled JavaScript), a Python HTTP server, `sleep` and the shell running the script.

## Result

One command, `nanshe scan --all`, as root in the container: 25 processes, **3.8 s** (2 CPU cores of an Apple Silicon laptop, Linux arm64 guest).

| Scenario | Severity | Priority in the report | Findings | Outcome |
|---|---|---|---|---|
| 1 memfd-exec | suspicious | P1 | `MEMFD` | detected |
| 2 deleted-binary | suspicious | P2 | `DEL-EXEC` | detected |
| 3 shellcode-thread | high | P1 | `THR-PRIV`, `SHC`, `X-PRIV` | detected |
| 4 preload-tmp | suspicious | P1 | `X-TMP` | detected |
| 6 sleeping-in-library | high | P1 | `THR-PRIV`, `X-PRIV` | detected |
| 5 hidden-code | info | none | none | **missed** |

The start of the scan printout:

```text
nanshe 0.2.0 | host 7acaf18e872f | linux/aarch64 | 25 processes | 206 findings in 25 processes

HIGH (2)
[9626] python3  52 regions, 22 MiB
    X-PRIV,THR-PRIV,SHC    1 x 4 KiB             r-x  score  70  <anon> (reduced: jit:python)
[9639] metrics-agent  16 regions, 1.9 MiB
    X-PRIV,THR-PRIV        1 x 4 KiB             r-x  score  70  <anon>

SUSPICIOUS (3)
[9620] 3  19 regions, 2.5 MiB
    MEMFD                  1 x 32 KiB            r-x  score  40  memfd:kworker
...
```

## Verification by the analyst

For every process at or above "suspicious" the script runs the first checks the report recommends (what the region is in the process map, what file the process runs, who started it and how) and one more for code from packaged files. The full output is in [examples/case-study/verification.txt](examples/case-study/verification.txt).

| Process | What the check showed | Conclusion |
|---|---|---|
| 1 `3` (shown as `[kworker/0:1]` by `ps`) | `/proc/PID/exe -> /memfd:kworker (deleted)`; a real kernel thread has no program file and no memory map | confirmed: a program running from memory under a false name |
| 2 `.cache-update` | `/proc/PID/exe -> /var/tmp/.cache-update (deleted)` | confirmed: the program file was removed after start |
| 3 `python3` | one executable region with no file in the map; the report shows the direct system call at the reported address and names the thread waiting in it | confirmed: code outside any file is running |
| 4 `sleep` | the map has executable `/tmp/libnss_cache.so`; the environment has `LD_PRELOAD=/tmp/libnss_cache.so` | confirmed: a library from a temporary directory forced into a system program |
| 6 `metrics-agent` | one executable region with no file in the map; the report names the thread whose stack holds a return address into that region | confirmed: code outside any file called a library and waits in it |

## Counted

- **Detected:** 5 of 5 planted techniques that execute code. Four got the highest priority, one the middle one.
- **Missed:** 1 of 1 evasive variant. This is by design, not an accident: Nanshe examines executable memory and thread stacks, so code that is not executable and that no thread is running at the moment of the scan leaves nothing to find. An implant that hides its code while it sleeps is invisible on Linux until it wakes (see "What this does and does not show").
- **False alarms:** 0 of 19 ordinary processes.

## What the first run found and what was changed

The first run of this study (2026-11-30, five scenarios) gave a worse result, and the differences are the point of repeating it:

| | First run | This run (2026-12-05) |
|---|---|---|
| False alarms | 6 of 19 (all PostgreSQL: `ENT-X` in the cryptographic library `libhogweed`) | 0 of 19 |
| Scenario 4 (`LD_PRELOAD` from `/tmp`) | priority P3, first step "note it" | priority P1 |
| Scenario 6 (code asleep in a library call) | not part of the study; the tool had no way to see it on Linux | detected, P1 |

- `ENT-X` now has a low weight for a library from a system library directory in a process whose program file is verified; the program file itself and any other location keep the full weight.
- Code from a world-writable directory in a system program gives at least P2, and P1 when `LD_PRELOAD` or `LD_AUDIT` names that file.
- On Linux the stack of every thread waiting in the kernel is searched for return addresses into executable memory without a file (an address counts only right after a call instruction).

## What this does and does not show

- It shows the whole path on one known input: scan, report, the analyst's commands, and the count of hits, misses and false alarms.
- The changes were made after seeing the first result, on the same scenarios. The second result therefore says that the specific weaknesses are fixed, not how the tool does on inputs it has not seen.
- The payloads are harmless stand-ins and the techniques are the plain textbook forms. Real tooling combines and disguises them; this study says nothing about detection of a particular malware family.
- The stack search on Linux is not a frame-by-frame unwind: the kernel exposes only the stack pointer and the instruction address of a waiting thread. A return address into memory that is not executable (code encrypted while asleep) is therefore not recognised on Linux, unlike on Windows and macOS.
- 19 background processes in a fresh container are far fewer and far cleaner than a real server. In full scans of 20 lab hosts the number of processes to verify was 191 in total (see the tuning notes in the [changelog](../CHANGELOG.md)); expect more false alarms on long-running systems, mostly from libraries updated on disk and from just-in-time runtimes.
- The run was made on Linux arm64 only.
- Windows and macOS are not part of this study.
