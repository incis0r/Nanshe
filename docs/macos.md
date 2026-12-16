# Nanshe on macOS

Polish version: [pl/macos.md](pl/macos.md).

Status: **live process scanning** (new in 0.2.0), with the same detectors as on Windows except for concepts macOS does not have. Built and tested natively on Apple Silicon (arm64), macOS 26. Intel Macs, older macOS versions and x86_64 processes running under Rosetta were not tested.

## Build

```sh
cargo build --release -p nanshe-cli            # add --features llm for the interpretation layer
cargo test --workspace --features nanshe-cli/llm
scripts/e2e-macos.sh                           # end-to-end tests with synthetic samples
```

## Package

```sh
scripts/package-macos.sh [directory]   # builds nanshe-<version>-macos-arm64.tar.gz
tar -xzf nanshe-<version>-macos-arm64.tar.gz && cd nanshe-<version>-macos-arm64
./install.sh [target directory]        # default ~/.local/nanshe
```

The package contains the program (with the LLM layer), the knowledge base, the entitlements file, licences and a list of SHA-256 hashes. The installer verifies the hashes of all files (a changed file or a file not on the list stops the installation), copies the files to the target directory, removes the downloaded-from-the-network mark from the program and signs it locally with the debugger entitlement. It changes nothing outside the target directory; uninstalling means removing that directory.

The package is not signed with a publisher identity and is not notarised (that requires an Apple developer account). Checked on 2026-11-28 on the computer it was built on; I did not check installation on another Mac.

## What access macOS gives

Reading the memory of another process requires its task port. macOS decides who gets it:

| Scanner runs as | Processes it can read |
|---|---|
| ordinary user, unsigned or plain adhoc binary | none (only the listing works) |
| ordinary user, binary signed locally with the debugger entitlement | processes of the same user that are not protected: own builds, many third-party applications without a hardened runtime |
| root | additionally processes of other users, with the same exceptions |
| anyone, with System Integrity Protection enabled | never: Apple system processes and programs with a hardened runtime that do not allow debugging |

Signing a local copy with the debugger entitlement (adhoc, no developer account needed):

```sh
codesign -f -s - --entitlements packaging/macos/debugger.entitlements target/release/nanshe
```

A process that cannot be opened is listed in the result as inaccessible, with the reason; the scan result is then marked as partial. On the development workstation (SIP enabled, ordinary user, entitlement as above) 25 of 788 processes were readable. This is a property of the system, not a defect to be worked around: Nanshe does not ask to disable SIP.

## What is examined

- **Region map** from the kernel (`mach_vm_region_recurse`): address, size, current protection, allocation tag. File names come from `proc_pidinfo` (`PROC_PIDREGIONPATHINFO`), checked to describe exactly the region asked about.
- **System libraries.** macOS maps all system libraries from one shared file (the dyld shared cache) at the same address in every process. Regions seen through that shared mapping are labelled `[dyld shared cache]`, are not reported as code without a file and are not read (over 1 GiB, identical everywhere). A page inside that range that was replaced privately is no longer part of the shared mapping and is examined like any private region.
- **Contents** read with `mach_vm_read_overwrite`, read-only.

`nanshe map` (the interactive memory map) works on macOS with the same access rules.

Detectors that apply:

| Tag | Points | Condition on macOS |
|---|---|---|
| `RWX` | 30 | a writable and executable region (on Apple Silicon only `MAP_JIT`) |
| `X-PRIV` | 30 | executable memory without a file |
| `ENT-X` | 20/30 | high entropy in an executable region |
| `HDR` | 40 | a Mach-O, PE or ELF header in memory without a file |
| `SHC` | 40/20 | on arm64: a direct system call (`svc #0x80` with the call number set just before it) in code without a file |
| `THR-PRIV` | 40 | a thread waits in the kernel and its call stack returns to memory without a file (see "Thread call stacks") |
| `IMG-MOD` | 40 | code from a file changed in memory (see "Code from a file changed in memory") |
| `X-TMP` | 30 | an executable mapping of a file from `/private/tmp`, `/private/var/tmp` or `/Users/Shared` |

`X-TMP` does not cover the per-user temporary directory (`/private/var/folders`): the system runs programs downloaded from the network from there on first start, and updaters run there. A program started from such a directory is therefore not scored.

### Thread call stacks

On Apple Silicon the scanner reads the registers of all threads of a process (`task_threads`, `thread_get_state`) without suspending the threads and, for every thread standing right after a kernel entry (`svc #0x80`) in code from a file, walks the stack along the chain of frames (register x29 points at a pair: previous frame, return address).

| Where the stack returns | Result |
|---|---|
| code from a file (the whole stack) | nothing |
| executable memory without a file | `THR-PRIV` 40; nothing in a process with evidence of permitted JIT (`jit:macos-allow-jit`) |
| non-executable memory without a file | `THR-PRIV` 40, also in a process with JIT: this is what code hidden while sleeping looks like |

- Only threads whose instruction address and stack pointer are the same before and after the walk are counted.
- A pointer signature in the upper address bits (arm64e) is discarded before an address is judged.
- A doubtful result is abandoned with a reason: a frame pointer that is misaligned, goes backwards or lies below the stack pointer (`stack-bounds`), a failed read (`stack-read`), a return address outside the map (`outside-map`) or inside the thread's own stack region (`own-stack`), more than 1024 frames (`frame-limit`), registers that changed meanwhile (`moved`).
- Coverage is in the result (field `stacks`) and in the report ("Thread stacks"), with the same counters as on Windows ([windows.md](windows.md)).
- macOS does not expose the start address of a thread, so that part of `THR-PRIV` (known from Windows) does not occur here.

Measurement on the development workstation (2026-11-28, ordinary user, 682 processes of which 19 readable, 33 s): registers of 226 threads read, none unread; 224 waited in the kernel, 200 stacks were walked to the end, none returned outside code from a file, 24 were abandoned. Of the abandoned ones 23 belong to two programs written in Go (`stack-bounds` and `outside-map`): the Go runtime switches a thread to a separate stack and the chain of frames breaks. This is one measurement on one workstation, without other users' processes.

Limitations: a spoofed chain of frames bypasses this check; code compiled without a frame pointer breaks the chain (the stack is then abandoned or ends earlier than it should); stacks of Go programs mostly cannot be walked; threads running at the moment of the scan, Intel Macs and processes under Rosetta are not covered.

### Code from a file changed in memory

For every executable, non-writable region from a file the scanner checks whether the kernel reports pages written by the process in it (private copies of file pages). Only then does it read the region and compare it with the file at the same path, provided it is still the same file (device and inode from the region description).

- Contents differ from the file: `IMG-MOD` 40 with the number of differing bytes and the address of the first.
- Contents equal the file (a page written with the same contents): no finding.
- The file was replaced on disk after mapping, or the region could not be read in full: `IMG-MOD` 40 with a note that the contents were not compared.
- Program code on arm64 is not changed at load time, so the benign differences known from Windows (relocations) do not exist here; the weight is therefore full for every file.
- File offset: for a page the process gained write access to by a copying protection change, the kernel reports offset zero (observed). The scanner therefore also considers offsets derived from neighbouring regions of the same file and takes the one at which the file is closest to memory.
- System libraries from the shared memory (dyld shared cache) are not compared: a changed page of theirs stops being part of the shared mapping and is reported as `X-PRIV`.

In the measurement of 2026-11-28 (19 readable processes) `IMG-MOD` did not occur once. Known benign sources I did not measure: a debugger setting breakpoints and tools that hook functions in program code.

### System context

For a process with a finding of weight "suspicious" or higher the scan additionally collects, by kernel queries only:

| What | From |
|---|---|
| parent, ancestors, children, user | `proc_pidinfo` (`PROC_PIDT_SHORTBSDINFO`) for all processes |
| start time, thread count | `PROC_PIDTBSDINFO`, `PROC_PIDTASKINFO` |
| command line | `sysctl` `KERN_PROCARGS2` (contents come from process memory, so a hint only) |
| loader variables `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH` | the environment in the same `KERN_PROCARGS2` answer; the rest of the environment is not collected |
| whether the program file on disk is the one being executed | device and inode of the file behind the mapping of the program image (`PROC_PIDREGIONPATHINFO`) compared with the file at the path |
| working directory | `PROC_PIDVNODEPATHINFO` |
| program file: size, modification time, owner, mode, SHA-256 | path from `proc_pidpath`, file read from disk |
| descriptors: total count and the first 300 with their type; files with path and a "deleted" mark | `PROC_PIDLISTFDS`, `PROC_PIDFDVNODEPATHINFO` |
| TCP and UDP sockets (IPv4, IPv6) with addresses and state, local sockets with path | `PROC_PIDFDSOCKETINFO` |
| code signature and notable entitlements | `csops` |
| system boot time | `sysctl` `kern.boottime` |

Descriptors, sockets and the working directory of another user's process are available to root only; when the system refuses, the result says so. Pipes and other descriptor types are recorded without a name. The program file is read from the path given by the kernel: after the file is replaced on disk the hash describes the new file, not the running one. The context then carries the line "program file on disk: differs from the one being executed".

**Forced libraries.** A process started with `DYLD_INSERT_LIBRARIES` gets the variable in its context. In the report it gives priority P2, and P1 when the variable names a file whose code is mapped from a world-writable directory (`X-TMP`); a path through the `/tmp` link is matched with `/private/tmp`. The system ignores these variables for programs with a hardened runtime and for system programs, so the variable in the environment does not prove that the library was loaded: the memory map does. The environment of another user's process is given to root only; when it cannot be read, the result says that the variable was not checked.

**Verified program file.** The field `exe_verified` in the result is true when the file at the path is the file being executed (same device and inode as the mapping of the program image), belongs to root and is not writable by group or others: the same conditions as on Linux. Measured on the workstation (2026-12-15, as root): 9 of 27 readable processes, all from directories owned by root (MacPorts in `/opt/local`, one application installed for all users); programs in a home directory and Homebrew files owned by the user are not verified. No weight depends on this field on macOS: the reduction for JIT still rests only on the signature facts described below, and program names give no reduction.

Notes for reading results:

- On Apple Silicon an ordinary program cannot have memory that is writable and executable at once. `RWX` therefore means a JIT region (`MAP_JIT`), which browsers, JavaScript runtimes and virtual machines legitimately have.
- **Reduced weight for JIT regions rests on evidence from the system, not on program names.** JIT findings get a reduced weight (token `jit:macos-allow-jit`) only when four facts hold: a valid signature, a hardened runtime, the `allow-jit` entitlement and a publisher identity (a team identifier from a certificate issued by Apple, or an Apple platform binary). The kernel checks all of them. A locally signed program gets no reduction even with the entitlement: anyone can sign their own program that way. A publisher identity says who signed the program, not that the program is harmless.

## What is missing compared with Windows

- Thread start address: macOS does not expose it. Thread stacks are examined (above).
- Core dumps of macOS processes (Mach-O core files): not yet.
- A publisher signature and notarisation of the package: no; the package is signed locally at installation (see "Package"). There is no system installer (a counterpart of the MSI).
- Region allocation description (`allocation`) and `GUARD-X`: Windows concepts with no counterpart in the macOS memory map.
- Handles to other processes (on macOS: task ports of other processes): not collected.

## Tests

- Unit tests of the backend: the layout of the kernel structure, region classification, the exact-region rule for file names, a scan of the test process itself (listing, map, reading own data and own code, the shared cache label), registers of own threads, context of the own process (working directory, program file, TCP and UDP sockets, an open and a deleted file), kernel descriptions of descriptors, and file offsets derived from neighbouring regions.
- Analyzer tests: the walk along the chain of frames (`fpwalk`) and the judgement of stacks of a macOS process on synthetic data, `X-TMP` for macOS directories.
- Without root the tests depend on the system authorization for access to other processes (`system.privilege.taskport`), which macOS grants for 10 hours after the user confirms it with a password. When it has lapsed the scanner waits on a system password dialog. As root no dialog appears: `sudo env NANSHE_E2E_NO_BUILD=1 CARGO_TARGET_DIR=... sh scripts/e2e-macos.sh` uses the binaries built earlier from the ordinary account (run on 2026-12-05: all checks pass, 350 s).
- `scripts/e2e-macos.sh`: samples `clean`, `data-noise`, `rx-stage`, `rx-lowent`, `shc`, `macho`, `jit`, `all`, `patch` (one byte of the program's own code changed in memory: `IMG-MOD` with a one-byte difference), `touch` (the same page written with the same contents: no finding), `stack-rx` and `stack-masked` (a thread waiting in the kernel with a stack returning to memory without a file), `rx-file` (a program started from `/private/tmp`), `ctx` (listening socket, connection, open file, deleted file, child process); refusal for a protected process; a missing process; Polish and English reports with macOS verification steps; a scan of all processes.
- The knowledge base verification steps for `THR-PRIV` (`sample`), `IMG-MOD` (`vmmap`, `codesign --verify`) and `X-TMP` were run on samples on 2026-11-28; both `lldb` steps (saving a region to a file, disassembly before an address) were run as root on 2026-11-29 on the `shc` sample: the 16384 byte region was saved in full and the process kept running after detach.
- As root (2026-11-29, 694 processes, 31 s) 19 processes were readable, without root on the same day 17: one process of user `root` and one of `_tor` were added, the rest is protected by the system regardless of privileges. Stacks: 236 threads read, 234 waited in the kernel, 211 walked to the end, 0 outside code from a file, 23 abandoned. The `stack-rx`, `patch` and `ctx` samples run as user `nobody` gave the expected findings and context (sockets, open files, child process) when scanned as root; the scanner of an ordinary user was refused access to them (exit code 2).
- Not covered: root, other users' processes, Intel Macs, Rosetta, real malware.

## Case study: in-memory techniques on a workstation

`scripts/case-study-macos.sh` reproduces, with the system compiler, the in-memory techniques Nanshe looks for, next to the real processes of the machine, then scans every process once as root and counts what was detected, what was missed and how many ordinary processes were flagged. It must run as root on the analyst's own Mac with a prebuilt, entitled binary:

```sh
sudo -n env NANSHE_CS_BIN=dist/macos/nanshe sh scripts/case-study-macos.sh /tmp/cs-macos
```

The payloads are harmless (each worker thread parks in `pause`). The planted programs are built under `/usr/local` (not a world-writable directory) so that only the scenario that deliberately uses `/private/tmp` is flagged for its location, and they are killed on exit.

| # | Technique | How it is reproduced | Findings | ATT&CK |
|---|---|---|---|---|
| 1 | Code running from memory only | a worker thread parks in a library call made from executable anonymous memory | `X-PRIV`, `THR-PRIV` | T1620 |
| 2 | A module header mapped by hand | a thin arm64 Mach-O header on high-entropy bytes in executable memory not backed by a file | `HDR`, `ENT-X`, `X-PRIV` | T1620, T1027 |
| 3 | Code executed from a temporary directory | the same program copied to and run from `/private/tmp` | `X-TMP` (plus `X-PRIV`, `THR-PRIV`) | T1036 |
| 4 | A library forced into a program | `DYLD_INSERT_LIBRARIES` pointing at a library in `/private/tmp`, injected into a locally built victim (a program with a hardened runtime, and any system program, ignores the variable) | `X-TMP`, priority P1 | T1574.006 |
| 5 | A sleeping implant that hides its code | the thread sleeps in a library call made from anonymous code, then the region loses the execute right and is overwritten; only the chain of stack frames leads to it | `THR-PRIV` | T1027 |
| 6 | Evasion: hidden code that nothing points at | the same code left writable and never executed | none (missed) | - |

Unlike the Linux case study, which runs in a fresh container, the background here is the real workstation, so the run is not reproducible process for process and the raw files are not committed (the scan header carries the host name and the list of installed applications). One run (2026-12-15, Apple Silicon, as root): 696 processes, 13 s; 5 of 5 planted techniques that place or run code were detected, the evasive variant was missed; among 28 readable ordinary processes (the rest are protected by the system) 4 were flagged, all of them just-in-time runtimes with writable-and-executable memory whose signature has no publisher identity (Steam and a Node.js process) - the reduction for a JIT runtime rests on an Apple-issued publisher identity, which these did not have. This is the expected shape: Nanshe finds code that executes and cannot, by design, reduce an unverified JIT region.

## As an analyst workstation

Independently of live scanning, a result collected on Linux or Windows can be interpreted and turned into a report here: `explain`, `report`, `diff`, `llm check` and `cloud list` do not depend on the scan backend.
