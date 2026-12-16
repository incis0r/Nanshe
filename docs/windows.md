# Nanshe on Windows

Polish version: [pl/windows.md](pl/windows.md).

Status: supported. Verified on Windows 11 Pro x64 (one test host), native MSVC build.

## Build

Required: Rust (toolchain `stable-x86_64-pc-windows-msvc`) and Visual Studio Build Tools with the C++ workload.

```powershell
cargo build --release -p nanshe-cli --features llm
# target\release\nanshe.exe
```

Run the end-to-end tests (`scripts\e2e.ps1`) and the installer tests only on a dedicated test host: they start samples, and install and remove the program.

## Installing from the package

The package is built on a host with the MSVC toolchain by the script `scripts\package-windows.ps1`; it produces `dist\nanshe-<version>-windows-x64.zip` with the program, the knowledge base, the installer and the hash list `SHA256SUMS`. After unpacking, in an administrator console:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1      # options: -InstallDir, -NoPath, -NoShortcut, -Quiet
```

The installer:

- checks the SHA-256 hashes of all files in the package and refuses when any of them does not match,
- installs to `C:\Program Files\Nanshe`; the directory is owned by Administrators, standard users have read access only, permission inheritance is disabled,
- creates `C:\ProgramData\Nanshe\wyniki`, accessible only to Administrators and SYSTEM (results and reports contain data from memory),
- refuses when either of these directories already exists and is a reparse point (junction or link), contains one, or is owned by a standard account (in `ProgramData` any user can create a directory); it checks both directories before changing anything,
- adds the program directory to the system `PATH`, creates a Start menu shortcut that runs as administrator, and an entry in "Programs and Features".

Removal: "Programs and Features" or `uninstall.ps1` from the program directory; results are kept unless `-RemoveData` is given. The removal script applies the same checks as the installer: it refuses when the directory is a reparse point, contains one, or is owned by a standard account.exe` is not digitally signed, so the system may show a warning on launch.

### MSI installer

The second, recommended form is a Windows Installer package: `nanshe-<version>-windows-x64.msi`. It is built by `scripts\package-msi.ps1` with WiX Toolset 3.14 (MS-RL license; it is used only for building and is not included in the package):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package-msi.ps1 -Bin <directory with nanshe.exe> -Wix <directory with candle.exe> -Out dist
msiexec /i nanshe-0.2.0-windows-x64.msi            # with dialogs; silent: /qn /norestart
msiexec /x nanshe-0.2.0-windows-x64.msi /qn        # removal (or "Programs and Features")
```

The package:

- installs for all users to `C:\Program Files\Nanshe` (the program, the knowledge base in Polish and English, licenses, `README.md`),
- creates the directory `C:\Program Files\Nanshe\wyniki`, accessible only to Administrators and the SYSTEM account, without permission inheritance,
- adds the program directory to the system PATH variable and removes the entry on uninstall,
- adds the Start menu shortcut "Nanshe (administrator console)", which opens an elevated console in the results directory,
- shows the Apache 2.0 license before installation,
- replaces a previous version installed from MSI (fixed product family identifier),
- refuses to install when it detects a version installed with the `install.ps1` script (both methods use the same directory).

Differences from the script installer: the results directory is in `Program Files`, not in `ProgramData`. In `ProgramData` a standard user can prepare the directory before installation; the script checks for that, and the MSI package avoids the problem by choosing a location where a standard user cannot create anything. On uninstall the result files are kept.

The package and the program are not digitally signed: Windows will show an unknown publisher warning. The WiX files are not signed either, which is why the build script checks the SHA-256 hash of the WiX archive stored in the script (the hash comes from a single download of the official release; it was not compared with an independent source).

## Privileges

- Run as administrator (elevated). The tool enables `SeDebugPrivilege`; without it only the processes of the current user are visible, and the tool prints a warning.
- Protected processes (PPL, for example LSASS with `RunAsPPL`, antivirus services) are inaccessible to an administrator as well: they are recorded in the result as inaccessible, and the result is partial.
- The result and the report state the privileges the scanner ran with (account, integrity level, `SeDebugPrivilege`). A scan without elevation or without `SeDebugPrivilege` is marked in the report with a warning on the first page.
- The SYSTEM account gives no more than an elevated administrator: in two measurements on the test host (2026-11-22) both scans had the same number of inaccessible processes (18, then 20) and the same processes with findings. Protected processes require a different route: a memory dump (`nanshe scan <dump-file>`) or, for a guest running under KVM/QEMU, reading from the hypervisor with `nanshe vm` (first version, see [hypervisor.md](hypervisor.md)).

The scanner uses `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)`, `VirtualQueryEx` and `ReadProcessMemory`. It writes nothing to the target and injects no code.

## Guard pages (PAGE_GUARD)

Reading a guard page clears the flag, which means it changes the state of the examined process. For that reason the scanner does not read such pages.

- An executable region with a guard gets the tag `GUARD-X` (30 points), counts as unread, and the result is partial. The content detectors (`ENT-X`, `HDR`) did not check it, and the report says so explicitly.
- Ordinary stack guard pages (RW) are not counted: every thread has them.

## System context

For a process with a finding of severity "suspicious" or above, the scan additionally collects, using metadata queries only (`PROCESS_QUERY_LIMITED_INFORMATION`):

| What | Source |
|---|---|
| parent, thread count, children | `CreateToolhelp32Snapshot` snapshot |
| command line | `NtQueryInformationProcess(ProcessCommandLineInformation)`; the kernel copies it into the scanner's buffer |
| user, integrity level, elevation | process token (`TokenUser`, `TokenIntegrityLevel`, `TokenElevation`) |
| start time, session | `GetProcessTimes`, `ProcessIdToSessionId` |
| program file: size, modification time, SHA-256 | path from `QueryFullProcessImageNameW`, file read from disk |
| TCP/UDP sockets (IPv4, IPv6) with owner | `GetExtendedTcpTable`, `GetExtendedUdpTable` |
| open handles: the total count plus named disk files, registry keys, sections, mutexes and handles to other processes (up to 300) | `NtQuerySystemInformation(SystemExtendedHandleInformation)`, then type and name through a copy of the handle |
| full region map | `VirtualQueryEx` (the same one the detectors worked on) |

Handles: to learn the type and name of an object, the scanner opens the process with the `PROCESS_DUP_HANDLE` right and copies the handle to itself with no rights at all (`DuplicateHandle` with access 0; for handles to processes, with the metadata query right), then closes the copy. The state of the examined process does not change, but for a moment the object has one more reference. This is the only place where the scanner asks for a right other than read. Names are queried only for disk files and for objects other than files: a name query on a pipe can hang the thread, so pipes and sockets are recorded without a name. Every name query goes through a worker thread with a 500 ms limit; after the limit is exceeded three times, the handle list of the process is cut short with a note in the report. A handle to another process is described by its PID, its name and the rights that allow interfering with that process (memory write, memory operations, thread creation, handle duplication).

The PID of a parent can be reused after the parent exits, so a parent is accepted only when it was created before the child; otherwise the ancestor chain is cut off with a note in the report.

Not collected: working directory, owner of the program file, digital signature of the file, pipe names, handles of unnamed objects (apart from their count). Handles work only in the 64-bit version of the tool. Protected processes for which the system denies `PROCESS_DUP_HANDLE` have only the handle count reported. `nanshe scan --no-context` disables the whole context and the map.

## Usage

```powershell
nanshe ps
nanshe scan --pid 1234 --json wynik.json
nanshe scan --all --min high --json host.json
nanshe report wynik.json
```

The printed summary lists processes from the highest severity down, puts regions with the same tags, permissions, score and source on one line (count, size range, the first addresses), collects inaccessible processes by cause and explains each tag once at the end. `--regions` prints every region on its own line with its entropy and finding descriptions. Colours (chosen for a dark background) are used only on a terminal; `--color always|never` overrides this and the `NO_COLOR` variable turns them off.

## Detectors that work on Windows

| Tag | Points | Condition |
|---|---|---|
| `RWX` | 30 | `PAGE_EXECUTE_READWRITE` / `PAGE_EXECUTE_WRITECOPY` page |
| `X-PRIV` | 30 | executable private memory (`MEM_PRIVATE`) |
| `X-MAP` | 30 | executable `MEM_MAPPED` mapping, that is a section that is not a module image |
| `X-TMP` | 30 | code of a module image (`MEM_IMAGE`) loaded from `\AppData\Local\Temp`, `\AppData\LocalLow\Temp`, `\Windows\Temp`, `\Users\Public` or `\$Recycle.Bin` |
| `GUARD-X` | 30 | executable region with `PAGE_GUARD`, content not read |
| `ENT-X` | 20/30 | high entropy in an executable region |
| `HDR` | 40 | PE header (`MZ` + `PE\0\0`, non-zero Machine field, 1-96 sections) in a region not backed by a file: at the start of a page in any region, and in executable regions also at any offset |
| `THR-PRIV` | 40 | the thread start address lies in memory not backed by a file; or (x64) the thread waits in the kernel and its call stack returns to memory not backed by a file (see "Thread call stacks") |
| `STK-SPOOF` | 30 | (x64) a thread waits in the kernel and its call stack holds a return address into a module image with no call instruction before it: a frame that no call created (see "Thread call stacks") |
| `IMG-MOD` | 10/40 | pages of an executable, non-writable module image are no longer shared with the file (copy on write); 40 for `amsi.dll` and `wldp.dll`, 10 for the rest |
| `SHC` | 40/20/10 | code patterns typical of shellcode in executable memory that does not come from a file on disk (anonymous memory, `memfd`): finding its own address, a direct system call, the prologue of known loader stages, on Windows also reading the PEB, a function-name hashing loop and a copy of the kernel entry outside `ntdll`, also in the indirect form (call number set, then a jump through a register or memory to the `syscall` instruction inside `ntdll`). 40 for two classes or one strong class, 20 for a single weaker class (below the threshold on its own), 10 for a lone kernel-entry copy in a Chromium-based browser (its sandbox does that). Not reduced for JIT runtimes |

`MEMFD` and `DEL-EXEC` apply to Linux only.

`THR-PRIV` and `IMG-MOD` are not subject to the reduction for JIT runtimes. The start address comes from `NtQueryInformationThread`, and the page state from `QueryWorkingSetEx` (both read-only). `IMG-MOD` evaluates only the pages present in the working set of the process. It compares them with the PE file on disk (relocations applied for the actual load address) and states the number of differing bytes and the address of the first one; when the contents equal the file, an informational finding (10 points) remains, because the identity of the file cannot be confirmed; when the contents could not be compared, the finding says so.

Measurement on the test host (2026-11-22, 240 processes): `IMG-MOD` occurred in 28 regions of 19 processes, including `user32.dll` in 10 processes, `clr.dll` in 9, `ntdll.dll` in 3 (WebView2 processes) and the libraries of the monitoring agent. I did not examine the causes one by one; known benign sources are relocation of libraries without ASLR, Chromium sandbox hooks and the .NET runtime itself. That is why an ordinary library gets 10 points ("info", also together with `ENT-X` in the same code; at 20 points ten ordinary processes became "suspicious"), and only the script security modules (`amsi.dll`, `wldp.dll`), whose modification in memory is typical of bypasses, carry the full severity. `THR-PRIV` did not occur even once in this measurement.

### Thread call stacks

The thread start address is not enough when code takes over an existing thread or hides while sleeping (drops the execute permission and encrypts its own memory). On Windows x64 the scanner therefore unwinds the stacks of threads that wait in a kernel call and checks the first return address that lies outside module images:

| Where the stack returns | Result |
|---|---|
| a module image (the whole stack) | nothing |
| executable memory not backed by a file | `THR-PRIV` 40; nothing in a process with a recognised JIT runtime, because that is what an ordinary managed-code thread looks like |
| non-executable memory not backed by a file | `THR-PRIV` 40, also in a process with JIT: this is what code hidden while sleeping looks like |
| a module image, at an address that no call instruction precedes | `STK-SPOOF` 30, priority P2: a frame placed by hand |

How it works and what it does not do:

- Registers come from `GetThreadContext` without suspending the thread; the process is neither stopped nor changed. Only threads standing right after a `syscall` instruction in a module image count, and only when the instruction address and the stack pointer are the same before and after unwinding.
- Unwinding uses the exception tables (`.pdata`) read from the memory of the process and ends at the first frame outside the images. Frames beyond it are not evaluated.
- A doubtful result is dropped: no table, an unknown unwind-info version, a failed read, an address inside the thread's own stack region.
- Every return address popped from the stack that lies in a module image must directly follow a call instruction (`call rel32` or an indirect `call`), because that is the only way an ordinary call leaves it there. An address that does not is reported as `STK-SPOOF` and unwinding of that thread ends. Exception and APC frames resume code at any instruction and are not checked; when the bytes before the address cannot be read, nothing is concluded. The finding text shows the address and the eight bytes before it.
- The same check runs on a process dump (registers from the `ThreadList` stream of a minidump) and when reading a guest from the hypervisor (registers from the kernel, see `docs/hypervisor.md`).

**Coverage.** No finding means something only when the stacks were actually walked, so the result states it for every process (field `stacks`) and the report shows it in the header and in the process description ("Thread stacks"):

| Counter | Meaning |
|---|---|
| `threads` | threads whose registers were read |
| `unread` | live threads whose registers could not be read; their stacks were not examined. Threads that have already exited and stay on the list while someone holds their handle are not counted |
| `waiting` | threads waiting in a kernel call (only these are unwound) |
| `complete` | stacks unwound to the bottom (the zero return address of the first function of the thread), every frame in a module image |
| `foreign` | stacks with a return address outside module images |
| `spoofed` | stacks holding a return address into a module image that no call instruction precedes (present only when not zero) |
| `abandoned` | stacks given up, with the reason: `no-table`, `table-read`, `unwind-info-read`, `unwind-info`, `stack-read`, `stack-bounds`, `frame-limit`, `register-unknown`, `moved`, `own-stack`, `outside-map`, `thread-limit` |

Measurement on the test host (2026-11-25, live scan, 229 processes, 35 s): registers of 1817 threads read, 408 not read; 1815 threads waiting, 1773 stacks unwound to the bottom, 42 returning outside modules (all into executable memory of processes with a recognised JIT runtime, so no report), none abandoned. No report outside the samples. This is one measurement on one host.

The cause of the 408 unread threads (established 2026-11-27 by a separate read on two hosts): they were threads that had already exited, whose objects exist as long as some program holds their handle (430 of 431 threads with a read error on the first host, 193 of 193 on the second; most of them in service processes). Such a thread has no stack to examine, so the counter no longer includes it. The same scan after the change (228 processes, 39 s): 1857 threads read, 1 not read (`LsaIso.exe`, a process isolated by the system), 1855 waiting, 1813 stacks unwound to the bottom, 42 returning outside modules, none abandoned.

Measurement of `STK-SPOOF` on the test host (2026-12-15, live scan, 241 processes, 15 s with parallel scanning): 2095 threads waiting, 2068 stacks unwound to the bottom, 25 returning outside modules, 1 with a return address that no call precedes, 1 abandoned. The one hit is in an anti-analysis library of a third-party program (the return address is one byte past a `call`, a known obfuscation trick); no hit in system processes. Hence the weight at the "suspicious" threshold and priority P2 with the first step "establish whose module it is". One measurement on one host.

Limitations: a carefully spoofed stack (planted frames whose every return address follows a call instruction in a module image) bypasses this check, only the simple form is caught; code injected into a process with JIT that returns to executable memory does not differ from the runtime's own code; threads running at the moment of the scan, 32-bit processes and Linux are not covered. On macOS (Apple Silicon) stacks are examined by a different method, along the chain of frames ([macos.md](macos.md)).

### Reservation of a region with a finding

Every region with a finding carries the reservation it belongs to (field `allocation`: base address, size, number of regions of the map inside it), when the source knows it: `AllocationBase` in a live scan, the VAD entry when reading from the hypervisor. It is recorded for the analyst and for measurement; the score does not use it.

The measurement that was meant to justify using it (2026-11-25, regions with `X-PRIV`, `RWX` or `X-MAP`) does not support a simple rule:

| Where | Regions | Reservation up to 64 KiB | up to 1 MiB | up to 16 MiB | larger | The only region in its reservation |
|---|---|---|---|---|---|---|
| test host, processes with the .NET runtime (10) | 376 | 271 | 91 | 14 | 0 | 102 |
| test host, WebView2 (1) | 7 | 5 | 0 | 0 | 2 | 5 |
| second guest, processes without a recognised runtime, mostly Electron and Qt WebEngine (7) | 429 | 13 | 8 | 22 | 386 | 15 |

Code generated by V8 lives in large reservations, but the .NET runtime allocates its code in many small ones, a quarter of them single regions. "A lone executable region in a small reservation" therefore describes ordinary .NET code as well as a single injected allocation, and the weights were left unchanged.

## SHA-256 hashes

The scan computes file hashes and stores them in the `files` field of the result (`--no-hashes` turns this off): the program file of every process, and the files mapped in processes with findings of severity "suspicious" or above (opened by device path). Every region with a finding additionally has a hash of its content. File limit: 512 MiB. The digital signature of files is not checked.

## Baseline and noise

Measurement of `scan --all` on the test host (2026-11-21): 246 processes, 22 GB, 45 s; 18 processes inaccessible, 25 with "suspicious" or "high" regions. Almost all of the noise is JIT runtimes:

- .NET Framework: private RWX heaps in every process with `clr.dll` loaded, one RWX page in the `clr.dll` image, executable sections not backed by a file (`X-MAP`),
- V8 in Electron/WebView2 applications.

### Severity reduction for JIT runtimes

Measurement on the test host (2026-11-22, `scan --all`, 244 processes): before the change 20 processes had "suspicious" or "high" regions, after the change 5. What remained was an in-house tool run from outside the system directories and four `Teams.exe` processes from the user profile, that is programs outside the system directories; 14 processes have findings with the reduction note, and 213 of 222 program files meet the directory and owner condition. The result after tightening the conditions (owner, runtime directories) is the same. This is one host.

On Windows a JIT runtime is recognised by a loaded module, because .NET and WebView2 run inside arbitrary programs. The severity of `RWX`, `X-PRIV`, `X-MAP` and `ENT-X` is divided by 3 (the findings stay visible, with the note `jit:dotnet` or `jit:webview2`) when both conditions are met:

- the program file is in `%SystemRoot%`, `%ProgramFiles%` or `%ProgramFiles(x86)%` (values from the scanner's environment), outside the subdirectories in which a standard user can create files (`Temp`, `Tasks`, `Tracing`, `spool`, `debug` and a few others), and its owner is SYSTEM, the Administrators group or TrustedInstaller,
- the process contains a module image (`MEM_IMAGE`) of the runtime loaded from its installation directory at the root of the volume: `clr.dll` from `\Windows\Microsoft.NET\Framework*`, `coreclr.dll` from `\Program Files\dotnet\shared` or `\Program Files\WindowsApps`, `msedge.dll` from the EdgeWebView or Edge directories.

The first condition exists so that loading `clr.dll` into one's own program from `%TEMP%` or from `C:\Windows\Temp` is not enough. `HDR` and `GUARD-X` are not reduced, and `X-MAP` only for sections not backed by a file (this is how .NET maps generated code); an executable mapping of a file never gets the reduction.

Limitations of this reduction:

- Code injected into a legitimate .NET process inherits the reduction. A private RWX region with low entropy then drops from 60 to 20 points ("info") and disappears from the default view; with high entropy (30 points) or with an image header (60) it stays visible. `--min info` shows everything.
- The owner of the program file is checked, not the whole DACL: a file owned by Administrators but writable by everyone will pass the condition. The digital signature is not verified.
- Programs outside the system directories (for example Electron in the user profile) do not get the reduction, so they remain in the result.

## Case study: in-memory techniques on a workstation

`scripts/case-study-windows.ps1` reproduces, with Windows PowerShell and platform invocation of the Win32 memory calls, the in-memory techniques Nanshe looks for. Each technique is planted in its own child process, next to the real processes of the machine, and then every process is scanned once:

```powershell
.\case-study-windows.ps1 -Nanshe C:\path\to\nanshe.exe -OutDir C:\path\to\out
```

The payloads are harmless: every thread is created suspended and never runs, and the copied system binary only waits. Each child records the base address of the region it allocated, so the result is checked against the exact region that was planted and not against the process as a whole; the planted processes are killed and the copied binary removed on exit, even when the scan itself fails.

| # | Technique | How it is reproduced | Findings | Severity, score | ATT&CK |
|---|---|---|---|---|---|
| 1 | Shellcode staged in private memory | 16 KiB committed read-write, filled with a read of the PEB and a syscall stub, then turned read-execute, with a suspended thread starting inside it | `SHC`, `THR-PRIV`, `X-PRIV` | high, 90 | T1055, T1620 |
| 2 | A module header mapped by hand | a PE header (`MZ`, `PE\0\0`, a machine type and four sections) on high-entropy bytes, then turned read-execute | `HDR`, `ENT-X`, `X-PRIV` | high, 60 | T1620, T1027 |
| 3 | Writable and executable at once | 16 KiB committed read-write-execute and filled with code | `RWX`, `X-PRIV` | info, 20 | T1055 |
| 4 | A module image run from a temporary directory | a system binary copied to `%TEMP%` and started (it only waits) | `X-TMP` on both of its code regions | suspicious, 30 | T1036 |
| 5 | Evasion: hidden code that nothing points at | the same patterned bytes left writable and never made executable | none (missed) | - | - |

One run (2026-12-15, Windows 11 x86_64, 250 processes, one scan of every process, 11.8 s, partial result): the four techniques that place or run code were all found, and the evasive variant was missed, as the design intends, because Nanshe reads executable memory.

The host of a planted region matters more than expected. Windows PowerShell carries `clr.dll`, so every planted region is marked `jit:dotnet` and the just-in-time allowance applies to it. For a region that is only writable and executable the allowance lowers the score from 60 to 20, which puts a genuine plant below the default threshold, while the regions whose evidence is a shellcode pattern, a thread start address or a header in memory still reach high severity. The same shapes planted in a plain program reach 60 to 90 points in the end-to-end suite on the same machine (`rwx` 90, `pe` 70, `shc` 70). Each PowerShell host also carries about 35 flagged regions of its own from the .NET compiler, reduced by the same allowance. Staging a plain writable-and-executable region inside a runtime that is on the allowlist is therefore the cheapest way to make it quiet, and `--min info` or `--regions` is what brings it back into view.

Among the 245 processes that were not planted, 10 reached suspicious or high: four Microsoft Teams processes, five processes of one third-party desktop assistant and one `PhoneExperienceHost`. One of the assistant's processes carried `STK-SPOOF`, a return address on a thread stack with no call instruction in front of it. None of the 10 was verified by hand, so they are counted as results a triager would open, not as confirmed false positives. As in the macOS case study the background is a real machine, so the run is not reproducible process for process and the raw files are not committed.

## Known limitations and blind spots

Each item has a sample in `tests/samples` and an expectation in `scripts/e2e.ps1`:

- **`SEC_IMAGE` section from a file outside the system directories**: `X-TMP` covers only a list of temporary and public directories (the sample `ximage` in `%TEMP%`). An image loaded from another user-writable directory (the profile, `ProgramData`, a directory of its own) is still not scored, because ordinary programs run from there.
- **`X-TMP` false positives**: installers and updaters that unpack into `%TEMP%` and run from there, and Electron applications that unpack native libraries there (`*.tmp.node`; one such observation on a test machine), get the "suspicious" severity.
- **PE header with a corrupted signature and no section table** (`pe-corrupt`): `HDR` does not react, `X-PRIV` remains. A header whose `MZ` and `PE` signatures were wiped while the section table remained is detected by `HDR` in executable regions (`pe-wiped`).
- **Header off a page boundary in non-executable data**: invisible (deliberately, because copies of headers in ordinary data are an everyday occurrence). In executable regions a header at an offset is detected (`pe-offset`).
- A process with more than 1 048 576 regions: the first regions up to the limit are scanned, the findings are kept, and the result for the process is marked as incomplete.
- **Payload behind a guard** (`guard-hide`): the content is invisible, but the region gets `GUARD-X` and `X-PRIV`.
- 32-bit processes (WOW64) are not distinguished from 64-bit ones.
- Between two scans of a live process the number of regions changes (pool threads), so the findings are repeatable, not the counters.
- Windows Defender did not react to the binaries or the samples (one observation, test host, 2026-11).

## LLM layer and report

They work the same as on Linux. From a Windows host to Ollama on the local network: `nanshe explain wynik.json --url http://<host>:11434 --insecure-llm` (plain HTTP only on a trusted network). Tests: [tests.md](tests.md).
