# Nanshe: memory triage report

host 47082562955f \| scan 2026-12-15T19:04:32Z

| Field | Value |
|---|---|
| Host | 47082562955f |
| Scan time | 2026-12-15T19:04:32Z |
| Tool | nanshe 0.2.0 |
| Processes | 26 scanned, 6 with findings at severity "suspicious" or above |
| Findings | 210 |
| Completeness | complete |
| Thread stacks | 38 threads, 38 waiting in a kernel call: 32 stacks unwound to the bottom, 4 only searched (no return address into code without a file), 2 with a return address into memory without a file, 0 abandoned (unwinding stopped: module without a readable function table: 3) |
| Host operating system | Debian GNU/Linux 12 (bookworm), kernel/version 7.1.10-200.fc44.aarch64 |
| System boot | 2026-12-15T18:11:26Z |
| Scan run by | root (uid 0) |
| Scanner privileges | root; CAP\_SYS\_PTRACE: yes |
| Classification | Confidential: this document contains data from the examined host; share only with those conducting the analysis |
| Result file | scan.json |
| Result SHA-256 | 9d3e2f2017d2cc04da5826c1346e05f7f81d6d86483c741947bd042488993bee |

> This is a triage result, not a verdict. Findings point to places that merit manual analysis; their absence does not prove a process is clean. Process names, paths and descriptions come from the examined system and may be controlled by an attacker.

> The report contains unfiltered data from the examined host: command lines, paths, network addresses, bytes and text strings from memory. These may include passwords and keys. Treat this document as evidence.

**Contents**

- [1. Executive summary](#ch-1)
- [2. How to read this report](#ch-2)
- [3. Process overview](#ch-3)
- [4. Process 9716: python3](#ch-4)
- [5. Process 9729: metrics-agent](#ch-5)
- [6. Process 9710: 3](#ch-6)
- [7. Process 9736: telemetryd](#ch-7)
- [8. Process 9721: sleep](#ch-8)
- [9. Process 9712: .cache-update](#ch-9)
- [10. What this report does not cover](#ch-10)
- [11. Glossary](#ch-11)
- [12. Legend](#ch-12)

<a id="ch-1"></a>

## 1. Executive summary

Overall assessment. At least one process has characteristics that a known runtime does not explain. It requires verification first, before any changes are made on the host.

| Field | Value |
|---|---|
| Scope | 26 process(es) on host 47082562955f, state as of 2026-12-15T19:04:32Z |
| Completeness | complete for processes accessible to the scanner |
| Processes to verify | 6 (P1: 5, P2: 1, P3: 0) at severity "suspicious" or above |

#### Key processes

| Priority | Process | Why |
|---|---|---|
| P1 | 9716 python3 | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9729 metrics-agent | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9710 3 | A characteristic is present that a just-in-time (JIT) runtime does not explain: MEMFD (code from a file that exists only in memory). |
| P1 | 9736 telemetryd | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9721 sleep | The variable LD\_PRELOAD forces a library from a temporary directory (/tmp/libnss\_cache.so) into this program, and its code is mapped as executable. System programs do not load code from such directories. |

The remaining process groups (1) are in the chapter "Process overview".

#### Recommended actions

- For P1 processes: secure a memory dump of the process and do not restart the host before verification is complete; memory is the only medium holding these traces.
- For P2 processes: confirm the identity of the program (path, SHA-256 hash, signature) and that its operation on this host is legitimate.

Limitations of the assessment: the review concerns the state of memory at a single moment, does not cover processes protected by the system or kernel memory, and relies on characteristics that also have benign causes. Details are in the chapter "What this report does not cover".

<a id="ch-2"></a>

## 2. How to read this report

This report presents the result of a review of the memory of running processes. It points out memory areas with characteristics that are unusual for ordinary software. It does not determine whether the host has been compromised: every finding is a hypothesis to verify.

A process keeps its code and data in separate areas of memory called regions. In a typical program, code comes from a file on disk and is not modified while the program runs. The tool looks for deviations from this rule: code with no source file, modifiable code, code that looks like encrypted data, a program image loaded without the operating system loader, a thread running from memory not backed by a file, and modified library code.

Such deviations occur in malware, but also in legitimate software: in browsers, in the .NET and Java runtimes, and in security products. For this reason every finding in the report comes with a benign explanation and a malicious explanation, an assessment in the context of the given process, and a way to verify it.

Recommended reading order: the executive summary, the process table with priorities, and then, for processes with priority P1 and P2, the parts "Assessment", "What this program is" and "What the findings mean". Region details are there to support verification. The glossary is at the end.

| Severity | Meaning |
|---|---|
| high | several characteristics in one region; to be verified first |
| suspicious | a characteristic that needs an explanation; it often has a benign cause |
| info | a single weak characteristic; requires no action unless there are additional indications |

| Report section | What it shows and what to look for |
|---|---|
| Executive summary | the key conclusions, the overall assessment and the recommended actions on one page. |
| Assessment | the verification priority of the process, the reasoning behind it and the first step. |
| Processes and characteristics | the table shows which characteristics occurred in which processes and how many times. The cell color is the highest severity. A process that has a characteristic absent from similar processes is worth examining first. |
| Process tree with findings | all processes with findings on a common tree: it shows whether they share a parent. |
| What this program is | what a program with this name usually is and whether it is located where it should be. A process can choose its own name, so what counts is the file path and its SHA-256 hash. |
| Process tree | who started the examined program (above) and what it started itself (below). An unusual parent process, for example a text editor starting a command line, is an important clue. |
| Network | connections and ports opened by the program at the time of the scan. The remote address shows who the program is talking to; the LISTEN state means it is waiting for incoming connections. |
| Open files and handles | files and other resources the program is currently using. Unusual items are listed first: files deleted from disk, files in temporary directories and access to other processes. |
| Files mapped into memory | libraries and files loaded into the program's memory. Files outside system directories, deleted files and files that exist only in memory are listed first. |
| Address space map | the entire memory of the program, starting from the lowest address. The color shows what is located at a given place; red and orange blocks are findings. It is worth looking at what lies next to a finding. |
| Region entropy profile | the bar shows how random the data is in successive parts of the region. Turquoise is ordinary code and data; orange and red are data that looks encrypted or packed. |
| Byte preview | the first bytes of the finding in hexadecimal, with the same bytes as characters on the right. It lets you tell text, code and random data apart at a glance. |
| Text strings in the region | readable strings found in the region: function names, paths, addresses. They often reveal what the code is for. |
| LLM interpretation | hypotheses of a language model based on the region data. This is an aid to reasoning, not proof; the model can be wrong and does not change the score. |
| Region size and entropy | each point is one region with a finding: size on the horizontal axis, randomness of the data on the vertical axis. Ordinary heaps of just-in-time compiled code sit low and close together; a point that is high up or far from the rest is an outlier region. |
| SHA-256 hashes | fingerprints of files and of region contents. The same hash means identical content, so it can be looked up in databases of known files or compared between hosts. |
| From memory to network | on the left the regions with findings, in the middle the process, on the right its network connections at the time of the scan. The diagram shows that the suspicious code and the connection are in the same process; it does not prove that this code opened the connection. |

<a id="ch-3"></a>

## 3. Process overview

| Priority | PID | Process | Severity | Regions | Max pts | Tags |
|---|---|---|---|---|---|---|
| P1 | 9716 | python3 | high | 1 | 70 | SHC, THR-PRIV, X-PRIV |
| P1 | 9729 | metrics-agent | high | 1 | 70 | THR-PRIV, X-PRIV |
| P1 | 9710 | 3 | suspicious | 1 | 40 | MEMFD |
| P1 | 9736 | telemetryd | suspicious | 1 | 40 | THR-PRIV |
| P1 | 9721 | sleep | suspicious | 1 | 30 | X-TMP |
| P2 | 9712 | .cache-update | suspicious | 1 | 30 | DEL-EXEC |

Priority is the order of verification (P1 first), derived from the type of findings and the process context. It is not an assessment of maliciousness; the rationale is in the "Assessment" section of each process.

#### Findings by tag

| Tag | Count | Share |
|---|---|---|
| THR-PRIV | 3 | ████████████████████████ |
| X-PRIV | 2 | ████████████████ |
| DEL-EXEC | 1 | ████████ |
| MEMFD | 1 | ████████ |
| SHC | 1 | ████████ |
| X-TMP | 1 | ████████ |

#### Processes and characteristics

Number of regions with a given characteristic in each process; the cell colour is the highest severity of such a region. A process with a characteristic that similar processes lack is worth examining first.

| Process | THR-PRIV | X-PRIV | DEL-EXEC | MEMFD | SHC | X-TMP |
|---|---|---|---|---|---|---|
| 9716 python3 | 1 (high) | 1 (high) | - | - | 1 (high) | - |
| 9729 metrics-agent | 1 (high) | 1 (high) | - | - | - | - |
| 9710 3 | - | - | - | 1 (suspicious) | - | - |
| 9736 telemetryd | 1 (suspicious) | - | - | - | - | - |
| 9721 sleep | - | - | - | - | - | 1 (suspicious) |
| 9712 .cache-update | - | - | 1 (suspicious) | - | - | - |

#### Process tree with findings

- 1 sh
  - => 9710 3 (suspicious)
  - => 9712 .cache-update (suspicious)
  - => 9716 python3 (high)
  - => 9721 sleep (suspicious)
  - => 9729 metrics-agent (high)
  - => 9736 telemetryd (suspicious)

<a id="ch-4"></a>

## 4. Process 9716: python3

| Field | Value |
|---|---|
| System | linux/aarch64 |
| Program file | /usr/bin/python3.11 |
| Regions | 52 total, 0 not read, 22.5 MiB scanned |
| Thread stacks | 2 threads, 2 waiting in a kernel call: 1 stacks unwound to the bottom, 1 only searched (no return address into code without a file), 0 with a return address into memory without a file, 0 abandoned |
| Command line | `python3 /tmp/sc.py run` |
| User | root (uid 0) |
| Started | 2026-12-15T19:04:29Z |
| Parent process | 1 (sh) |
| Working directory | /src |
| Threads | 2 |
| Program file: metadata | 6.3 MiB, modified 2026-10-07T12:35:07Z, owner root (uid 0), mode 0755 |
| Program file: SHA-256 | 2ceb9199570aaf34a254b9ea88b1d77f38530833e2a12688d002a59c905b51b2 |
| effective capabilities (CapEff) | 00000000800c05fb |
| seccomp | filter |
| no\_new\_privs | 0 |

### Assessment

| Field | Value |
|---|---|
| Verification priority | P1: verify first |
| Rationale | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). The process runs with high privileges, so compromising it would mean control of the host. |
| First step | Secure a full memory dump of process 9716 before making any change on the host, then follow the steps in "How to verify this region" for the highest-scoring regions. |

### What this program is

A program named python3 is usually: Scripting language interpreter. It runs arbitrary code, so the command line and the parent process are what count.

- The file location is typical for this program.
- A program can set its own process name, so the above relies on the name only as a hint.

#### What the process attributes mean

- effective capabilities (CapEff) = 00000000800c05fb: 0000000000000000 means no additional privileges; all hexadecimal ones (e.g. 000001ffffffffff) means full administrator privileges
- seccomp = filter: "filter" means the program runs in a sandbox, which limits the impact of a possible compromise
- no\_new\_privs = 0: 1 means the program and its descendants cannot gain higher privileges

### Process tree

- 1 sh: sh scripts/case-study.sh docs/examples/case-study
  - => 9716 python3: python3 /tmp/sc.py run (examined process)

No child processes at scan time.

### Network

No network or Unix sockets at scan time.

### Open files and handles

Total descriptors or handles: 3. Recorded with a name: 3 (pipe: 2, device: 1).

### Files mapped into memory

| File | Size | Code | Notes and description |
|---|---|---|---|
| /usr/bin/python3.11 | 6.3 MiB | yes | program file |
| /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | 172 KiB | yes | the program that loads libraries at startup; normal in every process |
| /usr/lib/aarch64-linux-gnu/libc.so.6 | 1.6 MiB | yes | core system library; almost every program has it |
| /usr/lib/aarch64-linux-gnu/libexpat.so.1.8.10 | 260 KiB | yes |  |
| /usr/lib/aarch64-linux-gnu/libffi.so.8.1.2 | 132 KiB | yes |  |
| /usr/lib/aarch64-linux-gnu/libm.so.6 | 644 KiB | yes |  |
| /usr/lib/aarch64-linux-gnu/libz.so.1.2.13 | 196 KiB | yes |  |
| /usr/lib/python3.11/lib-dynload/\_ctypes.cpython-311-aarch64-linux-gnu.so | 208 KiB | yes |  |

Shown 8 of 11 files: all flagged with a note (up to 30) and 8 ordinary ones; the full list is in the result file.

#### SHA-256 hashes of files

| File | SHA-256 |
|---|---|
| python3.11 | 2ceb9199570aaf34a254b9ea88b1d77f38530833e2a12688d002a59c905b51b2 |
| ld-linux-aarch64.so.1 | 312027017287ea3fe0b8ca1dd169cd78936938e3ea59e12f65b4843bd49ec529 |
| libc.so.6 | 1494cb5807f310eca95510e10c5fc6d7e16a63545e8180f270180dd0cf967633 |
| libexpat.so.1.8.10 | 704ed6621816d4570afa0c7690956545b446487f3e9c62934976bf4d4cff999c |
| libffi.so.8.1.2 | cbae420bdec2903fa5943664504b3540091651ac0af76403741a8c14d5b018da |
| libm.so.6 | 3c4cb3be0b974edf05f023f85ab15107fb5afc2687163593d0d4cf8e80c17b39 |
| libz.so.1.2.13 | ffb1ab496e6eced03ab679075f9f2c415c7728a145cc7f63d614497102d73822 |
| \_ctypes.cpython-311-aarch64-linux-gnu.so | c7166898d328ff8d1a8b886d1ce2203a4542694fb13f60b10caa9a8cbddeacfb |

### Address space map

All 52 regions of the process from the lowest address. Adjacent mappings of the same file are merged into one row, long runs of ordinary mappings are collapsed, and large unused ranges are shown as gaps. Block height grows with size (logarithmic scale).

| Start | End | Size | Perms | Type | Contents | Notes |
|---|---|---|---|---|---|---|
| 0x400000 | 0xa5f000 | 6.3 MiB | r-x r-- rw- | code from file | /usr/bin/python3.11 | mappings: 3 |
| 0xa5f000 | 0xaa4000 | 276 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xaa4000 | 0x2e440000 | 729.6 MiB | - | gap | unused address range |  |
| 0x2e440000 | 0x2e552000 | 1.1 MiB | rw- | heap | \[heap\] |  |
| 0x2e552000 | 0xffff8c000000 | 256.0 TiB | - | gap | unused address range |  |
| 0xffff8c000000 | 0xffff915d0000 | 73.1 MiB | rw- --- | anonymous memory | anonymous memory | mappings: 5 |
| 0xffff915d0000 | 0xffff915f1000 | 132 KiB | r-x --- r-- rw- | code from file | /usr/lib/python3.11/lib-dynload/mmap.cpython-311-aarch64-linux-gnu.so | mappings: 4 |
| 0xffff91600000 | 0xffff91621000 | 132 KiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libffi.so.8.1.2 | mappings: 4 |
| 0xffff91630000 | 0xffff91664000 | 208 KiB | r-x --- r-- rw- | code from file | /usr/lib/python3.11/lib-dynload/\_ctypes.cpython-311-aarch64-linux-gnu.so | mappings: 4 |
| 0xffff91667000 | 0xffff918c9000 | 2.4 MiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff918c9000 | 0xffff91920000 | 348 KiB | r-- | data from file | /usr/lib/locale/C.utf8/LC\_CTYPE |  |
| 0xffff91920000 | 0xffff91ac2000 | 1.6 MiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libc.so.6 | mappings: 4 |
| 0xffff91ac2000 | 0xffff91acf000 | 52 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff91ad0000 | 0xffff91b11000 | 260 KiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libexpat.so.1.8.10 | mappings: 4 |
| 0xffff91b20000 | 0xffff91b51000 | 196 KiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libz.so.1.2.13 | mappings: 4 |
| 0xffff91b60000 | 0xffff91c01000 | 644 KiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libm.so.6 | mappings: 4 |
| 0xffff91c07000 | 0xffff91c0f000 | 32 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff91c0f000 | 0xffff91c36000 | 156 KiB | r-x | code from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 |  |
| 0xffff91c39000 | 0xffff91c40000 | 28 KiB | r-- | data from file | /usr/lib/aarch64-linux-gnu/gconv/gconv-modules.cache |  |
| 0xffff91c40000 | 0xffff91c42000 | 8 KiB | rw- | anonymous memory | anonymous memory |  |
| [0xffff91c44000](#r-9716-ffff91c44000) | 0xffff91c45000 | 4 KiB | r-x | FINDING (high) | anonymous memory | [&lt;&lt;&lt; X-PRIV, THR-PRIV, SHC (70 pts)](#r-9716-ffff91c44000) |
| 0xffff91c45000 | 0xffff91c47000 | 8 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff91c47000 | 0xffff91c4b000 | 16 KiB | r-- | kernel region | \[vvar\] |  |
| 0xffff91c4b000 | 0xffff91c4d000 | 8 KiB | r-x | kernel region | \[vdso\] |  |
| 0xffff91c4d000 | 0xffff91c51000 | 16 KiB | r-- rw- | data from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | mappings: 2 |
| 0xffff91c51000 | 0xffffc7029000 | 851.8 MiB | - | gap | unused address range |  |
| 0xffffc7029000 | 0xffffc704a000 | 132 KiB | rw- | stack | \[stack\] |  |

### What the findings mean in this process

#### SHC + THR-PRIV + X-PRIV: code that looks like shellcode and thread running from memory not backed by a file and code with no file on disk

Regions with this set of characteristics: 1; highest score: 70 pts.

This region combines several characteristics at once; each is described separately. The more characteristics in one region, the less likely a benign explanation.

- SHC (code that looks like shellcode): Executable memory that does not come from a plain file contains instruction sequences typical of self-contained code: such code finds system functions by itself, determines its own address or calls the kernel bypassing the libraries. Ordinary programs use system functions through an import table filled in by the loader. Injected code has none, so it must find libraries and functions by itself or bypass them by calling the kernel directly. These sequences are short and characteristic; their presence in memory without a file is a much stronger hint than the permissions of the region alone.
- THR-PRIV (thread running from memory not backed by a file): A thread of the process is located in memory that does not come from any file. On Windows this means the thread started running there; on Linux, that it called the kernel from that location. Just-in-time (JIT) runtimes have memory not backed by a file, but their threads start in library code. A thread located in memory not backed by a file points to code that runs on its own, which is typical of injected code.
- X-PRIV (code with no file on disk): The process contains executable code that does not come from any file. The code was created in memory while the process was running. Code with no source file is not covered by disk scanning, and it leaves no trace once the process ends.

Technical basis. SHC: Search in executable regions without a plain file (anonymous memory and memfd; files on disk, deleted ones included, are not examined): on x86\_64 a direct execve call, finding its own address (call/pop, fnstenv), the prologue of known loader stages and patterns of Windows code run under Wine; on arm64 the svc instruction. THR-PRIV: The instruction address from /proc/&lt;pid&gt;/task/&lt;tid&gt;/syscall points to a memory region not backed by a file. Only threads waiting in a system call are assessed. In addition the stack of every such thread is searched from the stack pointer upwards: a word pointing into executable memory not backed by a file, right after a call instruction, is a return address into such code (code without a file called the function the thread waits in). The stack is not unwound frame by frame, and a return address into non-executable memory is not recognised. X-PRIV: Executable mapping with no file path in /proc/&lt;pid&gt;/maps (anonymous memory), excluding kernel regions (\[vdso\] and similar).

Related MITRE ATT&amp;CK techniques (indicative; a finding does not prove the technique was used): T1055 Process Injection, T1106 Native API, T1620 Reflective Code Loading.

#### Region size and entropy

Each point is one of the 5 regions with a finding in this process (including severity "info"). A point high up (entropy of 7.2 or more) or far from the rest is an outlier region.

| Entropy \\ size | up to 16 KiB | up to 256 KiB | up to 4 MiB | above 4 MiB |
|---|---|---|---|---|
| very high (7.8 and above) | - | 1 | 2 | 1 |
| high (7.2-7.8) | - | - | - | - |
| medium (5-7.2) | - | - | - | - |
| low (below 5) | 1 | - | - | - |

### From memory to network

Regions with findings, the process and its network connections at scan time. The diagram shows that suspicious code and a connection coexist in one process; it does not prove that code from a given region opened the connection.

| Region in memory | Process | Network |
|---|---|---|
| 0xffff91c44000 X-PRIV, THR-PRIV, SHC (70 pts) | =&gt; 9716 python3, root (uid 0) =&gt; | no network sockets at scan time |

### Regions with findings

| Address | Size | Perms | Severity | Pts | Entropy | Tags | Source |
|---|---|---|---|---|---|---|---|
| 0xffff91c44000 | 4 KiB | r-x | high | 70 | 0.06 | X-PRIV, THR-PRIV, SHC | no file |

<a id="r-9716-ffff91c44000"></a>

### Region 0xffff91c44000 (high, 70 pts)

In short: code that looks like shellcode and thread running from memory not backed by a file and code with no file on disk. The explanation is above, in the section "What the findings mean in this process".

- X-PRIV: executable private/anonymous memory not backed by a file
- THR-PRIV: thread 9725 calls the kernel from code in memory not backed by a file
- SHC: code patterns typical of shellcode: direct system call (svc) in code without a file @ 0xffff91c44014

Severity reduced by the allowlist (jit:python): the program has a known runtime that generates code just in time, so characteristics typical of it count three times less. The finding remains in the result.

| Field | Value |
|---|---|
| Address range | 0xffff91c44000 - 0xffff91c45000 (4 KiB, 4 KiB read) |
| Type and source | private memory; not backed by a file |
| Entropy | maximum 0.06, mean 0.06 (scale 0-8); zero pages: 0 |
| Content SHA-256 | f5d786cab01edab0defded41be0119531cf12b91c42d1c99da603c863b30c700 |
| Neighbour below | 0xffff91c40000 rw- anonymous memory (gap 8 KiB) |
| Neighbour above | 0xffff91c45000 rw- anonymous memory (adjacent) |

#### Region entropy profile

```text
0xffff91c44000 ▁ 0xffff91c45000
```

Segment entropy (0-8): lowest 0.1, highest 0.1; 1 segments of 4 KiB.

#### Byte preview from 0xffff91c44000

```text
0xffff91c44000  00 00 80 d2 01 00 80 d2 02 00 80 d2 03 00 80 d2  ................
0xffff91c44010  28 09 80 d2 01 00 00 d4 fa ff ff 17 00 00 00 00  (...............
0xffff91c44020  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff91c44030  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff91c44040  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff91c44050  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff91c44060  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff91c44070  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
```

#### How to verify this region

1. See what this memory region is in the process memory map
   `grep -n ffff91c44000 /proc/9716/maps`
   How to read the result: The output is one line: address range, permissions (e.g. r-xp, the letter x means executable code) and, at the end, a file path. Benign case: the line ends with the path of a library or program in a system directory such as /usr/lib. Be concerned if there is no path (memory not backed by a file), a memfd: entry, a (deleted) note, or a path in /tmp or /dev/shm together with the letter x in the permissions: in that case save the region to a file (next step).
2. Save the memory region content to a file (requires gdb, pauses the process briefly)
   `gdb -p 9716 -batch -ex "dump memory /tmp/region_ffff91c44000.bin 0xffff91c44000 0xffff91c45000"`
   How to read the result: Expected result: the command ends without an error and a file /tmp/region\_... appears, with a size equal to the size of the region. The messages "Operation not permitted" or "Cannot access memory" mean missing permissions (run as root) or that the region no longer exists: on their own they do not indicate a threat. The saved file is the input for the next steps and a piece of evidence, do not run it.
3. Check who started the process and with what command
   `ps -o pid,ppid,user,lstart,cmd -p 9716`
   How to read the result: Look at the columns PPID (parent process), USER, STARTED (start time) and CMD (command). Benign case: the user and the command fit the role of this server, and PPID is 1 (systemd) or a known service manager. Be concerned if the command was started from /tmp or /dev/shm, if a shell (sh, bash) was started by a web server or a database, or if the start time matches the suspected incident: in that case check the parent process with the same command, using its PPID.
4. See what the threads of the process are doing (call stack of all threads, pauses the process briefly)
   `gdb -p 9716 -batch -ex "thread apply all bt"`
   How to read the result: For each thread a list of frames is printed, in the form "\#0 0x... in function () from /path/of/library". Benign case: the frames have a function name and a library path. Be concerned about frames with only an address and "?? ()" without a library, especially at the bottom of the list (the start of the thread), if the address lies within the range of the region from the finding, because this suggests a thread running code from memory not backed by a file ("??" alone can also result from missing symbols): in that case save that region to a file.
5. After saving the memory region to a file, look at the instructions at the address from the finding description (the address after the @ sign); on arm64 replace i386:x86-64 with aarch64 and remove -M intel
   `objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=0xffff91c44000 /tmp/region_ffff91c44000.bin ¦ less`
   How to read the result: Search the output for the address from the finding description (addresses in the output have no leading 0x). Starting a program directly is the number 0x3b put into the rax register (push 0x3b and pop rax, or mov eax,0x3b) followed a few instructions later by syscall; on arm64 it is mov x8 with a number and svc. Code finding its own address is a call to the next instruction followed at once by pop. Benign case: ordinary, long function code around it, and the program is a runtime that generates code or a container runtime. Be concerned about a short fragment that prepares a string such as /bin/sh and calls the kernel right away: in that case keep the file and go to the next step.
6. Print the strings from the saved region that look like paths and network addresses
   `strings -a -n 6 /tmp/region_ffff91c44000.bin ¦ grep -E "/bin/¦/tmp/¦/dev/tcp¦https?://¦[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" ¦ head -40`
   How to read the result: An empty result settles nothing, because payloads often build their strings only at run time. Shell paths (/bin/sh, /bin/bash), network addresses or URLs in a region with no file are consistent with a payload that starts a shell or connects to a server: note them, compute the hash of the file (sha256sum) and hand the file over for analysis.

<a id="ch-5"></a>

## 5. Process 9729: metrics-agent

| Field | Value |
|---|---|
| System | linux/aarch64 |
| Program file | /usr/local/bin/metrics-agent |
| Regions | 16 total, 0 not read, 1.9 MiB scanned |
| Thread stacks | 1 threads, 1 waiting in a kernel call: 0 stacks unwound to the bottom, 0 only searched (no return address into code without a file), 1 with a return address into memory without a file, 0 abandoned |
| Command line | `/usr/local/bin/metrics-agent` |
| User | root (uid 0) |
| Started | 2026-12-15T19:04:29Z |
| Parent process | 1 (sh) |
| Working directory | /src |
| Threads | 1 |
| Program file: metadata | 68 KiB, modified 2026-12-15T19:04:29Z, owner root (uid 0), mode 0755 |
| Program file: SHA-256 | 07d4cf11833b39ccfd176eb1f84d41e07e535d409153348045302db08e9fb958 |
| effective capabilities (CapEff) | 00000000800c05fb |
| seccomp | filter |
| no\_new\_privs | 0 |

### Assessment

| Field | Value |
|---|---|
| Verification priority | P1: verify first |
| Rationale | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). The process runs with high privileges, so compromising it would mean control of the host. |
| First step | Secure a full memory dump of process 9729 before making any change on the host, then follow the steps in "How to verify this region" for the highest-scoring regions. |

### What this program is

The tool's knowledge base does not describe a program with this name. This does not mean it is suspicious: establish what it is from the file path, the command line and the SHA-256 hash (which can be looked up in databases of known files).

#### What the process attributes mean

- effective capabilities (CapEff) = 00000000800c05fb: 0000000000000000 means no additional privileges; all hexadecimal ones (e.g. 000001ffffffffff) means full administrator privileges
- seccomp = filter: "filter" means the program runs in a sandbox, which limits the impact of a possible compromise
- no\_new\_privs = 0: 1 means the program and its descendants cannot gain higher privileges

### Process tree

- 1 sh: sh scripts/case-study.sh docs/examples/case-study
  - => 9729 metrics-agent: /usr/local/bin/metrics-agent (examined process)

No child processes at scan time.

### Network

No network or Unix sockets at scan time.

### Open files and handles

Total descriptors or handles: 3. Recorded with a name: 3 (pipe: 2, device: 1).

### Files mapped into memory

| File | Size | Code | Notes and description |
|---|---|---|---|
| /usr/local/bin/metrics-agent | 12 KiB | yes | program file |
| /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | 172 KiB | yes | the program that loads libraries at startup; normal in every process |
| /usr/lib/aarch64-linux-gnu/libc.so.6 | 1.6 MiB | yes | core system library; almost every program has it |

#### SHA-256 hashes of files

| File | SHA-256 |
|---|---|
| metrics-agent | 07d4cf11833b39ccfd176eb1f84d41e07e535d409153348045302db08e9fb958 |
| ld-linux-aarch64.so.1 | 312027017287ea3fe0b8ca1dd169cd78936938e3ea59e12f65b4843bd49ec529 |
| libc.so.6 | 1494cb5807f310eca95510e10c5fc6d7e16a63545e8180f270180dd0cf967633 |

### Address space map

All 16 regions of the process from the lowest address. Adjacent mappings of the same file are merged into one row, long runs of ordinary mappings are collapsed, and large unused ranges are shown as gaps. Block height grows with size (logarithmic scale).

| Start | End | Size | Perms | Type | Contents | Notes |
|---|---|---|---|---|---|---|
| 0xaaaaca850000 | 0xaaaaca871000 | 12 KiB | r-x r-- rw- | code from file | /usr/local/bin/metrics-agent | mappings: 3 |
| 0xaaaaca871000 | 0xffff80fd0000 | 85.3 TiB | - | gap | unused address range |  |
| 0xffff80fd0000 | 0xffff81172000 | 1.6 MiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libc.so.6 | mappings: 4 |
| 0xffff81172000 | 0xffff8117f000 | 52 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff8118c000 | 0xffff811b3000 | 156 KiB | r-x | code from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 |  |
| [0xffff811c1000](#r-9729-ffff811c1000) | 0xffff811c2000 | 4 KiB | r-x | FINDING (high) | anonymous memory | [&lt;&lt;&lt; X-PRIV, THR-PRIV (70 pts)](#r-9729-ffff811c1000) |
| 0xffff811c2000 | 0xffff811c4000 | 8 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff811c4000 | 0xffff811c8000 | 16 KiB | r-- | kernel region | \[vvar\] |  |
| 0xffff811c8000 | 0xffff811ca000 | 8 KiB | r-x | kernel region | \[vdso\] |  |
| 0xffff811ca000 | 0xffff811ce000 | 16 KiB | r-- rw- | data from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | mappings: 2 |
| 0xffff811ce000 | 0xffffc1016000 | 1022.3 MiB | - | gap | unused address range |  |
| 0xffffc1016000 | 0xffffc1037000 | 132 KiB | rw- | stack | \[stack\] |  |

### What the findings mean in this process

#### THR-PRIV + X-PRIV: running code with no file

Regions with this set of characteristics: 1; highest score: 70 pts.

A thread is located in executable memory not backed by a file. This is not a dormant fragment of code: something is running from there.

- Benign explanation: Some security products and diagnostic tools start their own threads from code generated in memory.
- Benign explanation: Less often: a runtime that starts threads directly from generated code.
- Malicious explanation: Injected code started in another process with a new thread. This is the most common way remote access tools launch payloads.
- In this process: There is no just-in-time (JIT) runtime in the process, so no benign explanation is readily available.

Technical basis. THR-PRIV: The instruction address from /proc/&lt;pid&gt;/task/&lt;tid&gt;/syscall points to a memory region not backed by a file. Only threads waiting in a system call are assessed. In addition the stack of every such thread is searched from the stack pointer upwards: a word pointing into executable memory not backed by a file, right after a call instruction, is a return address into such code (code without a file called the function the thread waits in). The stack is not unwound frame by frame, and a return address into non-executable memory is not recognised. X-PRIV: Executable mapping with no file path in /proc/&lt;pid&gt;/maps (anonymous memory), excluding kernel regions (\[vdso\] and similar).

Related MITRE ATT&amp;CK techniques (indicative; a finding does not prove the technique was used): T1055 Process Injection, T1620 Reflective Code Loading.

### From memory to network

Regions with findings, the process and its network connections at scan time. The diagram shows that suspicious code and a connection coexist in one process; it does not prove that code from a given region opened the connection.

| Region in memory | Process | Network |
|---|---|---|
| 0xffff811c1000 X-PRIV, THR-PRIV (70 pts) | =&gt; 9729 metrics-agent, root (uid 0) =&gt; | no network sockets at scan time |

### Regions with findings

| Address | Size | Perms | Severity | Pts | Entropy | Tags | Source |
|---|---|---|---|---|---|---|---|
| 0xffff811c1000 | 4 KiB | r-x | high | 70 | 0.08 | X-PRIV, THR-PRIV | no file |

<a id="r-9729-ffff811c1000"></a>

### Region 0xffff811c1000 (high, 70 pts)

In short: running code with no file. The explanation is above, in the section "What the findings mean in this process".

- X-PRIV: executable private/anonymous memory not backed by a file
- THR-PRIV: thread 9729 waits in the kernel and its stack holds a return address into code in memory not backed by a file (right after a call instruction)

| Field | Value |
|---|---|
| Address range | 0xffff811c1000 - 0xffff811c2000 (4 KiB, 4 KiB read) |
| Type and source | private memory; not backed by a file |
| Entropy | maximum 0.08, mean 0.08 (scale 0-8); zero pages: 0 |
| Content SHA-256 | 6e31f3595bce0bb6310e2be2f81befd11a0058fc6aefcf0f72650c79e11acfe3 |
| Neighbour below | 0xffff8118c000 r-x /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 (gap 56 KiB) |
| Neighbour above | 0xffff811c2000 rw- anonymous memory (adjacent) |

#### Region entropy profile

```text
0xffff811c1000 ▁ 0xffff811c2000
```

Segment entropy (0-8): lowest 0.1, highest 0.1; 1 segments of 4 KiB.

#### Byte preview from 0xffff811c1000

```text
0xffff811c1000  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1010  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1020  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1030  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1040  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1050  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1060  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff811c1070  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
```

#### How to verify this region

1. See what this memory region is in the process memory map
   `grep -n ffff811c1000 /proc/9729/maps`
   How to read the result: The output is one line: address range, permissions (e.g. r-xp, the letter x means executable code) and, at the end, a file path. Benign case: the line ends with the path of a library or program in a system directory such as /usr/lib. Be concerned if there is no path (memory not backed by a file), a memfd: entry, a (deleted) note, or a path in /tmp or /dev/shm together with the letter x in the permissions: in that case save the region to a file (next step).
2. Save the memory region content to a file (requires gdb, pauses the process briefly)
   `gdb -p 9729 -batch -ex "dump memory /tmp/region_ffff811c1000.bin 0xffff811c1000 0xffff811c2000"`
   How to read the result: Expected result: the command ends without an error and a file /tmp/region\_... appears, with a size equal to the size of the region. The messages "Operation not permitted" or "Cannot access memory" mean missing permissions (run as root) or that the region no longer exists: on their own they do not indicate a threat. The saved file is the input for the next steps and a piece of evidence, do not run it.
3. Check who started the process and with what command
   `ps -o pid,ppid,user,lstart,cmd -p 9729`
   How to read the result: Look at the columns PPID (parent process), USER, STARTED (start time) and CMD (command). Benign case: the user and the command fit the role of this server, and PPID is 1 (systemd) or a known service manager. Be concerned if the command was started from /tmp or /dev/shm, if a shell (sh, bash) was started by a web server or a database, or if the start time matches the suspected incident: in that case check the parent process with the same command, using its PPID.
4. See what the threads of the process are doing (call stack of all threads, pauses the process briefly)
   `gdb -p 9729 -batch -ex "thread apply all bt"`
   How to read the result: For each thread a list of frames is printed, in the form "\#0 0x... in function () from /path/of/library". Benign case: the frames have a function name and a library path. Be concerned about frames with only an address and "?? ()" without a library, especially at the bottom of the list (the start of the thread), if the address lies within the range of the region from the finding, because this suggests a thread running code from memory not backed by a file ("??" alone can also result from missing symbols): in that case save that region to a file.

<a id="ch-6"></a>

## 6. Process 9710: 3

| Field | Value |
|---|---|
| System | linux/aarch64 |
| Program file | /memfd:kworker (deleted from disk) |
| Regions | 19 total, 0 not read, 2.5 MiB scanned |
| Thread stacks | 1 threads, 1 waiting in a kernel call: 1 stacks unwound to the bottom, 0 only searched (no return address into code without a file), 0 with a return address into memory without a file, 0 abandoned |
| Command line | `[kworker/0:1] 900` |
| User | root (uid 0) |
| Started | 2026-12-15T19:04:28Z |
| Parent process | 1 (sh) |
| Working directory | /src |
| Threads | 1 |
| Program file: metadata | 66 KiB, modified 2026-12-15T19:04:29Z, owner root (uid 0), mode 0777 |
| Program file: SHA-256 | 17a623f303e2489770e64a9eab9420c66e576ec5ad215ea7c46ec392a2212f49 |
| effective capabilities (CapEff) | 00000000800c05fb |
| seccomp | filter |
| no\_new\_privs | 0 |

### Assessment

| Field | Value |
|---|---|
| Verification priority | P1: verify first |
| Rationale | A characteristic is present that a just-in-time (JIT) runtime does not explain: MEMFD (code from a file that exists only in memory). The program file is located outside system directories. The process runs with high privileges, so compromising it would mean control of the host. |
| First step | Secure a full memory dump of process 9710 before making any change on the host, then follow the steps in "How to verify this region" for the highest-scoring regions. |

### What this program is

The tool's knowledge base does not describe a program with this name. This does not mean it is suspicious: establish what it is from the file path, the command line and the SHA-256 hash (which can be looked up in databases of known files).

#### What the process attributes mean

- effective capabilities (CapEff) = 00000000800c05fb: 0000000000000000 means no additional privileges; all hexadecimal ones (e.g. 000001ffffffffff) means full administrator privileges
- seccomp = filter: "filter" means the program runs in a sandbox, which limits the impact of a possible compromise
- no\_new\_privs = 0: 1 means the program and its descendants cannot gain higher privileges

### Process tree

- 1 sh: sh scripts/case-study.sh docs/examples/case-study
  - => 9710 3: \[kworker/0:1\] 900 (examined process)

No child processes at scan time.

### Network

No network or Unix sockets at scan time.

### Open files and handles

Total descriptors or handles: 4. Recorded with a name: 4 (memfd: 1, pipe: 2, device: 1).

| No. | Type | Object | Notes |
|---|---|---|---|
| 0x3 | memfd | memfd:kworker | in memory only |

### Files mapped into memory

| File | Size | Code | Notes and description |
|---|---|---|---|
| memfd:kworker | 40 KiB | yes | in memory only; file that exists only in RAM; it is not present on disk |
| /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | 172 KiB | yes | the program that loads libraries at startup; normal in every process |
| /usr/lib/aarch64-linux-gnu/libc.so.6 | 1.6 MiB | yes | core system library; almost every program has it |
| /usr/lib/aarch64-linux-gnu/gconv/gconv-modules.cache | 28 KiB | no |  |
| /usr/lib/locale/C.utf8/LC\_CTYPE | 348 KiB | no |  |

#### SHA-256 hashes of files

| File | SHA-256 |
|---|---|
| memfd:kworker | none: file inaccessible: Operation not permitted (os error 1) |
| ld-linux-aarch64.so.1 | 312027017287ea3fe0b8ca1dd169cd78936938e3ea59e12f65b4843bd49ec529 |
| libc.so.6 | 1494cb5807f310eca95510e10c5fc6d7e16a63545e8180f270180dd0cf967633 |
| gconv-modules.cache | c4c52c0df6f3809f1b85927a85f322d102cffebb6b517b44b37048f6fd620c01 |
| LC\_CTYPE | e4b5576b19e40be5923b0eb864750d35944404bb0a92aa68d1a9b96110c52120 |

### Address space map

All 19 regions of the process from the lowest address. Adjacent mappings of the same file are merged into one row, long runs of ordinary mappings are collapsed, and large unused ranges are shown as gaps. Block height grows with size (logarithmic scale).

| Start | End | Size | Perms | Type | Contents | Notes |
|---|---|---|---|---|---|---|
| [0xaaaacd640000](#r-9710-aaaacd640000) | 0xaaaacd648000 | 32 KiB | r-x | FINDING (suspicious) | memfd:kworker | [&lt;&lt;&lt; MEMFD (40 pts)](#r-9710-aaaacd640000) |
| 0xaaaacd65f000 | 0xaaaacd661000 | 8 KiB | r-- rw- | data from file | memfd:kworker | mappings: 2 |
| 0xaaaad6383000 | 0xaaaad63a4000 | 132 KiB | rw- | heap | \[heap\] |  |
| 0xaaaad63a4000 | 0xffff8abb9000 | 85.3 TiB | - | gap | unused address range |  |
| 0xffff8abb9000 | 0xffff8ac10000 | 348 KiB | r-- | data from file | /usr/lib/locale/C.utf8/LC\_CTYPE |  |
| 0xffff8ac10000 | 0xffff8adb2000 | 1.6 MiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libc.so.6 | mappings: 4 |
| 0xffff8adb2000 | 0xffff8adbf000 | 52 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff8adc4000 | 0xffff8adeb000 | 156 KiB | r-x | code from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 |  |
| 0xffff8adee000 | 0xffff8adf5000 | 28 KiB | r-- | data from file | /usr/lib/aarch64-linux-gnu/gconv/gconv-modules.cache |  |
| 0xffff8adf5000 | 0xffff8adfc000 | 16 KiB | rw- | anonymous memory | anonymous memory | mappings: 2 |
| 0xffff8adfc000 | 0xffff8ae00000 | 16 KiB | r-- | kernel region | \[vvar\] |  |
| 0xffff8ae00000 | 0xffff8ae02000 | 8 KiB | r-x | kernel region | \[vdso\] |  |
| 0xffff8ae02000 | 0xffff8ae06000 | 16 KiB | r-- rw- | data from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | mappings: 2 |
| 0xffff8ae06000 | 0xffffd86e8000 | 1.2 GiB | - | gap | unused address range |  |
| 0xffffd86e8000 | 0xffffd8709000 | 132 KiB | rw- | stack | \[stack\] |  |

### What the findings mean in this process

#### MEMFD: code from a file that exists only in memory

Regions with this set of characteristics: 1; highest score: 40 pts.

Code is executed from a memfd file that is not present on disk.

- Benign explanation: JIT runtimes that use dual memory mapping, browser sandboxes, some graphics drivers.
- Malicious explanation: Fileless execution of a downloaded program.

Technical basis. MEMFD: Executable mapping of an object created by memfd\_create (a /memfd:&lt;name&gt; entry in /proc/&lt;pid&gt;/maps).

Related MITRE ATT&amp;CK techniques (indicative; a finding does not prove the technique was used): T1620 Reflective Code Loading.

### From memory to network

Regions with findings, the process and its network connections at scan time. The diagram shows that suspicious code and a connection coexist in one process; it does not prove that code from a given region opened the connection.

| Region in memory | Process | Network |
|---|---|---|
| 0xaaaacd640000 MEMFD (40 pts) | =&gt; 9710 3, root (uid 0) =&gt; | no network sockets at scan time |

### Regions with findings

| Address | Size | Perms | Severity | Pts | Entropy | Tags | Source |
|---|---|---|---|---|---|---|---|
| 0xaaaacd640000 | 32 KiB | r-x | suspicious | 40 | 6.33 | MEMFD | memfd:kworker |

<a id="r-9710-aaaacd640000"></a>

### Region 0xaaaacd640000 (suspicious, 40 pts)

In short: code from a file that exists only in memory. The explanation is above, in the section "What the findings mean in this process".

- MEMFD: executable mapping memfd:kworker

| Field | Value |
|---|---|
| Address range | 0xaaaacd640000 - 0xaaaacd648000 (32 KiB, 32 KiB read) |
| Type and source | mapping; memfd:kworker |
| Entropy | maximum 6.33, mean 5.16 (scale 0-8); zero pages: 0 |
| Content SHA-256 | b4d54b729c43dc95056d03f5f5d7ddc776425b0d898029d9b5318245a7bdf152 |
| Neighbour above | 0xaaaacd65f000 r-- memfd:kworker (gap 92 KiB) |

#### Region entropy profile

```text
0xaaaacd640000 ▄▅▇▇▆▇▆▄ 0xaaaacd648000
```

Segment entropy (0-8): lowest 2.9, highest 6.3; 8 segments of 4 KiB.

#### Image header read from memory

| Field | Value |
|---|---|
| Format | ELF 64-bit, AArch64 |
| Type | library or PIE program (DYN) |
| Entry point | 0x1c00 |
| Program / section headers | 9 / 29 |

#### Byte preview from 0xaaaacd640000

```text
0xaaaacd640000  7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  .ELF............
0xaaaacd640010  03 00 b7 00 01 00 00 00 00 1c 00 00 00 00 00 00  ................
0xaaaacd640020  40 00 00 00 00 00 00 00 10 04 01 00 00 00 00 00  @...............
0xaaaacd640030  00 00 00 00 40 00 38 00 09 00 40 00 1d 00 1c 00  ....@.8...@.....
0xaaaacd640040  06 00 00 00 04 00 00 00 40 00 00 00 00 00 00 00  ........@.......
0xaaaacd640050  40 00 00 00 00 00 00 00 40 00 00 00 00 00 00 00  @.......@.......
0xaaaacd640060  f8 01 00 00 00 00 00 00 f8 01 00 00 00 00 00 00  ................
0xaaaacd640070  08 00 00 00 00 00 00 00 03 00 00 00 04 00 00 00  ................
```

#### Text strings in the region

- /lib/ld-linux-aarch64.so.1
- \_\_cxa\_finalize
- \_\_printf\_chk
- program\_invocation\_name
- \_\_libc\_start\_main
- \_\_fprintf\_chk
- \_\_ctype\_get\_mb\_cur\_max
- \_\_freading
- fputc\_unlocked
- reallocarray
- fputs\_unlocked
- \_\_ctype\_b\_loc
- getopt\_long
- \_\_fpending
- program\_invocation\_short\_name
- ... and 25 more in the result file

#### How to verify this region

1. See what this memory region is in the process memory map
   `grep -n aaaacd640000 /proc/9710/maps`
   How to read the result: The output is one line: address range, permissions (e.g. r-xp, the letter x means executable code) and, at the end, a file path. Benign case: the line ends with the path of a library or program in a system directory such as /usr/lib. Be concerned if there is no path (memory not backed by a file), a memfd: entry, a (deleted) note, or a path in /tmp or /dev/shm together with the letter x in the permissions: in that case save the region to a file (next step).
2. Save the memory region content to a file (requires gdb, pauses the process briefly)
   `gdb -p 9710 -batch -ex "dump memory /tmp/region_aaaacd640000.bin 0xaaaacd640000 0xaaaacd648000"`
   How to read the result: Expected result: the command ends without an error and a file /tmp/region\_... appears, with a size equal to the size of the region. The messages "Operation not permitted" or "Cannot access memory" mean missing permissions (run as root) or that the region no longer exists: on their own they do not indicate a threat. The saved file is the input for the next steps and a piece of evidence, do not run it.
3. Check who started the process and with what command
   `ps -o pid,ppid,user,lstart,cmd -p 9710`
   How to read the result: Look at the columns PPID (parent process), USER, STARTED (start time) and CMD (command). Benign case: the user and the command fit the role of this server, and PPID is 1 (systemd) or a known service manager. Be concerned if the command was started from /tmp or /dev/shm, if a shell (sh, bash) was started by a web server or a database, or if the start time matches the suspected incident: in that case check the parent process with the same command, using its PPID.
4. Find the memfd file descriptor (a file that exists only in memory) and copy the whole file, replacing NUMBER with the descriptor number from the first command
   `ls -l /proc/9710/fd ¦ grep memfd ; cp /proc/9710/fd/NUMBER /tmp/memfd_9710.bin`
   How to read the result: The first command prints lines like "5 -&gt; /memfd:name (deleted)": the number before the arrow is the descriptor number, and the (deleted) note is normal here. Benign case: the name points to a known use, e.g. graphics or sound buffers in programs with a graphical interface. Be concerned about an empty or random name in a server process: in that case check the copied file with the file command, and if it prints ELF (a program), this is consistent with running code without writing it to disk, so keep the file and hand it over for analysis.

<a id="ch-7"></a>

## 7. Process 9736: telemetryd

| Field | Value |
|---|---|
| System | linux/aarch64 |
| Program file | /usr/local/bin/telemetryd |
| Regions | 18 total, 0 not read, 10.1 MiB scanned |
| Thread stacks | 2 threads, 2 waiting in a kernel call: 1 stacks unwound to the bottom, 0 only searched (no return address into code without a file), 1 with a return address into memory without a file, 0 abandoned |
| Command line | `/usr/local/bin/telemetryd` |
| User | root (uid 0) |
| Started | 2026-12-15T19:04:29Z |
| Parent process | 1 (sh) |
| Working directory | /src |
| Threads | 2 |
| Program file: metadata | 69 KiB, modified 2026-12-15T19:04:29Z, owner root (uid 0), mode 0755 |
| Program file: SHA-256 | 6f5aa6ca46da158f41c19df5ac8ebc1c8507991de4064a0d416a4b9afe0c5497 |
| effective capabilities (CapEff) | 00000000800c05fb |
| seccomp | filter |
| no\_new\_privs | 0 |

### Assessment

| Field | Value |
|---|---|
| Verification priority | P1: verify first |
| Rationale | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). The process runs with high privileges, so compromising it would mean control of the host. |
| First step | Secure a full memory dump of process 9736 before making any change on the host, then follow the steps in "How to verify this region" for the highest-scoring regions. |

### What this program is

The tool's knowledge base does not describe a program with this name. This does not mean it is suspicious: establish what it is from the file path, the command line and the SHA-256 hash (which can be looked up in databases of known files).

#### What the process attributes mean

- effective capabilities (CapEff) = 00000000800c05fb: 0000000000000000 means no additional privileges; all hexadecimal ones (e.g. 000001ffffffffff) means full administrator privileges
- seccomp = filter: "filter" means the program runs in a sandbox, which limits the impact of a possible compromise
- no\_new\_privs = 0: 1 means the program and its descendants cannot gain higher privileges

### Process tree

- 1 sh: sh scripts/case-study.sh docs/examples/case-study
  - => 9736 telemetryd: /usr/local/bin/telemetryd (examined process)

No child processes at scan time.

### Network

No network or Unix sockets at scan time.

### Open files and handles

Total descriptors or handles: 3. Recorded with a name: 3 (pipe: 2, device: 1).

### Files mapped into memory

| File | Size | Code | Notes and description |
|---|---|---|---|
| /usr/local/bin/telemetryd | 12 KiB | yes | program file |
| /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | 172 KiB | yes | the program that loads libraries at startup; normal in every process |
| /usr/lib/aarch64-linux-gnu/libc.so.6 | 1.6 MiB | yes | core system library; almost every program has it |

#### SHA-256 hashes of files

| File | SHA-256 |
|---|---|
| telemetryd | 6f5aa6ca46da158f41c19df5ac8ebc1c8507991de4064a0d416a4b9afe0c5497 |
| ld-linux-aarch64.so.1 | 312027017287ea3fe0b8ca1dd169cd78936938e3ea59e12f65b4843bd49ec529 |
| libc.so.6 | 1494cb5807f310eca95510e10c5fc6d7e16a63545e8180f270180dd0cf967633 |

### Address space map

All 18 regions of the process from the lowest address. Adjacent mappings of the same file are merged into one row, long runs of ordinary mappings are collapsed, and large unused ranges are shown as gaps. Block height grows with size (logarithmic scale).

| Start | End | Size | Perms | Type | Contents | Notes |
|---|---|---|---|---|---|---|
| 0xaaaab9860000 | 0xaaaab9881000 | 12 KiB | r-x r-- rw- | code from file | /usr/local/bin/telemetryd | mappings: 3 |
| 0xaaaab9881000 | 0xaaaaeec63000 | 851.9 MiB | - | gap | unused address range |  |
| 0xaaaaeec63000 | 0xaaaaeec84000 | 132 KiB | rw- | heap | \[heap\] |  |
| 0xaaaaeec84000 | 0xffff831b0000 | 85.3 TiB | - | gap | unused address range |  |
| 0xffff831b0000 | 0xffff839c0000 | 8.1 MiB | --- rw- | anonymous memory | anonymous memory | mappings: 2 |
| 0xffff839c0000 | 0xffff83b62000 | 1.6 MiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libc.so.6 | mappings: 4 |
| 0xffff83b62000 | 0xffff83b6f000 | 52 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffff83b7b000 | 0xffff83ba2000 | 156 KiB | r-x | code from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 |  |
| [0xffff83bb0000](#r-9736-ffff83bb0000) | 0xffff83bb3000 | 12 KiB | rw- | FINDING (suspicious) | anonymous memory | [&lt;&lt;&lt; THR-PRIV (40 pts)](#r-9736-ffff83bb0000) |
| 0xffff83bb3000 | 0xffff83bb7000 | 16 KiB | r-- | kernel region | \[vvar\] |  |
| 0xffff83bb7000 | 0xffff83bb9000 | 8 KiB | r-x | kernel region | \[vdso\] |  |
| 0xffff83bb9000 | 0xffff83bbd000 | 16 KiB | r-- rw- | data from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | mappings: 2 |
| 0xffff83bbd000 | 0xffffd9e0e000 | 1.3 GiB | - | gap | unused address range |  |
| 0xffffd9e0e000 | 0xffffd9e2f000 | 132 KiB | rw- | stack | \[stack\] |  |

### What the findings mean in this process

#### THR-PRIV: thread running from memory not backed by a file

Regions with this set of characteristics: 1; highest score: 40 pts.

This region combines several characteristics at once; each is described separately. The more characteristics in one region, the less likely a benign explanation.

- THR-PRIV (thread running from memory not backed by a file): A thread of the process is located in memory that does not come from any file. On Windows this means the thread started running there; on Linux, that it called the kernel from that location. Just-in-time (JIT) runtimes have memory not backed by a file, but their threads start in library code. A thread located in memory not backed by a file points to code that runs on its own, which is typical of injected code.

Technical basis. THR-PRIV: The instruction address from /proc/&lt;pid&gt;/task/&lt;tid&gt;/syscall points to a memory region not backed by a file. Only threads waiting in a system call are assessed. In addition the stack of every such thread is searched from the stack pointer upwards: a word pointing into executable memory not backed by a file, right after a call instruction, is a return address into such code (code without a file called the function the thread waits in). The stack is not unwound frame by frame, and a return address into non-executable memory is not recognised.

Related MITRE ATT&amp;CK techniques (indicative; a finding does not prove the technique was used): T1055 Process Injection.

### From memory to network

Regions with findings, the process and its network connections at scan time. The diagram shows that suspicious code and a connection coexist in one process; it does not prove that code from a given region opened the connection.

| Region in memory | Process | Network |
|---|---|---|
| 0xffff83bb0000 THR-PRIV (40 pts) | =&gt; 9736 telemetryd, root (uid 0) =&gt; | no network sockets at scan time |

### Regions with findings

| Address | Size | Perms | Severity | Pts | Entropy | Tags | Source |
|---|---|---|---|---|---|---|---|
| 0xffff83bb0000 | 12 KiB | rw- | suspicious | 40 | 7.96 | THR-PRIV | no file |

<a id="r-9736-ffff83bb0000"></a>

### Region 0xffff83bb0000 (suspicious, 40 pts)

In short: thread running from memory not backed by a file. The explanation is above, in the section "What the findings mean in this process".

- THR-PRIV: thread 9737 waits in the kernel and its call stack returns to memory not backed by a file that is not executable (this is what code hidden while sleeping looks like)

| Field | Value |
|---|---|
| Address range | 0xffff83bb0000 - 0xffff83bb3000 (12 KiB, 12 KiB read) |
| Type and source | private memory; not backed by a file |
| Entropy | maximum 7.96, mean 3.53 (scale 0-8); zero pages: 0 |
| Content SHA-256 | 310aa8ce4dcca7a351861fabb558ef21021dfca4d778becb0a4bfdb613edffff |
| Neighbour below | 0xffff83b7b000 r-x /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 (gap 56 KiB) |
| Neighbour above | 0xffff83bb3000 r-- \[vvar\] (adjacent) |

#### Region entropy profile

```text
0xffff83bb0000 █▃▂ 0xffff83bb3000
```

Segment entropy (0-8): lowest 0.6, highest 8.0; 3 segments of 4 KiB.

#### Byte preview from 0xffff83bb0210

```text
0xffff83bb0210  b4 a8 ca 99 b2 c2 37 2a cb 08 cf 61 c9 c3 80 5e  ......7*...a...^
0xffff83bb0220  6e 03 28 da 4c d7 6a 19 ed d2 d3 99 4c 79 8b 00  n.(.L.j.....Ly..
0xffff83bb0230  22 56 9a d4 18 d1 fe e4 d9 cd 45 a3 91 c6 01 ff  "V........E.....
0xffff83bb0240  c9 2a d9 15 01 43 2f ee 15 02 87 61 7c 13 62 9e  .*...C/....a|.b.
0xffff83bb0250  69 fc 72 81 cd 71 65 a6 3e ab 49 cf 71 4b ce 3a  i.r..qe.>.I.qK.:
0xffff83bb0260  75 a7 4f 76 ea 7e 64 ff 81 eb 61 fd fe c3 9b 67  u.Ov.~d...a....g
0xffff83bb0270  bf 0d e9 8c 7e 4e 32 bd f9 7c 8c 6a c7 5b a4 3c  ....~N2..|.j.[.<
0xffff83bb0280  02 f4 b2 ed 72 16 ec f3 01 4d f0 00 10 8b 67 cf  ....r....M....g.
```

#### Text strings in the region

- tls/aarch64/atomics/tls/atomics/
- /lib/aarch64-linux-gnu/libc.so.6
- /lib/aarch64-linux-gnu

#### How to verify this region

1. See what this memory region is in the process memory map
   `grep -n ffff83bb0000 /proc/9736/maps`
   How to read the result: The output is one line: address range, permissions (e.g. r-xp, the letter x means executable code) and, at the end, a file path. Benign case: the line ends with the path of a library or program in a system directory such as /usr/lib. Be concerned if there is no path (memory not backed by a file), a memfd: entry, a (deleted) note, or a path in /tmp or /dev/shm together with the letter x in the permissions: in that case save the region to a file (next step).
2. Save the memory region content to a file (requires gdb, pauses the process briefly)
   `gdb -p 9736 -batch -ex "dump memory /tmp/region_ffff83bb0000.bin 0xffff83bb0000 0xffff83bb3000"`
   How to read the result: Expected result: the command ends without an error and a file /tmp/region\_... appears, with a size equal to the size of the region. The messages "Operation not permitted" or "Cannot access memory" mean missing permissions (run as root) or that the region no longer exists: on their own they do not indicate a threat. The saved file is the input for the next steps and a piece of evidence, do not run it.
3. Check who started the process and with what command
   `ps -o pid,ppid,user,lstart,cmd -p 9736`
   How to read the result: Look at the columns PPID (parent process), USER, STARTED (start time) and CMD (command). Benign case: the user and the command fit the role of this server, and PPID is 1 (systemd) or a known service manager. Be concerned if the command was started from /tmp or /dev/shm, if a shell (sh, bash) was started by a web server or a database, or if the start time matches the suspected incident: in that case check the parent process with the same command, using its PPID.
4. See what the threads of the process are doing (call stack of all threads, pauses the process briefly)
   `gdb -p 9736 -batch -ex "thread apply all bt"`
   How to read the result: For each thread a list of frames is printed, in the form "\#0 0x... in function () from /path/of/library". Benign case: the frames have a function name and a library path. Be concerned about frames with only an address and "?? ()" without a library, especially at the bottom of the list (the start of the thread), if the address lies within the range of the region from the finding, because this suggests a thread running code from memory not backed by a file ("??" alone can also result from missing symbols): in that case save that region to a file.

<a id="ch-8"></a>

## 8. Process 9721: sleep

| Field | Value |
|---|---|
| System | linux/aarch64 |
| Program file | /usr/bin/sleep |
| Regions | 21 total, 0 not read, 2.1 MiB scanned |
| Thread stacks | 1 threads, 1 waiting in a kernel call: 1 stacks unwound to the bottom, 0 only searched (no return address into code without a file), 0 with a return address into memory without a file, 0 abandoned |
| Command line | `sleep 900` |
| User | root (uid 0) |
| Started | 2026-12-15T19:04:29Z |
| Parent process | 1 (sh) |
| Working directory | /src |
| Threads | 1 |
| Program file: metadata | 66 KiB, modified 2022-09-20T15:27:27Z, owner root (uid 0), mode 0755 |
| Program file: SHA-256 | 17a623f303e2489770e64a9eab9420c66e576ec5ad215ea7c46ec392a2212f49 |
| effective capabilities (CapEff) | 00000000800c05fb |
| seccomp | filter |
| no\_new\_privs | 0 |
| env LD\_PRELOAD | /tmp/libnss\_cache.so |

### Assessment

| Field | Value |
|---|---|
| Verification priority | P1: verify first |
| Rationale | The variable LD\_PRELOAD forces a library from a temporary directory (/tmp/libnss\_cache.so) into this program, and its code is mapped as executable. System programs do not load code from such directories. The process runs with high privileges, so compromising it would mean control of the host. |
| First step | Secure a full memory dump of process 9721 before making any change on the host, then follow the steps in "How to verify this region" for the highest-scoring regions. |

### What this program is

The tool's knowledge base does not describe a program with this name. This does not mean it is suspicious: establish what it is from the file path, the command line and the SHA-256 hash (which can be looked up in databases of known files).

#### What the process attributes mean

- effective capabilities (CapEff) = 00000000800c05fb: 0000000000000000 means no additional privileges; all hexadecimal ones (e.g. 000001ffffffffff) means full administrator privileges
- seccomp = filter: "filter" means the program runs in a sandbox, which limits the impact of a possible compromise
- no\_new\_privs = 0: 1 means the program and its descendants cannot gain higher privileges
- env LD\_PRELOAD = /tmp/libnss\_cache.so: an additional library was injected into the program at startup; check what this file is

### Process tree

- 1 sh: sh scripts/case-study.sh docs/examples/case-study
  - => 9721 sleep: sleep 900 (examined process)

No child processes at scan time.

### Network

No network or Unix sockets at scan time.

### Open files and handles

Total descriptors or handles: 3. Recorded with a name: 3 (pipe: 2, device: 1).

### Files mapped into memory

| File | Size | Code | Notes and description |
|---|---|---|---|
| /tmp/libnss\_cache.so | 132 KiB | yes | temporary directory; library for resolving user and host names |
| /usr/bin/sleep | 40 KiB | yes | program file |
| /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | 172 KiB | yes | the program that loads libraries at startup; normal in every process |
| /usr/lib/aarch64-linux-gnu/libc.so.6 | 1.6 MiB | yes | core system library; almost every program has it |

#### SHA-256 hashes of files

| File | SHA-256 |
|---|---|
| libnss\_cache.so | 99e2fedb0d4c3dee404f339a40c51e0a081f2f91560a8e08a0914de6aadfe383 |
| sleep | 17a623f303e2489770e64a9eab9420c66e576ec5ad215ea7c46ec392a2212f49 |
| ld-linux-aarch64.so.1 | 312027017287ea3fe0b8ca1dd169cd78936938e3ea59e12f65b4843bd49ec529 |
| libc.so.6 | 1494cb5807f310eca95510e10c5fc6d7e16a63545e8180f270180dd0cf967633 |

### Address space map

All 21 regions of the process from the lowest address. Adjacent mappings of the same file are merged into one row, long runs of ordinary mappings are collapsed, and large unused ranges are shown as gaps. Block height grows with size (logarithmic scale).

| Start | End | Size | Perms | Type | Contents | Notes |
|---|---|---|---|---|---|---|
| 0xaaaac47e0000 | 0xaaaac4801000 | 40 KiB | r-x r-- rw- | code from file | /usr/bin/sleep | mappings: 3 |
| 0xaaaacc34a000 | 0xaaaacc36b000 | 132 KiB | rw- | heap | \[heap\] |  |
| 0xaaaacc36b000 | 0xffff88ba0000 | 85.3 TiB | - | gap | unused address range |  |
| 0xffff88ba0000 | 0xffff88d42000 | 1.6 MiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libc.so.6 | mappings: 4 |
| 0xffff88d42000 | 0xffff88d4f000 | 52 KiB | rw- | anonymous memory | anonymous memory |  |
| [0xffff88d50000](#r-9721-ffff88d50000) | 0xffff88d51000 | 4 KiB | r-x | FINDING (suspicious) | /tmp/libnss\_cache.so | [&lt;&lt;&lt; X-TMP (30 pts)](#r-9721-ffff88d50000) |
| 0xffff88d51000 | 0xffff88d71000 | 128 KiB | --- r-- rw- | data from file | /tmp/libnss\_cache.so | mappings: 3 |
| 0xffff88d77000 | 0xffff88d9e000 | 156 KiB | r-x | code from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 |  |
| 0xffff88da8000 | 0xffff88daf000 | 16 KiB | rw- | anonymous memory | anonymous memory | mappings: 2 |
| 0xffff88daf000 | 0xffff88db3000 | 16 KiB | r-- | kernel region | \[vvar\] |  |
| 0xffff88db3000 | 0xffff88db5000 | 8 KiB | r-x | kernel region | \[vdso\] |  |
| 0xffff88db5000 | 0xffff88db9000 | 16 KiB | r-- rw- | data from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | mappings: 2 |
| 0xffff88db9000 | 0xffffda30f000 | 1.3 GiB | - | gap | unused address range |  |
| 0xffffda30f000 | 0xffffda330000 | 132 KiB | rw- | stack | \[stack\] |  |

### What the findings mean in this process

#### X-TMP: code from a temporary directory

Regions with this set of characteristics: 1; highest score: 30 pts.

The program loaded an executable file from a world-writable directory.

- Benign explanation: Programs that unpack their own libraries to /tmp: Java applications with native libraries, programs packaged with PyInstaller, AppImage images.
- Malicious explanation: A tool downloaded by an attacker and run from /tmp or /dev/shm.

Technical basis. X-TMP: Executable mapping of an existing file from /tmp, /var/tmp, /dev/shm, /run/shm, /run/user, /var/lock, /run/lock or /dev/mqueue.

### From memory to network

Regions with findings, the process and its network connections at scan time. The diagram shows that suspicious code and a connection coexist in one process; it does not prove that code from a given region opened the connection.

| Region in memory | Process | Network |
|---|---|---|
| 0xffff88d50000 X-TMP (30 pts) | =&gt; 9721 sleep, root (uid 0) =&gt; | no network sockets at scan time |

### Regions with findings

| Address | Size | Perms | Severity | Pts | Entropy | Tags | Source |
|---|---|---|---|---|---|---|---|
| 0xffff88d50000 | 4 KiB | r-x | suspicious | 30 | 1.94 | X-TMP | /tmp/libnss\_cache.so |

<a id="r-9721-ffff88d50000"></a>

### Region 0xffff88d50000 (suspicious, 30 pts)

In short: code from a temporary directory. The explanation is above, in the section "What the findings mean in this process".

- X-TMP: executable mapping of a file from a world-writable directory (/tmp/libnss\_cache.so)

| Field | Value |
|---|---|
| Address range | 0xffff88d50000 - 0xffff88d51000 (4 KiB, 4 KiB read) |
| Type and source | mapping; /tmp/libnss\_cache.so |
| Entropy | maximum 1.94, mean 1.94 (scale 0-8); zero pages: 0 |
| Content SHA-256 | a5a97bd1add792c15aeb0a6bf42349453d765dda19ec9c74080e912714d60d02 |
| Neighbour below | 0xffff88d42000 rw- anonymous memory (gap 4 KiB) |
| Neighbour above | 0xffff88d51000 --- /tmp/libnss\_cache.so (adjacent) |

#### Region entropy profile

```text
0xffff88d50000 ▃ 0xffff88d51000
```

Segment entropy (0-8): lowest 1.9, highest 1.9; 1 segments of 4 KiB.

#### Image header read from memory

| Field | Value |
|---|---|
| Format | ELF 64-bit, AArch64 |
| Type | library or PIE program (DYN) |
| Entry point | 0x0 |
| Program / section headers | 7 / 26 |

#### Byte preview from 0xffff88d50000

```text
0xffff88d50000  7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  .ELF............
0xffff88d50010  03 00 b7 00 01 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff88d50020  40 00 00 00 00 00 00 00 48 01 01 00 00 00 00 00  @.......H.......
0xffff88d50030  00 00 00 00 40 00 38 00 07 00 40 00 1a 00 19 00  ....@.8...@.....
0xffff88d50040  01 00 00 00 05 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff88d50050  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
0xffff88d50060  20 07 00 00 00 00 00 00 20 07 00 00 00 00 00 00   ....... .......
0xffff88d50070  00 00 01 00 00 00 00 00 01 00 00 00 06 00 00 00  ................
```

#### Text strings in the region

- \_\_gmon\_start\_\_
- \_ITM\_deregisterTMCloneTable
- \_ITM\_registerTMCloneTable
- \_\_cxa\_finalize
- \_\_libutil\_version\_placeholder
- libutil.so.1
- GLIBC\_2.17

#### How to verify this region

1. See what this memory region is in the process memory map
   `grep -n ffff88d50000 /proc/9721/maps`
   How to read the result: The output is one line: address range, permissions (e.g. r-xp, the letter x means executable code) and, at the end, a file path. Benign case: the line ends with the path of a library or program in a system directory such as /usr/lib. Be concerned if there is no path (memory not backed by a file), a memfd: entry, a (deleted) note, or a path in /tmp or /dev/shm together with the letter x in the permissions: in that case save the region to a file (next step).
2. Save the memory region content to a file (requires gdb, pauses the process briefly)
   `gdb -p 9721 -batch -ex "dump memory /tmp/region_ffff88d50000.bin 0xffff88d50000 0xffff88d51000"`
   How to read the result: Expected result: the command ends without an error and a file /tmp/region\_... appears, with a size equal to the size of the region. The messages "Operation not permitted" or "Cannot access memory" mean missing permissions (run as root) or that the region no longer exists: on their own they do not indicate a threat. The saved file is the input for the next steps and a piece of evidence, do not run it.
3. Check who started the process and with what command
   `ps -o pid,ppid,user,lstart,cmd -p 9721`
   How to read the result: Look at the columns PPID (parent process), USER, STARTED (start time) and CMD (command). Benign case: the user and the command fit the role of this server, and PPID is 1 (systemd) or a known service manager. Be concerned if the command was started from /tmp or /dev/shm, if a shell (sh, bash) was started by a web server or a database, or if the start time matches the suspected incident: in that case check the parent process with the same command, using its PPID.
4. Check the file owner, date and hash, replacing FILE with the file path from the memory region table
   `ls -l --time-style=full-iso FILE ; sha256sum FILE`
   How to read the result: Look at the owner (third column), the modification date and the hash (64 hexadecimal characters). Benign case: the file belongs to a user who knowingly runs the program and the date fits its start, since some programs (e.g. Java, Python) unpack their libraries into /tmp. Be concerned if the owner is a service account (e.g. www-data), the date matches the suspected incident, or the hash is flagged as malicious in a file reputation database: in that case copy the file as evidence before it disappears.

<a id="ch-9"></a>

## 9. Process 9712: .cache-update

| Field | Value |
|---|---|
| System | linux/aarch64 |
| Program file | /var/tmp/.cache-update (deleted from disk) |
| Regions | 17 total, 0 not read, 2.1 MiB scanned |
| Thread stacks | 1 threads, 1 waiting in a kernel call: 1 stacks unwound to the bottom, 0 only searched (no return address into code without a file), 0 with a return address into memory without a file, 0 abandoned |
| Command line | `/var/tmp/.cache-update 900` |
| User | root (uid 0) |
| Started | 2026-12-15T19:04:28Z |
| Parent process | 1 (sh) |
| Working directory | /src |
| Threads | 1 |
| Program file: metadata | 66 KiB, modified 2026-12-15T19:04:29Z, owner root (uid 0), mode 0755 |
| Program file: SHA-256 | 17a623f303e2489770e64a9eab9420c66e576ec5ad215ea7c46ec392a2212f49 |
| effective capabilities (CapEff) | 00000000800c05fb |
| seccomp | filter |
| no\_new\_privs | 0 |

### Assessment

| Field | Value |
|---|---|
| Verification priority | P2: verify second |
| Rationale | Findings of severity "suspicious" in a program started from outside system directories. The process runs with high privileges, so compromising it would mean control of the host. |
| First step | Confirm the identity of the program (path, SHA-256 hash, signature) and compare the number and sizes of regions with another process of the same program; if they differ, proceed as for P1 (process 9712). |

### What this program is

The tool's knowledge base does not describe a program with this name. This does not mean it is suspicious: establish what it is from the file path, the command line and the SHA-256 hash (which can be looked up in databases of known files).

#### What the process attributes mean

- effective capabilities (CapEff) = 00000000800c05fb: 0000000000000000 means no additional privileges; all hexadecimal ones (e.g. 000001ffffffffff) means full administrator privileges
- seccomp = filter: "filter" means the program runs in a sandbox, which limits the impact of a possible compromise
- no\_new\_privs = 0: 1 means the program and its descendants cannot gain higher privileges

### Process tree

- 1 sh: sh scripts/case-study.sh docs/examples/case-study
  - => 9712 .cache-update: /var/tmp/.cache-update 900 (examined process)

No child processes at scan time.

### Network

No network or Unix sockets at scan time.

### Open files and handles

Total descriptors or handles: 3. Recorded with a name: 3 (pipe: 2, device: 1).

### Files mapped into memory

| File | Size | Code | Notes and description |
|---|---|---|---|
| /var/tmp/.cache-update | 40 KiB | yes | program file, deleted from disk, temporary directory |
| /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | 172 KiB | yes | the program that loads libraries at startup; normal in every process |
| /usr/lib/aarch64-linux-gnu/libc.so.6 | 1.6 MiB | yes | core system library; almost every program has it |

#### SHA-256 hashes of files

| File | SHA-256 |
|---|---|
| .cache-update | 17a623f303e2489770e64a9eab9420c66e576ec5ad215ea7c46ec392a2212f49 |
| ld-linux-aarch64.so.1 | 312027017287ea3fe0b8ca1dd169cd78936938e3ea59e12f65b4843bd49ec529 |
| libc.so.6 | 1494cb5807f310eca95510e10c5fc6d7e16a63545e8180f270180dd0cf967633 |

### Address space map

All 17 regions of the process from the lowest address. Adjacent mappings of the same file are merged into one row, long runs of ordinary mappings are collapsed, and large unused ranges are shown as gaps. Block height grows with size (logarithmic scale).

| Start | End | Size | Perms | Type | Contents | Notes |
|---|---|---|---|---|---|---|
| [0xaaaac5070000](#r-9712-aaaac5070000) | 0xaaaac5078000 | 32 KiB | r-x | FINDING (suspicious) | /var/tmp/.cache-update | [&lt;&lt;&lt; DEL-EXEC (30 pts)](#r-9712-aaaac5070000) |
| 0xaaaac508f000 | 0xaaaac5091000 | 8 KiB | r-- rw- | data from file | /var/tmp/.cache-update | mappings: 2 |
| 0xaaaac5091000 | 0xaaaaeee4d000 | 669.7 MiB | - | gap | unused address range |  |
| 0xaaaaeee4d000 | 0xaaaaeee6e000 | 132 KiB | rw- | heap | \[heap\] |  |
| 0xaaaaeee6e000 | 0xffffbee90000 | 85.3 TiB | - | gap | unused address range |  |
| 0xffffbee90000 | 0xffffbf032000 | 1.6 MiB | r-x --- r-- rw- | code from file | /usr/lib/aarch64-linux-gnu/libc.so.6 | mappings: 4 |
| 0xffffbf032000 | 0xffffbf03f000 | 52 KiB | rw- | anonymous memory | anonymous memory |  |
| 0xffffbf04e000 | 0xffffbf075000 | 156 KiB | r-x | code from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 |  |
| 0xffffbf07f000 | 0xffffbf086000 | 16 KiB | rw- | anonymous memory | anonymous memory | mappings: 2 |
| 0xffffbf086000 | 0xffffbf08a000 | 16 KiB | r-- | kernel region | \[vvar\] |  |
| 0xffffbf08a000 | 0xffffbf08c000 | 8 KiB | r-x | kernel region | \[vdso\] |  |
| 0xffffbf08c000 | 0xffffbf090000 | 16 KiB | r-- rw- | data from file | /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 | mappings: 2 |
| 0xffffbf090000 | 0xffffd6bd9000 | 379.3 MiB | - | gap | unused address range |  |
| 0xffffd6bd9000 | 0xffffd6bfa000 | 132 KiB | rw- | stack | \[stack\] |  |

### What the findings mean in this process

#### DEL-EXEC: code from a file deleted from disk

Regions with this set of characteristics: 1; highest score: 30 pts.

A library or program is still running although its file is no longer on disk.

- Benign explanation: Package update: an old version of a library has been replaced by a new one and the program has not been restarted yet. In that case the path usually points to a system directory.
- Malicious explanation: A program launched and deleted immediately to hinder analysis. In that case the path often points to a temporary or home directory.

Technical basis. DEL-EXEC: Executable mapping of a file marked (deleted) in /proc/&lt;pid&gt;/maps: the directory entry has been removed, the inode remains in use.

Related MITRE ATT&amp;CK techniques (indicative; a finding does not prove the technique was used): T1070.004 Indicator Removal: File Deletion.

### From memory to network

Regions with findings, the process and its network connections at scan time. The diagram shows that suspicious code and a connection coexist in one process; it does not prove that code from a given region opened the connection.

| Region in memory | Process | Network |
|---|---|---|
| 0xaaaac5070000 DEL-EXEC (30 pts) | =&gt; 9712 .cache-update, root (uid 0) =&gt; | no network sockets at scan time |

### Regions with findings

| Address | Size | Perms | Severity | Pts | Entropy | Tags | Source |
|---|---|---|---|---|---|---|---|
| 0xaaaac5070000 | 32 KiB | r-x | suspicious | 30 | 6.33 | DEL-EXEC | /var/tmp/.cache-update |

<a id="r-9712-aaaac5070000"></a>

### Region 0xaaaac5070000 (suspicious, 30 pts)

In short: code from a file deleted from disk. The explanation is above, in the section "What the findings mean in this process".

- DEL-EXEC: executable mapping of deleted file /var/tmp/.cache-update

| Field | Value |
|---|---|
| Address range | 0xaaaac5070000 - 0xaaaac5078000 (32 KiB, 32 KiB read) |
| Type and source | mapping; /var/tmp/.cache-update (deleted from disk) |
| Entropy | maximum 6.33, mean 5.16 (scale 0-8); zero pages: 0 |
| Content SHA-256 | b4d54b729c43dc95056d03f5f5d7ddc776425b0d898029d9b5318245a7bdf152 |
| Neighbour above | 0xaaaac508f000 r-- /var/tmp/.cache-update (gap 92 KiB) |

#### Region entropy profile

```text
0xaaaac5070000 ▄▅▇▇▆▇▆▄ 0xaaaac5078000
```

Segment entropy (0-8): lowest 2.9, highest 6.3; 8 segments of 4 KiB.

#### Image header read from memory

| Field | Value |
|---|---|
| Format | ELF 64-bit, AArch64 |
| Type | library or PIE program (DYN) |
| Entry point | 0x1c00 |
| Program / section headers | 9 / 29 |

#### Byte preview from 0xaaaac5070000

```text
0xaaaac5070000  7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  .ELF............
0xaaaac5070010  03 00 b7 00 01 00 00 00 00 1c 00 00 00 00 00 00  ................
0xaaaac5070020  40 00 00 00 00 00 00 00 10 04 01 00 00 00 00 00  @...............
0xaaaac5070030  00 00 00 00 40 00 38 00 09 00 40 00 1d 00 1c 00  ....@.8...@.....
0xaaaac5070040  06 00 00 00 04 00 00 00 40 00 00 00 00 00 00 00  ........@.......
0xaaaac5070050  40 00 00 00 00 00 00 00 40 00 00 00 00 00 00 00  @.......@.......
0xaaaac5070060  f8 01 00 00 00 00 00 00 f8 01 00 00 00 00 00 00  ................
0xaaaac5070070  08 00 00 00 00 00 00 00 03 00 00 00 04 00 00 00  ................
```

#### Text strings in the region

- /lib/ld-linux-aarch64.so.1
- \_\_cxa\_finalize
- \_\_printf\_chk
- program\_invocation\_name
- \_\_libc\_start\_main
- \_\_fprintf\_chk
- \_\_ctype\_get\_mb\_cur\_max
- \_\_freading
- fputc\_unlocked
- reallocarray
- fputs\_unlocked
- \_\_ctype\_b\_loc
- getopt\_long
- \_\_fpending
- program\_invocation\_short\_name
- ... and 25 more in the result file

#### How to verify this region

1. See what this memory region is in the process memory map
   `grep -n aaaac5070000 /proc/9712/maps`
   How to read the result: The output is one line: address range, permissions (e.g. r-xp, the letter x means executable code) and, at the end, a file path. Benign case: the line ends with the path of a library or program in a system directory such as /usr/lib. Be concerned if there is no path (memory not backed by a file), a memfd: entry, a (deleted) note, or a path in /tmp or /dev/shm together with the letter x in the permissions: in that case save the region to a file (next step).
2. Save the memory region content to a file (requires gdb, pauses the process briefly)
   `gdb -p 9712 -batch -ex "dump memory /tmp/region_aaaac5070000.bin 0xaaaac5070000 0xaaaac5078000"`
   How to read the result: Expected result: the command ends without an error and a file /tmp/region\_... appears, with a size equal to the size of the region. The messages "Operation not permitted" or "Cannot access memory" mean missing permissions (run as root) or that the region no longer exists: on their own they do not indicate a threat. The saved file is the input for the next steps and a piece of evidence, do not run it.
3. Check who started the process and with what command
   `ps -o pid,ppid,user,lstart,cmd -p 9712`
   How to read the result: Look at the columns PPID (parent process), USER, STARTED (start time) and CMD (command). Benign case: the user and the command fit the role of this server, and PPID is 1 (systemd) or a known service manager. Be concerned if the command was started from /tmp or /dev/shm, if a shell (sh, bash) was started by a web server or a database, or if the start time matches the suspected incident: in that case check the parent process with the same command, using its PPID.
4. Recover the deleted program file while the process is still running (for a library, copy the matching entry from the map\_files directory of this process in /proc instead)
   `cp /proc/9712/exe /tmp/exe_9712.bin`
   How to read the result: Expected result: the copy is created without an error; once the process ends, recovery is no longer possible. Benign case: the program or library comes from a system directory and was updated recently, so the process is simply still running the old version. Be concerned about a file that was located in /tmp, /dev/shm or a home directory and is unrelated to an update, because this is consistent with a program deleting itself after start: in that case compute the hash of the copy (sha256sum) and keep it as evidence.

<a id="ch-10"></a>

## 10. What this report does not cover

- 200 regions with findings below severity "suspicious" were omitted; they are in the result file.
- The byte preview in the report is the first 128 bytes of a finding; the full 256 bytes are in the result file (JSON). The tool does not take a full dump of the region.
- System context is the state at scan time: connections closed earlier, child processes that have exited and deleted files are not visible. The report does not cover history (logs, audit trail).
- The scan covers process memory at scan time; it does not cover the kernel, the contents of files on disk or the contents of network traffic.
- The result file contains SHA-256 hashes of 27 files (programs of all processes and files mapped in processes with findings); the report shows only some. The report does not check hashes against external databases.
- The THR-PRIV finding relies on the thread start address (Windows) or on the place where waiting threads call the kernel (Linux); a thread that was computing at scan time is not assessed on Linux. IMG-MOD states how many bytes of code differ from the file on disk and where the first one is; the preview shows the bytes from memory, without the file contents to compare against.
- No LLM interpretation (report built from deterministic data only).

<a id="ch-11"></a>

## 11. Glossary

| Term | Meaning |
|---|---|
| process | a running program together with its memory; it has a PID number |
| PID | a number the system assigns to a process; after the process ends, the number may be reused |
| memory region | a contiguous piece of process memory with uniform permissions, for example the code of one library or the stack |
| permissions r, w, x | r: may be read, w: may be written, x: may be run as code; the notation rwx means all three at once |
| anonymous (private) memory | memory that does not come from a file; the program received it empty from the system and filled it itself |
| file mapping | a file from disk visible directly in process memory; this is how programs and libraries are loaded |
| entropy | a measure of data randomness on a scale of 0-8; text is around 4-5, ordinary code 5-6.5, encrypted and packed data above 7.5 |
| JIT (just-in-time compilation) | creating machine code while the program runs; .NET, Java and JavaScript engines do this |
| shellcode | short self-contained machine code injected into memory, usually in order to download and run the attacker's actual tool |
| reflective loading | loading a library or a program from memory, with no file on disk and without the operating system loader |
| packer | a tool that compresses or encrypts a program and attaches code that unpacks it at startup |
| code injection | placing and running one's own code in the memory of another process |
| SHA-256 | a hash (fingerprint) of a file; the same file always has the same hash, so it can be compared with databases of known files |
| stack and heap | memory areas for the program's working data; they normally should not be executable |
| partial result | the scan did not read everything, for example because the system denied access to some processes; the absence of findings in the unread part proves nothing |
| allowlist | known JIT runtimes for which the tool lowers the severity of findings typical of them; the findings remain in the result |
| thread | one of the parallel lines of execution in a process; every process has at least one |
| hook | overwriting the start of a function so that someone else's code runs first; both security products and malware do this |
| MITRE ATT&amp;CK | a public catalog of techniques used by attackers; identifiers such as T1055 make it possible to name a technique unambiguously |
| priority P1, P2, P3 | the order in which processes in this report should be verified: P1 first, P3 when convenient; it follows from the type of findings and the process context and is not a rating of maliciousness |
| /proc | the directory in which Linux exposes information about running processes; the tool only reads from it |
| memfd | a file created in RAM with the memfd\_create call; it is not present on disk |
| ELF | the format of executables and libraries on Linux; it starts with the bytes 7f 45 4c 46 |
| vdso | a small piece of kernel code inserted into every process; it is normal |
| capabilities | parts of administrator privileges granted to a process individually; the CapEff field shows the active ones |
| seccomp | a filter that restricts the system calls a process can make; when enabled, the program is running in a sandbox |
| LD\_PRELOAD | a variable that forces the specified library to be loaded before all others; sometimes used to replace functions |

The explanations in this report come from the tool's knowledge base (version 2026-12-05, system linux). They describe typical cases; they do not replace checking the specific process.

<a id="ch-12"></a>

## 12. Legend

| Tag | Meaning |
|---|---|
| DEL-EXEC | code from a file deleted from disk: The program runs code from a file that has already been deleted from disk. The code keeps running because the system retains the file for as long as something is using it. |
| ENT-X | code that looks encrypted: The content of an executable region has a distribution close to random. Machine code has a clear structure and much lower entropy. |
| MEMFD | code from a file that exists only in memory: The process executes code from a file created with the memfd\_create call. Such a file exists only in RAM and is never written to disk. |
| SHC | code that looks like shellcode: Executable memory that does not come from a plain file contains instruction sequences typical of self-contained code: such code finds system functions by itself, determines its own address or calls the kernel bypassing the libraries. |
| THR-PRIV | thread running from memory not backed by a file: A thread of the process is located in memory that does not come from any file. On Windows this means the thread started running there; on Linux, that it called the kernel from that location. |
| X-PRIV | code with no file on disk: The process contains executable code that does not come from any file. The code was created in memory while the process was running. |
| X-TMP | code from a temporary directory: The program runs code from a file located in a directory that any user can write to (e.g. /tmp, /dev/shm). |

Region severity follows from the sum of points of its findings: below 30 "info", 30-59 "suspicious", 60 and above "high".

---

Triage, not a verdict.
