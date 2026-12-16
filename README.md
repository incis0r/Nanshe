<p align="center"><img src="img/logo/nanshe-logo.svg" alt="Nanshe" width="420"></p>

# Nanshe

Memory triage for live processes on Linux and Windows. Nanshe scans process memory, flags regions a human analyst should look at, and produces a self-contained report (Markdown and PDF) that explains each finding in plain language.

It is a triage tool, not a verdict engine: every finding is a hypothesis to verify, and the report says so.

Polish version of this file: [README.pl.md](README.pl.md).

## What a result looks like

A scan of 26 processes of a small Linux server with seven planted in-memory techniques took **1.3 s**. The printout starts like this:

```text
nanshe 0.2.0 | host 47082562955f | linux/aarch64 | 26 processes | 210 findings in 26 processes

HIGH (2)
[9716] python3  52 regions, 22 MiB
    X-PRIV,THR-PRIV,SHC    1 x 4 KiB             r-x  score  70  <anon> (reduced: jit:python)
[9729] metrics-agent  16 regions, 1.9 MiB
    X-PRIV,THR-PRIV        1 x 4 KiB             r-x  score  70  <anon>

SUSPICIOUS (4)
[9710] 3  19 regions, 2.5 MiB
    MEMFD                  1 x 32 KiB            r-x  score  40  memfd:kworker
[9736] telemetryd  18 regions, 10 MiB
    THR-PRIV               1 x 12 KiB            rw-  score  40  <anon>
...
TAGS
    MEMFD                  1 x 32 KiB            r-x  score  40  memfd:kworker
    X-TMP                  1 x 4 KiB             r-x  score  30  /tmp/libnss_cache.so
    MEMFD     executable mapping memfd:kworker
    X-TMP     executable mapping of a file from a world-writable directory (/tmp/libnss_cache.so)
```

The report built from that scan opens with the processes to check first:

| Priority | Process | Why |
|---|---|---|
| P1 | 9716 python3 | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9729 metrics-agent | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9710 3 | A characteristic is present that a just-in-time (JIT) runtime does not explain: MEMFD (code from a file that exists only in memory). |
| P1 | 9736 telemetryd | A characteristic is present that a just-in-time (JIT) runtime does not explain: THR-PRIV (thread running from memory not backed by a file). |
| P1 | 9721 sleep | The variable LD\_PRELOAD forces a library from a temporary directory (/tmp/libnss\_cache.so) into this program, and its code is mapped as executable. System programs do not load code from such directories. |
| P2 | 9712 .cache-update | Findings of severity "suspicious" in a program started from outside system directories. |

This comes from the [case study](docs/case-study.md), which anyone can repeat with one script: the 6 planted techniques whose code some thread runs or waits in were detected (one of them keeps its code non-executable while it sleeps), the variant whose hidden code no thread points at was missed, and none of the 19 ordinary processes was flagged. Earlier runs of the study gave 6 false alarms, then 1, and ranked one technique last; the study describes what was changed. The full report from this run: [Markdown](docs/examples/case-study/report.md), [PDF](docs/examples/case-study/report.pdf).

Other measured scan times: all 694 processes of a macOS workstation as root in 31 s (19 of them readable; the rest are protected by the system).

## What it does

- **Detects** memory regions that are unusual for ordinary software: writable and executable memory, executable memory not backed by a file, high-entropy code, program images loaded without the OS loader, threads running from unbacked memory, library code that differs from the file on disk, and more (11 detectors).
- **Collects context** for flagged processes: command line, user, parent chain, network sockets, open files and handles, mapped files, SHA-256 hashes.
- **Explains** each finding from a built-in knowledge base: what it means, benign and malicious explanations, how to verify it, related MITRE ATT&CK techniques.
- **Prioritises** processes (P1 to P3) with a stated rationale and a first step, and opens the report with an executive summary. Processes of the same program with the same findings, priority and severity share one row and one chapter.
- **Analyses process memory dumps** (Linux core files, Windows minidumps) with the same detectors: `nanshe scan <dump-file>`.
- **Scans a running Windows guest from the KVM/QEMU host** without anything running in the guest, including protected processes such as LSASS (`nanshe vm <guest>`, optional `vm` build feature; first version, see [docs/hypervisor.md](docs/hypervisor.md)).
- **Compares** two scans of the same host (`nanshe diff`): new regions in running processes, new and exited processes, changes in sockets and mapped files.
- **Optionally interprets** findings with a language model (local Ollama by default; cloud only with explicit consent and reduced data).
- Works in **Polish and English** (`--lang pl|en`).

The scanner is read-only: it does not inject code, load drivers or modify the examined processes.

## Quick start

```sh
nanshe ps
nanshe scan --all --json result.json           # needs root (Linux) or an elevated administrator (Windows)
nanshe report result.json                      # result.report.md + result.report.pdf
nanshe --lang en scan --pid 1234 --json r.json # English descriptions and report
nanshe diff earlier.json later.json            # differential report
sudo nanshe vm dc01 --all --symbols ./symbols --json dc01.json   # Windows guest from the KVM host (build with the vm feature)
```

Exit codes of `scan`: 0 no findings at or above the threshold, 1 findings, 2 error, 3 partial result without findings.

The result file and the report contain unfiltered data from the examined host (command lines, paths, network addresses, bytes from memory). Treat them as evidence. On Linux and macOS Nanshe writes them readable by the owner only (mode 0600), so after `sudo nanshe ...` they belong to root; on Windows the rights come from the target directory. `nanshe map` run as root does not start a browser, it prints the path of the saved file. `--no-bytes` omits byte previews and strings.

Example reports from a synthetic test sample: [docs/examples/](docs/examples/) (English: [docs/examples/en/](docs/examples/en/)).

## Verifying a download

Release files are built by the workflow [.github/workflows/release.yml](.github/workflows/release.yml) on GitHub-hosted runners. For every file the workflow signs a build provenance attestation (Sigstore, through GitHub artifact attestations) that binds the file's SHA-256 to the repository, the commit and the workflow run that built it. To check a downloaded file:

```sh
gh attestation verify nanshe-<version>-linux-x86_64 --repo incis0r/Nanshe
sha256sum -c SHA256SUMS --ignore-missing
```

The first command fails for a file that was changed or was not built by this repository's workflow. The Windows and macOS packages are built with the language model layer (`llm` feature); the static Linux binaries are built without it and contain no network code, so they can be copied to an examined host without adding a network client there. Build with `--features llm` to get the layer on Linux.

Release 0.2.0 predates the workflow: it has `SHA256SUMS` only. The workflow has not produced a release yet, so the attestation path is so far checked only by review of the workflow file.

## Language model layer (optional)

```sh
nanshe explain result.json --dry-run                       # shows exactly what would be sent
nanshe explain result.json --model gemma3:12b              # local Ollama
nanshe explain result.json --llm anthropic --allow-cloud   # cloud: explicit consent required
```

The model never changes scores or severity. Cloud providers receive metadata only by default (level `d0`); raw bytes never leave the host. Host names, user names in paths and IP addresses are replaced with labels before sending. Build with `--features llm` to include this layer; the default build contains no network code.

## Build and test

Linux (container, podman or docker):

```sh
scripts/dev.sh cargo test --workspace --features nanshe-cli/llm,nanshe-cli/vm   # unit tests
scripts/dev.sh sh scripts/e2e.sh                                  # end-to-end: samples -> live scan
scripts/dev.sh cargo build --release -p nanshe-cli --features llm
scripts/dev.sh sh scripts/build-linux-static.sh                   # static musl binaries (x86_64, aarch64), default features
scripts/build-linux-vm.sh                                         # x86_64 binary with the vm feature (nanshe vm)
```

Windows (native MSVC toolchain, elevated PowerShell):

```powershell
cargo build --release -p nanshe-cli -p nanshe-samples --features nanshe-cli/llm
powershell -ExecutionPolicy Bypass -File scripts\e2e.ps1 -Bin target\release -Out e2e-out
```

Windows packages: `scripts\package-msi.ps1` (MSI, WiX Toolset 3.14) and `scripts\package-windows.ps1` (zip with a PowerShell installer). See [docs/windows.md](docs/windows.md).

The Windows end-to-end and installer tests change the machine they run on (they start test samples, install and uninstall the product). Run them only on a dedicated test host.

## Documentation

Start at [docs/README.md](docs/README.md). Main documents:

- [docs/documentation-0.1.0.md](docs/documentation-0.1.0.md): full description of version 0.1.0 (capabilities, architecture, detectors, result file, report, security of the tool, what was tested, known limitations)
- [docs/linux.md](docs/linux.md), [docs/windows.md](docs/windows.md), [docs/macos.md](docs/macos.md): build, privileges, detectors and limitations per system
- [docs/hypervisor.md](docs/hypervisor.md): scanning a running Windows guest from the KVM/QEMU host (`nanshe vm`)
- [docs/knowledge-base.md](docs/knowledge-base.md): the knowledge base (`kb/`) and how to extend it
- [docs/tests.md](docs/tests.md): all tests, what they check and what they do not cover

Polish versions are in [docs/pl/](docs/pl/).

## Known limitations

- A scan from inside the system does not examine processes protected by the operating system (for example LSASS and anti-malware processes on Windows). `nanshe vm` reads them from the KVM/QEMU host, with its own limitations (first version, measured on one Windows Server 2025 guest; see [docs/hypervisor.md](docs/hypervisor.md)). Kernel memory is not examined.
- A scan is the state of memory at one moment; anything that happened before it is not visible.
- All test samples are synthetic. Findings on real systems were measured only on a single Windows host, in full scans of 20 Linux hosts of one lab and on one Windows guest read from the hypervisor; none of these findings was verified manually one by one.
- macOS has live scanning on Apple Silicon (access is limited to what macOS allows; core dumps are not read yet and the package is not notarised, see [docs/macos.md](docs/macos.md)); FreeBSD is not supported yet. Physical memory dumps are not analysed yet (dumps of single processes are).
- Release 0.2.0 was built by hand and has checksums only. Releases built by the release workflow carry a signed build provenance attestation (see "Verifying a download"). The program files themselves have no vendor code signature (Authenticode, Apple notarisation).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md); please do not open a public issue for security problems.

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 HoneyLens.

The PDF report embeds the DejaVu fonts under their own license ([LICENSE-DejaVu.txt](crates/nanshe-report/fonts/LICENSE-DejaVu.txt)).
