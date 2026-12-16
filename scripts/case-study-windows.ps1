# Case study (Windows x64): in-memory techniques reproduced with PowerShell and .NET (P/Invoke), one technique
# per child process (as in the Linux study), next to the real processes of the machine; then one scan of all
# processes, counting what was detected, missed and flagged. Harmless: suspended threads that never run and a
# copied system binary that only waits. Meant for a detonation VM.
#   .\case-study-windows.ps1 -Nanshe C:\...\nanshe.exe -OutDir C:\...\out
param([string]$Nanshe, [string]$OutDir)
$ErrorActionPreference = "Stop"
if (-not $Nanshe) { $Nanshe = Join-Path $PSScriptRoot "nanshe.exe" }
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot "out" }
New-Item -ItemType Directory -Force $OutDir | Out-Null

# one technique per child process: the child sets up its region(s) and then waits, so its memory map is stable
$tech = @'
param([string]$Mode, [string]$Work)
Add-Type -Namespace CS -Name Mem -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32")] public static extern System.IntPtr VirtualAlloc(System.IntPtr a, System.UIntPtr n, uint type, uint prot);
[System.Runtime.InteropServices.DllImport("kernel32")] public static extern bool VirtualProtect(System.IntPtr a, System.UIntPtr n, uint prot, out uint old);
[System.Runtime.InteropServices.DllImport("kernel32")] public static extern System.IntPtr CreateThread(System.IntPtr sa, System.UIntPtr stack, System.IntPtr start, System.IntPtr arg, uint flags, out uint tid);
"@
$COMMIT = 0x3000; $RW = 0x04; $RX = 0x20; $RWX = 0x40; $SUSPENDED = 0x4; $len = 16 * 1024
function Code([bool]$shc) {
    $d = New-Object byte[] $len
    for ($i = 0; $i -lt $len; $i++) { $d[$i] = 0x90 }                 # NOP filler: low entropy
    if ($shc) {
        [byte[]]$peb = 0x65,0x48,0x8b,0x04,0x25,0x60,0,0,0            # mov rax, gs:[0x60]  (read the PEB)
        [byte[]]$sys = 0x4c,0x8b,0xd1,0xb8,0x18,0,0,0,0x0f,0x05,0xc3  # mov r10,rcx; mov eax,0x18; syscall; ret
        [Array]::Copy($peb, 0, $d, 320, $peb.Length); [Array]::Copy($sys, 0, $d, 448, $sys.Length)
    }
    return ,$d
}
$old = 0
try {
switch ($Mode) {
    "shc"     { $p = [CS.Mem]::VirtualAlloc([IntPtr]::Zero, (New-Object UIntPtr $len), $COMMIT, $RW); [Runtime.InteropServices.Marshal]::Copy((Code $true), 0, $p, $len); [void][CS.Mem]::VirtualProtect($p, (New-Object UIntPtr $len), $RX, [ref]$old); $tid = 0; [void][CS.Mem]::CreateThread([IntPtr]::Zero, (New-Object UIntPtr 0), [IntPtr]([long]$p + 0x100), [IntPtr]::Zero, $SUSPENDED, [ref]$tid) }
    "rwx"     { $p = [CS.Mem]::VirtualAlloc([IntPtr]::Zero, (New-Object UIntPtr $len), $COMMIT, $RWX); [Runtime.InteropServices.Marshal]::Copy((Code $false), 0, $p, $len) }
    "hdr"     { $h = New-Object byte[] $len; (New-Object Random).NextBytes($h); 0x4d,0x5a | ForEach-Object -Begin {$i=0} { $h[$i++] = $_ }; [BitConverter]::GetBytes([int]0x80).CopyTo($h, 0x3c); [byte[]]$pe = 0x50,0x45,0,0,0x64,0x86,0x04,0x00; [Array]::Copy($pe, 0, $h, 0x80, $pe.Length); $p = [CS.Mem]::VirtualAlloc([IntPtr]::Zero, (New-Object UIntPtr $len), $COMMIT, $RW); [Runtime.InteropServices.Marshal]::Copy($h, 0, $p, $len); [void][CS.Mem]::VirtualProtect($p, (New-Object UIntPtr $len), $RX, [ref]$old) }
    "evasion" { $p = [CS.Mem]::VirtualAlloc([IntPtr]::Zero, (New-Object UIntPtr $len), $COMMIT, $RW); [Runtime.InteropServices.Marshal]::Copy((Code $true), 0, $p, $len) }
}
} catch { Set-Content -Path (Join-Path $Work "err-$PID.txt") -Value ("{0}: {1}" -f $Mode, $_.Exception.Message) }
Set-Content -Path (Join-Path $Work "base-$PID.txt") -Value ("{0} {1} {2}" -f $Mode, $PID, [long]$p)
Start-Sleep -Seconds 900
'@
$techPath = Join-Path $OutDir "tech.ps1"
Set-Content -Path $techPath -Value $tech -Encoding UTF8

$planted = @{}
function Plant([string]$kind, [string]$label, [string]$mode) {
    $c = Start-Process powershell.exe -ArgumentList @("-NoProfile","-ExecutionPolicy","Bypass","-File",$techPath,"-Mode",$mode,"-Work",$OutDir) -PassThru -WindowStyle Hidden
    $planted[$c.Id] = @($kind, $label)
}
Plant "planted"  "shellcode-thread"  "shc"       # RW->RX private code, patterns, a suspended thread inside it
Plant "planted"  "rwx-region"        "rwx"       # writable and executable at once
Plant "planted"  "header-in-memory"  "hdr"       # a PE header on high-entropy bytes in executable memory
Plant "evasive"  "hidden-code"       "evasion"   # patterned code left writable, never executable (expected miss)

# a module image executed from a temporary directory: a system binary copied to %TEMP% and run (it only waits)
$tmp = Join-Path $env:TEMP "svc-update.exe"
Copy-Item "C:\Windows\System32\PING.EXE" $tmp -Force
$texe = Start-Process $tmp -ArgumentList "-n","900","127.0.0.1" -PassThru -WindowStyle Hidden
$planted[$texe.Id] = @("planted","exe-from-temp")

Start-Sleep -Seconds 4
# a child that died (a syntax error, a blocked allocation) must not be mistaken for a missed detection
$dead = @($planted.Keys | Where-Object { -not (Get-Process -Id $_ -ErrorAction SilentlyContinue) })
if ($dead.Count) { "WARNING: planted processes that died before the scan: " + ($dead -join ",") }
$planted.GetEnumerator() | ForEach-Object { "{0} {1} {2}" -f $_.Value[0], $_.Value[1], $_.Key } | Set-Content (Join-Path $OutDir "pids.txt")

try {
    # a scan that finds something writes its summary to stderr and exits with 1; under "Stop" that would
    # abort the run before the cleanup, so the native calls are made with the default preference restored
    $ErrorActionPreference = "Continue"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $Nanshe --lang en scan --all --no-hashes --color never --json (Join-Path $OutDir "scan.json") 2>&1 |
        Out-File -FilePath (Join-Path $OutDir "scan.txt") -Encoding utf8
    $rc = $LASTEXITCODE
    $sw.Stop()
    & $Nanshe report (Join-Path $OutDir "scan.json") --no-llm --md (Join-Path $OutDir "report.md") 2>&1 | Out-Null
    "scan rc=$rc time=$([math]::Round($sw.Elapsed.TotalSeconds, 1))s"
} finally {
    # every planted process and the copied binary go away even if the scan or the report failed
    $planted.Keys | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
}
