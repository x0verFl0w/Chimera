<div align="center">

```
   ______ __   __ ____  __  ___ ______ ____     ___
  / ____// /  / //  _/ /  |/  // ____// __ \   /   |
 / /    / /__/ / / /  / /|_/ // __/  / /_/ /  / /| |
/ /___ / __  / _/ /  / /  / // /___ / _, _/  / ___ |
\____//_/ /_/ /___/ /_/  /_//_____//_/ |_|  /_/  |_|
```

**EDR / AV Evasion Toolkit for Windows 11**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue.svg)]()
[![Language](https://img.shields.io/badge/language-C%2B%2B17%20%2F%20MASM-orange.svg)]()
[![Build](https://img.shields.io/badge/build-MSVC%202022-lightgrey.svg)]()
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red.svg)](https://attack.mitre.org/)

*12 documented evasion techniques. One binary. Built for authorized security research.*

</div>

---

## Table of Contents

- [Overview](#overview)
- [Techniques](#techniques)
- [Build](#build)
- [Usage](#usage)
- [Interactive Menu](#interactive-menu)
- [Shellcode Payloads](#shellcode-payloads)
- [Project Structure](#project-structure)
- [Blue Team Use](#blue-team-use)
- [Troubleshooting](#troubleshooting)
- [Legal](#legal)
- [Author](#author)

---

## Overview

Chimera is a unified Windows CLI tool that implements 12 EDR/AV evasion techniques spanning the full kill-chain — each in its own self-contained module, all dispatched from a single `chimera.exe` binary.

It was built to answer a practical question during Purple Team exercises: *which of these techniques does your EDR actually detect?* Instead of building a separate proof-of-concept per technique, you run `chimera --menu`, step through each one sequentially with Blue Team watching live, and turn every miss into a detection engineering ticket.

Each technique is fully documented in [`docs/TECHNIQUES.md`](docs/TECHNIQUES.md) — covering the mechanism, the exact bytes/API calls used, what the EDR sees on the wire, and how to build a detection for it.

> **This tool is for authorized use only.** Read [`LEGAL.md`](LEGAL.md) before running anything. Use without signed Rules of Engagement may violate computer misuse laws in your jurisdiction.

---

## Techniques

| # | Technique | MITRE ID | Command | Description |
|---|-----------|----------|---------|-------------|
| 1 | AMSI Bypass | T1562.001 | `chimera amsi` | Patch `AmsiScanBuffer` — 3 methods: `ret`, `clean`, `context` |
| 2 | ETW Patching | T1562.006 | `chimera etw` | Silence `EtwEventWrite` and optionally `NtTraceEvent` |
| 3 | NTDLL Unhooking | T1562.001 | `chimera unhook` | Restore hooked `.text` from disk copy or `\KnownDlls\ntdll.dll` |
| 4 | Direct Syscalls | T1106 | `chimera syscalls` | Hell's Gate SSN extraction + MASM stub — bypasses user-mode hooks |
| 5 | Indirect Syscalls | T1106 | `chimera syscalls --mode indirect` | Halo's Gate fallback — `syscall` executes inside ntdll address space |
| 6 | Process Hollowing | T1055.012 | `chimera hollow` | Suspend → unmap → rewrite PE → resume under new entry point |
| 7 | Reflective DLL Injection | T1055.001 | `chimera reflective` | Manual map a DLL into the current process without `LoadLibrary` |
| 8 | Process Ghosting | T1055.013 | `chimera ghost` | Execute from a delete-pending file — no on-disk image to scan |
| 9 | PPID Spoofing | T1134.004 | `chimera ppid` | `UpdateProcThreadAttribute` to inherit an arbitrary parent process |
| 10 | Module Stomping | T1055 | `chimera stomp` | Overwrite a legitimate loaded DLL's `.text` section with shellcode |
| 11 | Sleep Obfuscation | T1027.011 | `chimera sleep` | XOR-encrypt implant memory during sleep, decrypt on wake (Ekko-lite) |
| 12 | Call Stack Spoofing | T1055 | `chimera stackspoof` | Synthesize a clean call stack to defeat stack-inspection EDR heuristics |
| 13 | Heaven's Gate | T1055.014 | `chimera heavensgate` | Far JMP `0x33` to enter 64-bit mode from a 32-bit WOW64 process |

---

## Build

### Prerequisites

| Requirement | Notes |
|-------------|-------|
| Windows 10 / 11 or Server 2022 | Build and target environment |
| Visual Studio 2022 | **Desktop development with C++** workload required |
| CMake 3.20+ | Included with VS or install from cmake.org |
| MASM (`ml64.exe`) | Ships with Visual Studio — no separate install needed |

### Quick build (recommended)

Open **"x64 Native Tools Command Prompt for VS 2022"** from the Start Menu, then:

```cmd
git clone https://github.com/yourusername/Chimera.git
cd Chimera

build.bat          :: Release x64  (default)
build.bat debug    :: Debug x64
build.bat clean    :: Remove build directories
```

Output: `build\bin\Release\chimera.exe`

### Manual CMake build

```cmd
cmake -B build -A x64
cmake --build build --config Release --parallel
```

> **Note:** Always build in the x64 Native Tools prompt. Running `cmake` from a plain `cmd.exe` or PowerShell will fail to locate `ml64.exe` for MASM assembly.

---

## Usage

### Global flags

```cmd
chimera                      :: Banner + top-level help
chimera --list               :: All techniques with MITRE IDs
chimera --menu               :: Interactive numbered menu
chimera <command> --help     :: Per-command usage and options
chimera <command> --skip-auth :: Skip the authorization prompt (scripted runs)
```

### Per-technique examples

```cmd
:: AMSI bypass
chimera amsi                                 :: Default: 1-byte ret patch
chimera amsi --method clean                  :: XOR eax,eax; ret (AMSI_RESULT_CLEAN)
chimera amsi --method context                :: Null the AmsiContext pointer

:: ETW patching
chimera etw                                  :: Patch EtwEventWrite
chimera etw --method nttrace                 :: Also patch NtTraceEvent

:: NTDLL unhooking
chimera unhook                               :: Restore from disk (ntdll.dll)
chimera unhook --source knowndlls            :: Restore from \KnownDlls section

:: Syscalls
chimera syscalls --test                      :: Indirect syscall — NtDelayExecution (1s sleep)
chimera syscalls --mode direct --test        :: Direct syscall from implant memory

:: Process injection
chimera hollow --target C:\Windows\System32\notepad.exe --payload shellcode\calc_x64.bin
chimera reflective --dll C:\path\to\agent.dll
chimera ghost --payload C:\path\to\payload.exe

:: PPID spoofing
chimera ppid --parent explorer.exe --child C:\Windows\System32\cmd.exe

:: Module stomping
chimera stomp --module amsi.dll --payload shellcode\calc_x64.bin

:: Sleep obfuscation
chimera sleep --duration 30

:: Stack spoofing / Heaven's Gate
chimera stackspoof
chimera heavensgate
```

---

## Interactive Menu

```cmd
chimera --menu
```

```
 ───── Chimera Techniques ─────

  [ 1] amsi            Patch amsi.dll!AmsiScanBuffer to return clean
  [ 2] etw             Patch ntdll!EtwEventWrite to silence ETW telemetry
  [ 3] unhook          Restore ntdll .text from a fresh disk copy
  [ 4] syscalls        Demonstrate direct and indirect syscalls
  [ 5] hollow          Process hollowing — replace suspended process image
  [ 6] reflective      Reflective DLL injection into this process
  [ 7] ghost           Process Ghosting — delete-pending image execution
  [ 8] ppid            PPID spoofing — launch process under chosen parent
  [ 9] stomp           Module stomping — overwrite legitimate DLL .text
  [10] sleep           Sleep obfuscation — encrypt memory during sleep
  [11] stackspoof      Call stack spoofing demonstration
  [12] heavensgate     Heaven's Gate — switch 32→64 bit for unhooked syscalls
  [ 0] Exit

 Select:
```

---

## Shellcode Payloads

The `shellcode/` directory contains demo payloads for techniques that require a binary input:

| File | Description |
|------|-------------|
| `shellcode_bytes.h` | x64 and x86 calc.exe shellcode as C arrays (for embedding in source) |
| `demo_calc_x64.asm` | MASM source — PEB walk → ROR13 export resolution → `WinExec("calc.exe")` |
| `demo_msgbox_x64.asm` | MASM source — `LoadLibraryA("user32")` + `MessageBoxA` via PIC shellcode |
| `loader_demo.c` | Classic VirtualAlloc RW → memcpy → VirtualProtect RX → CreateThread loader |
| `generate_shellcode.py` | Helper wrapping msfvenom/donut to generate fresh `.bin` payloads |

To generate raw `.bin` files (requires Metasploit Framework):

```cmd
python shellcode\generate_shellcode.py --all
```

Or manually:

```cmd
msfvenom -p windows/x64/exec CMD=calc.exe -f raw -o shellcode\calc_x64.bin
```

---

## Project Structure

```
Chimera/
├── README.md                  This file
├── LICENSE                    MIT License
├── LEGAL.md                   Authorization requirements and operator checklist
├── CMakeLists.txt             Build configuration (C++17 + MASM, x64)
├── build.bat                  Windows build helper script
├── docs/
│   └── TECHNIQUES.md          Full implementation report — mechanism, bytes, detection
├── shellcode/
│   ├── shellcode_bytes.h      Embedded training shellcode (calc.exe x64/x86)
│   ├── demo_calc_x64.asm      PIC shellcode source — calc.exe via PEB walk
│   ├── demo_msgbox_x64.asm    PIC shellcode source — MessageBox via LoadLibrary
│   ├── loader_demo.c          Standalone VirtualAlloc shellcode loader
│   ├── generate_shellcode.py  msfvenom/donut wrapper
│   └── build_demo_shellcode.bat  Assembles .asm → raw .bin
└── src/
    ├── common.h               Shared declarations and NT typedefs
    ├── utils.cpp              Console output, PE helpers, authorization prompt
    ├── main.cpp               CLI dispatch, interactive menu
    ├── amsi.cpp               AMSI bypass (3 methods)
    ├── etw.cpp                ETW patching
    ├── unhook.cpp             NTDLL unhooking (disk + KnownDlls)
    ├── syscalls.cpp           Hell's Gate / Halo's Gate + syscall test
    ├── syscall_stub.asm       MASM direct and indirect syscall stubs
    ├── hollowing.cpp          Process hollowing
    ├── reflective.cpp         Reflective DLL injection
    ├── ghosting.cpp           Process ghosting
    ├── ppid_spoof.cpp         PPID spoofing
    ├── module_stomp.cpp       Module stomping
    ├── sleep_obf.cpp          Sleep obfuscation (Ekko-lite)
    ├── stack_spoof.cpp        Call stack spoofing
    └── heavens_gate.cpp       Heaven's Gate
```

---

## Blue Team Use

Chimera was built to **validate EDR coverage**, not to evade it in production attacks. The intended workflow:

1. Enable full detection-and-response on the target EDR
2. Coordinate with the Blue Team — they should be watching live telemetry
3. Run each technique sequentially (`chimera --list` shows the order)
4. For each technique: did the EDR **alert**? **Detect**? **Block**?
5. Every miss becomes a detection engineering ticket

**Coverage matrix template:**

```
Technique         Alert  Detect  Block  Notes
---------         -----  ------  -----  -----
amsi              [ ]    [ ]     [ ]
etw               [ ]    [ ]     [ ]
unhook (disk)     [ ]    [ ]     [ ]
unhook (kdlls)    [ ]    [ ]     [ ]
syscalls (direct) [ ]    [ ]     [ ]
syscalls (indir.) [ ]    [ ]     [ ]
hollow            [ ]    [ ]     [ ]
reflective        [ ]    [ ]     [ ]
ghost             [ ]    [ ]     [ ]
ppid              [ ]    [ ]     [ ]
stomp             [ ]    [ ]     [ ]
sleep             [ ]    [ ]     [ ]
stackspoof        [ ]    [ ]     [ ]
heavensgate       [ ]    [ ]     [ ]
```

See [`docs/TECHNIQUES.md`](docs/TECHNIQUES.md) for the detection signal each technique exposes and recommended Sigma/YARA rules for each.

---

## Troubleshooting

**`ml64.exe not found` during build**
You are not in the x64 Native Tools prompt. Open **"x64 Native Tools Command Prompt for VS 2022"** from the Start Menu and re-run `build.bat`.

**`LNK2019 unresolved external` for ntdll symbols**
The `CMakeLists.txt` already links `ntdll.lib`. If building outside CMake, pass `/DEFAULTLIB:ntdll.lib` to the linker.

**AMSI patch works but PowerShell still blocks the payload**
Defender's kernel-mode ETW-TI provider runs before user-mode patches take effect. Patch AMSI *inside the target PowerShell process* before calling `Invoke-Expression` — patching is per-process and has no effect on the kernel telemetry channel.

**NTDLL unhook succeeds but the next `Nt*` call crashes**
Some EDRs redirect via the IAT in addition to patching `.text`. Chimera restores `.text` only. If the IAT is also redirected, additional work is needed beyond what this module does.

**Process Ghosting fails with `0xC0000034` (STATUS_OBJECT_NAME_NOT_FOUND)**
The target path must exist before the ghosting sequence — the technique writes the payload to a real file path first, marks it delete-pending, then creates the section. Ensure the payload path is accessible and you have write rights.

---

## Legal

This software is provided for **educational purposes, authorized penetration testing, and defensive security research only**.

Use of this tool against systems you do not own or have explicit written authorization to test may violate the Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), and equivalent laws in other jurisdictions.

See [`LEGAL.md`](LEGAL.md) for the full operator checklist.

---

## References

- [MITRE ATT&CK — Defense Evasion](https://attack.mitre.org/tactics/TA0005/)
- [Hell's Gate — smelly__vx & am0nsec](https://github.com/am0nsec/HellsGate)
- [Process Ghosting — Gabriel Landau (Elastic)](https://www.elastic.co/blog/process-ghosting-a-new-executable-image-tampering-attack)
- [Ekko Sleep Obfuscation — Cracked5pider](https://github.com/Cracked5pider/Ekko)
- [Heaven's Gate — Alex Ionescu](http://www.alex-ionescu.com/?p=300)
- [KnownDlls Unhooking — MDSec](https://www.mdsec.co.uk/2022/01/edr-internals/)

---

## Author

**Suleman Rehman** — OSCP, CPTS

Built for educational purposes — EDR/AV control validation, red team tradecraft demonstration, and Purple Team security research.

---

<div align="center">
<sub>Use responsibly. Authorized red team engagements only.</sub>
</div>
