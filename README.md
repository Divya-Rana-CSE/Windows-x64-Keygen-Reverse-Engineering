# Windows x64 Keygen Reverse Engineering: meteor_dev's "keygen #1"

An end-to-end reverse engineering case study of a Windows x64 crackme: pre-analysis, static triage, static analysis (IDA), dynamic analysis (x64dbg), and a working Python keygen.

![Platform](https://img.shields.io/badge/platform-Windows%20x64-blue)
![Tools](https://img.shields.io/badge/tools-DIE%20%7C%20IDA%20%7C%20x64dbg%20%7C%20Python-informational)
![Purpose](https://img.shields.io/badge/purpose-educational-green)

## Table of Contents

1. [Overview](#overview)
2. [Target Details](#target-details)
3. [Methodology](#methodology)
4. [Phase 0: Pre-Analysis (VirusTotal)](#phase-0-pre-analysis-virustotal)
5. [Phase 1: Static Triage (DIE)](#phase-1-static-triage-die)
6. [Phase 2: Static Analysis (IDA)](#phase-2-static-analysis-ida)
7. [Phase 3: Dynamic Analysis (x64dbg)](#phase-3-dynamic-analysis-x64dbg)
8. [Phase 4: Solution and Keygen](#phase-4-solution-and-keygen)
9. [Key Findings](#key-findings)
10. [Challenges and Lessons Learned](#challenges-and-lessons-learned)
11. [Defensive Takeaways](#defensive-takeaways)
12. [Limitations and Future Work](#limitations-and-future-work)
13. [Repository Structure](#repository-structure)
14. [Disclaimer](#disclaimer)

## Overview

The target is a small console crackme from [crackmes.one](https://crackmes.one). It prompts for a username and a numeric serial key and refuses to run under a debugger.

**Goals**

- Understand how the crackme validates a username/serial pair.
- Identify and bypass its anti-debugging check.
- Reproduce the algorithm in a keygen and verify it against the real binary.

**Result:** The anti-debug check was identified and bypassed, the validation algorithm was recovered, and a keygen produces a serial the binary accepts (`admin` -> `2389`).

## Target Details

| Field | Details |
| --- | --- |
| Name | meteor_dev's keygen #1 (`Crackme.exe`) |
| Author / Source | meteor_dev, crackmes.one |
| Type | PE32+ console executable, x86-64, Windows |
| Size | 21,504 bytes (21 KB) |
| Toolchain | Microsoft Visual C/C++ (LTCG), Visual Studio 2022 linker |
| Compiled | 2026-12-03 17:23:34 UTC |
| Packing | Not packed (6 standard sections) |
| Entry point | RVA `0x2490` (VA `0x140002490`) |
| Image base | `0x140000000` |
| SHA-256 | `46014ffe81d5dda12b8934acbb0ffb7317a727b358e630a91072563813a844ce` |
| MD5 | `a4b468820aae93add634c710612aa10c` |
| SHA-1 | `f7c449c792c09aebfeb950fff6b31cb6fb2eb238` |
| Imphash | `7444849568e12f890ff93e89969bc1bd` |
| VirusTotal | Clean (no vendor flagged it as malicious) |

> The binary is not included in this repository. Download it from crackmes.one and verify the hashes above before running it.

## Methodology

| Phase | Tool | Purpose |
| --- | --- | --- |
| 0. Pre-analysis | VirusTotal, hashes | Reputation check and fingerprinting |
| 1. Static triage | Detect It Easy, strings, imports | Packer, entropy, strings, imported APIs |
| 2. Static analysis | IDA | Locate `main`, read control flow, form a hypothesis |
| 3. Dynamic analysis | x64dbg | Bypass anti-debug, inspect registers and stack |
| 4. Solution | Python | Re-implement the algorithm and verify |

## Phase 0: Pre-Analysis (VirusTotal)

Before running anything, I looked the SHA-256 up on VirusTotal. No security vendor flagged the file, and its metadata matched my local hashes.

![VirusTotal detection summary](Screenshots/Virustotal.png)

The Details tab confirms the hashes, the PE64 type, and the toolchain.

![VirusTotal basic properties](Screenshots/Virustotal1.png)

It also lists the PE header, the six sections with their entropy, and the imports, which I later compared with my own DIE results.

![VirusTotal header and sections](Screenshots/Virustotal2.png)

![VirusTotal imports](Screenshots/Virustotal3.png)

> **Note on the compiler version:** VirusTotal's Detect It Easy output reports MSVC 19.36.36248 (Visual Studio 2022 17.6), while my local DIE build reports 19.51.36248. The build number matches. The minor version differs, most likely because the two DIE versions use different signature databases.

## Phase 1: Static Triage (DIE)

### Packer and entropy

Detect It Easy reports the file as **not packed** (overall entropy about 5.31), so the code can be disassembled directly, with no unpacking stage.

![DIE dashboard: compiler, linker, entry point](Screenshots/DIE_dashboard.png)

| Section | Raw size | Entropy | Status |
| --- | --- | --- | --- |
| Header | 0x400 | 2.59 | Not packed |
| .text | 0x2400 | 6.01 | Not packed |
| .rdata | 0x2000 | 4.41 | Not packed |
| .data | 0x200 | 2.32 | Not packed |
| .pdata | 0x400 | 2.98 | Not packed |
| .rsrc | 0x400 | 4.01 | Not packed |
| .reloc | 0x200 | 1.28 | Not packed |

![Section entropy breakdown](Screenshots/DIE_Entropy.png)

### Imports

- Libraries: `KERNEL32.dll`, `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, and the Universal CRT (`api-ms-win-crt-*`).
- `std::cin` / `std::cout` are used. The username is read as a string and the serial as an integer.
- `IsDebuggerPresent` is **not** imported, so any anti-debug check must read the PEB directly or use timing.
- No network, registry, or file-modification APIs, so the sample is safe to run for dynamic analysis.

![Imported DLLs](Screenshots/DIE_Imports.png)

### Notable strings (`.rdata`)

| Address | String | Significance |
| --- | --- | --- |
| `0x1400043C8` | `Debugger detected! clossing :3` | Anti-debug check present |
| `0x1400043E8` | `pause` | `system("pause")` keeps the console open |
| `0x140004530` | `hello, this is my first crackme` | Startup greeting |
| `0x140004550` | `username: ` | Username prompt |
| `0x140004560` | `serial Key: ` | Serial prompt |

No "correct" or "wrong" message appears in the strings, which hints that those messages are obfuscated.

### Leaked build path

The debug directory exposes the author's build path: `D:\Projects\C++\Crackme\x64\Release\Crackme.pdb`.

![Debug directory with leaked PDB path](Screenshots/DIE_Debug.png)

## Phase 2: Static Analysis (IDA)

### Finding `main` through strings

I opened the `.rdata` string `Debugger detected! clossing :3` in IDA and followed its cross-reference.

![IDA .rdata view of the debugger-detected string](Screenshots/IDA_String.png)

That leads to the code block that prints the message, calls `system("pause")`, and exits. The graph view shows this block branching off from the check.

![IDA graph view of the debugger-detected block](Screenshots/Screenshot%202026-12-12%20182301.png)

The cross-references from this string and from `username: ` lead to `main` at `0x140001290` (RVA `0x1290`).

![IDA disassembly of main](Screenshots/IDA_Main.png)

### Anti-debugging check (`0x1400012BC` to `0x1400012C9`)

`main` reads the PEB through the GS segment and tests `BeingDebugged` before doing anything else:

```asm
0x1400012BC  mov rax, qword ptr gs:[60h]      ; PEB pointer
0x1400012C5  cmp byte ptr ds:[rax+2], r12b    ; PEB.BeingDebugged vs 0
0x1400012C9  je   0x1400012F5                 ; no debugger: continue
```

- No debugger: execution jumps ahead and the program runs normally.
- Debugger attached: it prints `Debugger detected! clossing :3`, calls `system("pause")`, and exits.

### Serial validation (`0x140001520` to `0x1400015D3`)

1. Initialise a 64-bit accumulator to `0x539` (1337).
2. For each character at index `i`, add `(ord(username[i]) ^ 0x2A) * (i + 1)`.
3. Compare the result with the entered serial:

```asm
0x140001571  cmp qword ptr ss:[rbp-31], rcx   ; entered serial vs computed value
0x140001575  je   0x1400015D3                 ; equal: success path
```

### Runtime string decoding

The success and failure messages are stored as byte arrays and XOR-decoded one byte at a time with key `0x55` just before printing, which is why they are missing from a plain strings scan.

### Static hypothesis

> The program checks `PEB.BeingDebugged`, reads a username and an integer serial, computes `0x539 + sum((ord(username[i]) ^ 0x2A) * (i + 1))`, compares it with the input at RVA `+0x1571`, and XOR-decodes the output message with `0x55`.

## Phase 3: Dynamic Analysis (x64dbg)

### Loading the sample

I loaded `Crackme.exe` in x64dbg. Execution first pauses at the system/entry breakpoint.

![x64dbg paused at the entry breakpoint](Screenshots/x64dbg_mainW.png)

### Anti-debug triggered

Letting it run with the debugger attached, with no bypass, triggers the check. The program prints the detection message and exits.

![Anti-debug check triggered under x64dbg](Screenshots/x64dbg_debdet.png)

### ASLR rebase

With ASLR enabled the module loaded at `0x00007FF614280000`, so runtime address = module base + RVA. I used x64dbg's "Go to expression" with `crackme.exe+12C9` to reach the branch.

| Location | RVA | Runtime address |
| --- | --- | --- |
| Anti-debug branch | `0x12C9` | `0x00007FF6142812C9` |
| Serial comparison | `0x1571` | `0x00007FF614281571` |

![Go to expression: crackme.exe+12C9 resolves to the runtime address](Screenshots/x64_dbg_breakpS.png)

### Bypassing the anti-debug check

1. Set a breakpoint on the `je` at `0x00007FF6142812C9`.

   ![Breakpoint on the anti-debug branch](Screenshots/x64_dbg_breakp1.png)

2. Patch it with an unconditional `jmp 0x7FF6142812F5` (opcode `EB 2A`), so the `BeingDebugged` result no longer matters.

   ![Assembling the jmp patch in x64dbg](Screenshots/x64_dbg_assemble.png)

3. Resume. The banner and the `username:` / `serial Key:` prompts now appear normally.

### Inspecting the comparison

I set a breakpoint on the comparison at `0x00007FF614281571`.

![Breakpoint on the serial comparison](Screenshots/x64_dbg_breakp2.png)

I entered test credentials `admin` / `12345`, and execution paused at the breakpoint.

![Paused at the comparison with test input entered](Screenshots/x64_dbg_flagS.png)

The instruction under inspection is the comparison of the entered serial against the computed value, followed by the conditional jump:

![The cmp and je instructions](Screenshots/x64_dbg_cmp.png)

Registers and stack at that point:

| Item | Value | Meaning |
| --- | --- | --- |
| RSI | `0x0000006E696D6461` | `"admin"` in little-endian ASCII |
| RAX | `0x5` | Length of `"admin"` |
| Stack value | `0x3039` | Entered serial `12345` |
| Expected value | `0x955` (2389) | Value the algorithm computes for `admin` |

The values differ, so the `je` is not taken. This confirmed the static hypothesis at runtime.

![Registers and stack at the comparison](Screenshots/x64dbg_reg.png)

## Phase 4: Solution and Keygen

### Worked example (`admin`)

| Char | ASCII | XOR `0x2A` | Position | Contribution |
| --- | --- | --- | --- | --- |
| a | 97 | 75 | 1 | 75 |
| d | 100 | 78 | 2 | 156 |
| m | 109 | 71 | 3 | 213 |
| i | 105 | 67 | 4 | 268 |
| n | 110 | 68 | 5 | 340 |

Serial = 1337 + 75 + 156 + 213 + 268 + 340 = **2389**

### Keygen

```python
def generate_key(username: str) -> int:
    acc = 0x539  # 1337
    for i, ch in enumerate(username):
        acc += (ord(ch) ^ 0x2A) * (i + 1)
    return acc

if __name__ == "__main__":
    username = input("Enter username: ").strip()
    print(f"Generated serial key: {generate_key(username)}")
```

Usage:

```bash
python keygen.py
```

![Keygen output for admin](Screenshots/Python_SK_gen.png)

### Verification

Entering `admin` / `2389` into `Crackme.exe` outside the debugger prints `correct, good job bro!`.

![Crackme accepting the generated serial](Screenshots/Success.png)

## Key Findings

| # | Finding | Location | Found with |
| --- | --- | --- | --- |
| 1 | Unpacked and benign (no network, registry, or file-drop APIs) | PE headers, imports | VirusTotal, DIE |
| 2 | Anti-debug via direct `PEB.BeingDebugged` read, hidden from the import table | `0x1400012BC` - `0x1400012C9` | IDA, x64dbg |
| 3 | Serial is a deterministic function of the username (XOR plus weighted sum) | `0x140001520` - `0x140001571` | IDA, x64dbg |
| 4 | Result strings XOR-encoded with `0x55` | `0x140001580` - `0x1400015D1` | Missing strings, then IDA |
| 5 | Build path leaked in the debug directory | Debug directory | DIE |

## Challenges and Lessons Learned

**Challenges**

- **Anti-debug without an import.** The check avoids `IsDebuggerPresent`, so it does not appear in the import table. Finding the `gs:[60h]` access in IDA and patching the branch in x64dbg solved it.
- **Breakpoint inside the XOR decoding loop.** A software breakpoint (`0xCC`) placed inside the decoding loop (RVA `+0x1580` to `+0x15D1`) corrupted instruction bytes and caused an access violation. Moving the breakpoint to the comparison at RVA `+0x1571` fixed it.

**Lessons learned**

- A missing import (`IsDebuggerPresent`) and missing strings (no success or failure text) are both useful signals.
- Static analysis proposes a hypothesis, dynamic analysis confirms it.
- Place breakpoints at decision points (comparisons, branches), not inside tight decoding loops.
- Convert ASLR addresses as module base + RVA so IDA and x64dbg notes line up.

## Defensive Takeaways

- A linear checksum over the username is trivial to reproduce. Use a cryptographic construction instead.
- Layer anti-debugging checks rather than relying on one patchable branch.
- Strip debug information so build paths are not leaked.
- Client-side validation can always be observed or reproduced by someone who controls the machine.

## Limitations and Future Work

- The keygen is verified on `admin`. More test usernames (different lengths and characters) would strengthen the result.
- The crackme reads the username with `std::cin >> std::string`, which stops at whitespace, so usernames containing spaces will not match the keygen.
- Cross-check the logic in a second decompiler such as Ghidra.
- Try alternative bypasses (clearing `PEB.BeingDebugged` in memory, or a debugger-hiding plugin) and compare them with the instruction patch.
- Produce a patched binary that accepts any serial as a second solution path.

## Repository Structure

```
.
├── Notes/           # Notes used in this case study for documentation
├── Report/          # Case study
├── Screenshots/     # Screenshots used in this write-up
├── README.md        # About this case study
└── keygen.py        # Python keygen
```

## Disclaimer

This analysis was performed for educational purposes on a crackme that was published for reverse engineering practice. No commercial software was modified or distributed. Use these techniques only on software you own or have written permission to test.

## Author

**Divya** - B.Tech CSE (Cybersecurity), Geeta University
[LinkedIn](https://linkedin.com/in/divya-rana-cs) | [GitHub](https://github.com/Divya-Rana-CSE)
