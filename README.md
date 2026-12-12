# Reverse Engineering Analysis: `meteor_dev's keygen #1`

Static and dynamic reverse engineering analysis of **`meteor_dev's keygen #1`** (`Crackme.exe`), a 64-bit Windows C++ console challenge from [crackmes.one](https://crackmes.one). I identified and bypassed a direct PEB `BeingDebugged` anti-debugging check in x64dbg, reversed the username-to-serial validation algorithm in IDA, and implemented a standalone Python keygen.

---

## Target & Tools
* **Target:** `Crackme.exe` — Windows x86-64 PE32+ (`21.00 KB`, MSVC `[LTCG/C++]`, unpacked)
* **Tools Used:** Detect It Easy (triage & entropy), IDA Free (static disassembly), x64dbg (dynamic debugging & anti-debug bypass), Python 3 (keygen)

---

## Key Findings
1. **Anti-Debugging (`0x1400012BC` / RVA `0x12BC`):** Reads `gs:[60h]` (`PEB->BeingDebugged`) directly without importing `IsDebuggerPresent` and exits with `"Debugger detected! clossing :3"` if a debugger is attached. Bypassed in x64dbg via an in-memory jump patch (`jmp 0x1400012F5` / `EB 2A`).
2. **Obfuscated Stack Strings (`0x1400012F8`):** Constructs a 22-byte stack buffer of immediate constants and decodes it at runtime by XORing each byte with `0x55`.
3. **Validation Logic:** Initializes an accumulator to `0x539` (`1337`), adds `(ord(username[i]) ^ 0x2A) * (i + 1)` for each character, and compares the result against the entered integer serial key.

---

## Python Keygen (`keygen.py`)
```python
def generate_key(username: str) -> int:
    acc = 0x539  # 1337
    for i, ch in enumerate(username):
        acc += (ord(ch) ^ 0x2A) * (i + 1)
    return acc

if __name__ == "__main__":
    username = input("Enter username: ").strip()
    print(f"Generated serial key: {generate_key(username)}")
