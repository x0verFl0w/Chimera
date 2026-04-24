#!/usr/bin/env python3
"""
generate_shellcode.py — Helper to produce .bin payloads for Chimera demos

Wraps common payload generators (msfvenom, donut) and writes .bin files
directly into this directory so Chimera commands can reference them.

Usage:
    python generate_shellcode.py                      # default: calc.exe x64
    python generate_shellcode.py --arch x86           # 32-bit variant
    python generate_shellcode.py --cmd "notepad.exe"  # custom command
    python generate_shellcode.py --list               # show all canned recipes
    python generate_shellcode.py --pe path/to/tool.exe # donut: PE -> shellcode

Requires:
    msfvenom  — ships with Metasploit Framework (kali: sudo apt install metasploit-framework)
    donut     — optional; https://github.com/TheWover/donut
"""

import argparse
import subprocess
import sys
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))

# ── Canned recipes ────────────────────────────────────────────────────────────

RECIPES = {
    "calc_x64": {
        "desc": "Spawn calc.exe — standard EDR validation (x64)",
        "payload": "windows/x64/exec",
        "args": {"CMD": "calc.exe"},
        "out": "calc_x64.bin",
    },
    "calc_x86": {
        "desc": "Spawn calc.exe — standard EDR validation (x86)",
        "payload": "windows/x86/exec",
        "args": {"CMD": "calc.exe"},
        "out": "calc_x86.bin",
    },
    "msgbox_x64": {
        "desc": "Pop a MessageBox (x64) — zero side-effects",
        "payload": "windows/x64/messagebox",
        "args": {"TEXT": "Chimera EDR Test", "TITLE": "Red Team Validation"},
        "out": "msgbox_x64.bin",
    },
    "msgbox_x86": {
        "desc": "Pop a MessageBox (x86) — for Heaven's Gate / 32-bit tests",
        "payload": "windows/messagebox",
        "args": {"TEXT": "Chimera EDR Test", "TITLE": "Red Team Validation"},
        "out": "msgbox_x86.bin",
    },
    "notepad_x64": {
        "desc": "Spawn notepad.exe — alternative benign process",
        "payload": "windows/x64/exec",
        "args": {"CMD": "notepad.exe"},
        "out": "notepad_x64.bin",
    },
}


def check_tool(name: str) -> bool:
    return shutil.which(name) is not None


def run_msfvenom(payload: str, extra_args: dict, outfile: str) -> bool:
    if not check_tool("msfvenom"):
        print("[!] msfvenom not found. Install Metasploit Framework first.")
        print("    Kali: sudo apt install metasploit-framework")
        print("    Windows: https://windows.metasploit.com/")
        return False

    cmd = ["msfvenom", "-p", payload, "-f", "raw", "-o", outfile]
    for k, v in extra_args.items():
        cmd.append(f"{k}={v}")

    print(f"[*] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[!] msfvenom failed:\n{result.stderr}")
        return False

    size = os.path.getsize(outfile)
    print(f"[+] Written: {outfile}  ({size} bytes)")
    return True


def run_donut(pe_path: str, outfile: str) -> bool:
    if not check_tool("donut"):
        print("[!] donut not found. Build from: https://github.com/TheWover/donut")
        print("    Release binaries: https://github.com/TheWover/donut/releases")
        return False

    cmd = ["donut", "-i", pe_path, "-o", outfile]
    print(f"[*] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[!] donut failed:\n{result.stderr}")
        return False

    size = os.path.getsize(outfile)
    print(f"[+] Written: {outfile}  ({size} bytes)")
    return True


def dump_c_array(binfile: str) -> None:
    """Print shellcode bytes as a C array for embedding in source."""
    with open(binfile, "rb") as f:
        data = f.read()
    name = os.path.splitext(os.path.basename(binfile))[0].upper()
    print(f"\nunsigned char {name}[] = {{")
    for i, b in enumerate(data):
        if i % 16 == 0:
            print("    ", end="")
        print(f"0x{b:02x}", end="")
        if i < len(data) - 1:
            print(", ", end="")
        if (i + 1) % 16 == 0:
            print()
    print("\n};")
    print(f"size_t {name}_LEN = sizeof({name});")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list",   action="store_true", help="Show canned recipes")
    ap.add_argument("--recipe", default="calc_x64",  help="Canned recipe name (default: calc_x64)")
    ap.add_argument("--all",    action="store_true", help="Generate all canned recipes")
    ap.add_argument("--arch",   choices=["x64", "x86"], default="x64")
    ap.add_argument("--cmd",    default=None, help="Override CMD= arg for exec payloads")
    ap.add_argument("--pe",     default=None, help="Path to .exe/.dll for donut conversion")
    ap.add_argument("--out",    default=None, help="Override output filename")
    ap.add_argument("--dump-c", action="store_true", help="Print C array after generating")
    args = ap.parse_args()

    if args.list:
        print("\nAvailable canned recipes:\n")
        for name, r in RECIPES.items():
            print(f"  {name:<20}  {r['desc']}")
        print()
        return

    if args.pe:
        outfile = args.out or os.path.join(HERE, "donut_payload.bin")
        run_donut(args.pe, outfile)
        if args.dump_c:
            dump_c_array(outfile)
        return

    if args.all:
        for name, recipe in RECIPES.items():
            outfile = os.path.join(HERE, recipe["out"])
            run_msfvenom(recipe["payload"], recipe["args"], outfile)
        return

    recipe = RECIPES.get(args.recipe)
    if not recipe:
        print(f"[!] Unknown recipe '{args.recipe}'. Use --list to see options.")
        sys.exit(1)

    extra = dict(recipe["args"])
    if args.cmd:
        extra["CMD"] = args.cmd

    outfile = args.out or os.path.join(HERE, recipe["out"])
    ok = run_msfvenom(recipe["payload"], extra, outfile)

    if ok and args.dump_c:
        dump_c_array(outfile)


if __name__ == "__main__":
    main()
