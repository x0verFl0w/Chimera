// Heaven's Gate — MITRE T1055.014
//
// A 32-bit process running under WOW64 has TWO ntdll.dll modules mapped:
//   - 32-bit ntdll (at SysWOW64, hooked by 32-bit EDR DLL)
//   - 64-bit ntdll (at System32, often UNHOOKED by EDRs that focus on 32-bit)
//
// The CPU can switch from 32-bit to 64-bit mode via a far JMP to segment 0x33.
// Once in 64-bit mode, we can call the 64-bit ntdll stubs which bypass the
// 32-bit hook layer entirely.
//
// This file contains the 64-bit invariant parts. The 32-bit call site would
// emit the far JMP with segment selector 0x33 to enter 64-bit mode, then
// execute 64-bit ntdll calls, then far JMP back to segment 0x23.
//
// Reference: Alex Ionescu — WOW64 internals; Roger Orr — Heaven's Gate

#include "common.h"

int cmd_heavens_gate(int argc, char** argv) {
    (void)argc; (void)argv;

#ifdef _M_X64
    ch_warn("Heaven's Gate applies to 32-bit processes on 64-bit Windows.");
    ch_warn("This binary is 64-bit — the technique is not applicable.");
    ch_info("To demonstrate: compile this as x86 and run on x64 Windows.");
    ch_info("A 32-bit process would:");
    ch_info("  1. Locate 64-bit ntdll via PEB64 (offset 0x60 under WOW64).");
    ch_info("  2. Resolve 64-bit export of desired Nt* function.");
    ch_info("  3. Far JMP 0x33:<64bit_target> to switch CPU to 64-bit mode.");
    ch_info("  4. Execute 64-bit syscall (unhooked by 32-bit EDR DLL).");
    ch_info("  5. Far RET / JMP 0x23:<32bit_return> to return.");
#else
    ch_info("32-bit process detected — Heaven's Gate is applicable.");
    ch_info("Locating 64-bit ntdll via PEB64...");
    // Real implementation would:
    //   mov eax, fs:[0x30]    ; 32-bit PEB
    //   then walk to 64-bit PEB at offset and resolve 64-bit ntdll base,
    //   parse its 64-bit PE headers, resolve NtAllocateVirtualMemory export,
    //   then far-jump 0x33 into that address.
    ch_warn("Full implementation requires inline x86 assembly for the far jmp (0xEA prefix).");
    ch_info("This scaffold identifies the technique and demonstrates detection surface.");
#endif

    ch_info("Detection: EDR should flag far JMP 0xEA opcodes with segment selector 0x33 in user code.");
    return 0;
}
