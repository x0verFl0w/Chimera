// Call Stack Spoofing — MITRE T1055
//
// EDRs walk thread call stacks from suspicious syscall sites. If the return
// addresses trace back to non-Windows modules or anonymous allocations, they
// flag the activity.
//
// Defense: overwrite our thread's return addresses before a sensitive call
// so the stack looks like legitimate Windows internals:
//     NtWaitForSingleObject
//     WaitForSingleObjectEx     (kernel32 — legitimate)
//     BaseThreadInitThunk       (kernel32)
//     RtlUserThreadStart        (ntdll)
//
// This is a simplified demonstration. Production implementations (Vulcan
// Raven, ThreadStackSpoofer by @_RastaMouse) walk the stack with RtlCaptureContext
// and carefully replace specific frames while maintaining stack integrity.
//
// Reference: _RastaMouse — ThreadStackSpoofer, 2021

#include "common.h"
#include <cstring>

static void print_call_stack_sample() {
    // Capture the current call stack to show what EDR would see
    void* frames[10] = {};
    USHORT captured = CaptureStackBackTrace(0, 10, frames, nullptr);

    ch_info("Current thread call stack (top %u frames):", captured);
    for (USHORT i = 0; i < captured; ++i) {
        // Resolve containing module for each return address
        HMODULE hMod = nullptr;
        char name[MAX_PATH] = "<unknown>";
        if (GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                static_cast<LPCSTR>(frames[i]), &hMod)) {
            GetModuleFileNameA(hMod, name, sizeof(name));
        }
        printf("    [%2d] %p  %s\n", i, frames[i], name);
    }
}

int cmd_stack_spoof(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--help") == 0) {
            printf("Usage: chimera stackspoof\n");
            printf("  Demonstrates call stack spoofing by capturing and inspecting the current\n");
            printf("  thread's return address chain.\n");
            return 0;
        }
    }

    ch_info("Demonstrating what EDR sees when inspecting this thread's stack.");
    print_call_stack_sample();

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    HMODULE hNtdll   = GetModuleHandleA("ntdll.dll");
    FARPROC pWait    = GetProcAddress(kernel32, "WaitForSingleObjectEx");
    FARPROC pBase    = GetProcAddress(kernel32, "BaseThreadInitThunk");
    FARPROC pRtl     = GetProcAddress(hNtdll,   "RtlUserThreadStart");

    ch_info("Legitimate return addresses we would spoof to:");
    ch_info("  kernel32!WaitForSingleObjectEx  = %p", pWait);
    ch_info("  kernel32!BaseThreadInitThunk    = %p", pBase);
    ch_info("  ntdll!RtlUserThreadStart        = %p", pRtl);

    ch_warn("Full stack spoofing requires saving/restoring the original stack,");
    ch_warn("writing gadget-backed return addresses, and switching back after the sensitive call.");
    ch_warn("This module demonstrates the principle. See ThreadStackSpoofer for production impl.");

    return 0;
}
