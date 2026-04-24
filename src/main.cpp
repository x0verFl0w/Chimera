// Chimera — CLI entry point
// Authorized red team use only.

#include "common.h"
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unordered_map>

struct Command {
    const char* name;
    const char* summary;
    int (*func)(int argc, char** argv);
    const char* usage;
};

static Command g_commands[] = {
    {"amsi",        "Patch amsi.dll!AmsiScanBuffer to return clean",
                    cmd_amsi,        "chimera amsi [--method ret|clean|context]"},
    {"etw",         "Patch ntdll!EtwEventWrite to silence ETW telemetry",
                    cmd_etw,         "chimera etw [--method ret|nttrace]"},
    {"unhook",      "Restore ntdll .text from a fresh disk copy",
                    cmd_unhook,      "chimera unhook [--source disk|knowndlls] [--target path.dll]"},
    {"syscalls",    "Demonstrate direct and indirect syscalls",
                    cmd_syscalls,    "chimera syscalls [--mode direct|indirect] [--test]"},
    {"hollow",      "Process hollowing — replace suspended process image",
                    cmd_hollow,      "chimera hollow --target <exe> --payload <file.bin>"},
    {"reflective",  "Reflective DLL injection into this process",
                    cmd_reflective,  "chimera reflective --dll <dll_path>"},
    {"ghost",       "Process Ghosting — delete-pending image execution",
                    cmd_ghost,       "chimera ghost --payload <exe>"},
    {"ppid",        "PPID spoofing — launch process under chosen parent",
                    cmd_ppid,        "chimera ppid --parent <exe_name> --child <exe>"},
    {"stomp",       "Module stomping — overwrite legitimate DLL .text",
                    cmd_stomp,       "chimera stomp --module <dll_to_stomp> --payload <file.bin>"},
    {"sleep",       "Sleep obfuscation — encrypt memory during sleep (Ekko-lite)",
                    cmd_sleep_obf,   "chimera sleep --duration <seconds>"},
    {"stackspoof",  "Call stack spoofing demonstration",
                    cmd_stack_spoof, "chimera stackspoof"},
    {"heavensgate", "Heaven's Gate — switch 32→64 bit for unhooked syscalls",
                    cmd_heavens_gate,"chimera heavensgate"},
};

static const size_t kCommandCount = sizeof(g_commands) / sizeof(g_commands[0]);

static void print_help() {
    printf("Usage: chimera <command> [options]\n\n");
    printf("Commands:\n");
    for (size_t i = 0; i < kCommandCount; ++i) {
        printf("  %-14s %s\n", g_commands[i].name, g_commands[i].summary);
    }
    printf("\nGlobal options:\n");
    printf("  --help, -h          Show this help\n");
    printf("  --skip-auth         Skip authorization prompt (scripted runs)\n");
    printf("  --list              List all techniques with MITRE IDs\n");
    printf("  --menu              Interactive menu\n");
    printf("\nExamples:\n");
    printf("  chimera amsi\n");
    printf("  chimera etw --method ret\n");
    printf("  chimera unhook --source disk\n");
    printf("  chimera hollow --target C:\\Windows\\System32\\notepad.exe --payload payload.bin\n");
    printf("\nRun any command with --help for detailed usage.\n");
}

static void print_list() {
    printf("\n %-14s %-12s %s\n", "Technique", "MITRE ID", "Description");
    printf(" %-14s %-12s %s\n", "---------", "--------", "-----------");
    printf(" %-14s %-12s %s\n", "amsi",        "T1562.001", "AMSI bypass via AmsiScanBuffer patching");
    printf(" %-14s %-12s %s\n", "etw",         "T1562.006", "ETW patching — EtwEventWrite silencing");
    printf(" %-14s %-12s %s\n", "unhook",      "T1562.001", "NTDLL unhooking (disk and KnownDlls sources)");
    printf(" %-14s %-12s %s\n", "syscalls",    "T1106",     "Direct / indirect syscalls");
    printf(" %-14s %-12s %s\n", "hollow",      "T1055.012", "Process hollowing");
    printf(" %-14s %-12s %s\n", "reflective",  "T1055.001", "Reflective DLL injection");
    printf(" %-14s %-12s %s\n", "ghost",       "T1055.013", "Process ghosting");
    printf(" %-14s %-12s %s\n", "ppid",        "T1134.004", "Parent PID spoofing");
    printf(" %-14s %-12s %s\n", "stomp",       "T1055",     "Module stomping");
    printf(" %-14s %-12s %s\n", "sleep",       "T1027.011", "Sleep obfuscation (Ekko-lite)");
    printf(" %-14s %-12s %s\n", "stackspoof",  "T1055",     "Call stack spoofing");
    printf(" %-14s %-12s %s\n", "heavensgate", "T1055.014", "Heaven's Gate 32->64 transition");
    printf("\n");
}

static int run_menu() {
    while (true) {
        printf("\n ───── Chimera Techniques ─────\n\n");
        for (size_t i = 0; i < kCommandCount; ++i) {
            printf("  [%2zu] %-14s %s\n", i + 1, g_commands[i].name, g_commands[i].summary);
        }
        printf("  [ 0] Exit\n\n Select: ");
        std::string sel;
        std::getline(std::cin, sel);
        if (sel.empty()) continue;
        int choice = std::atoi(sel.c_str());
        if (choice == 0) return 0;
        if (choice < 1 || choice > (int)kCommandCount) {
            ch_err("Invalid selection.");
            continue;
        }
        printf("\n Usage: %s\n Extra args (enter on blank line to run): ", g_commands[choice - 1].usage);
        std::string extra;
        std::getline(std::cin, extra);

        std::vector<std::string> tokens;
        tokens.push_back(g_commands[choice - 1].name);
        size_t pos = 0;
        while (pos < extra.size()) {
            while (pos < extra.size() && isspace((unsigned char)extra[pos])) ++pos;
            size_t start = pos;
            while (pos < extra.size() && !isspace((unsigned char)extra[pos])) ++pos;
            if (pos > start) tokens.emplace_back(extra.substr(start, pos - start));
        }
        std::vector<char*> argv_vec;
        for (auto& t : tokens) argv_vec.push_back(&t[0]);
        printf("\n");
        g_commands[choice - 1].func((int)argv_vec.size(), argv_vec.data());
    }
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    ch_banner();

    if (argc < 2) { print_help(); return 0; }

    bool skip_auth = false;
    bool show_menu = false;
    std::vector<char*> filtered;
    filtered.push_back(argv[0]);
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            if (i == 1) { print_help(); return 0; }
            filtered.push_back(argv[i]);
        } else if (std::strcmp(argv[i], "--skip-auth") == 0) {
            skip_auth = true;
        } else if (std::strcmp(argv[i], "--list") == 0) {
            print_list(); return 0;
        } else if (std::strcmp(argv[i], "--menu") == 0) {
            show_menu = true;
        } else {
            filtered.push_back(argv[i]);
        }
    }

    if (!skip_auth) {
        if (!ch_authorization_prompt()) {
            ch_err("Authorization not confirmed. Exiting.");
            return 1;
        }
    }

    if (show_menu) return run_menu();

    if (filtered.size() < 2) { print_help(); return 0; }

    const char* cmd = filtered[1];
    for (size_t i = 0; i < kCommandCount; ++i) {
        if (std::strcmp(cmd, g_commands[i].name) == 0) {
            return g_commands[i].func((int)filtered.size() - 1, filtered.data() + 1);
        }
    }

    ch_err("Unknown command: %s", cmd);
    print_help();
    return 1;
}
