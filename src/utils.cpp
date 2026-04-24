// Chimera — Utility implementations

#include "common.h"
#include <cstdarg>
#include <iostream>
#include <string>
#include <fstream>

static HANDLE gConsole = GetStdHandle(STD_OUTPUT_HANDLE);

static void set_color(WORD attr) {
    SetConsoleTextAttribute(gConsole, attr);
}

void ch_banner() {
    set_color(FOREGROUND_RED | FOREGROUND_INTENSITY);
    std::cout << R"(
   ______ __   __ ____  __  ___ ______ ____     ___
  / ____// /  / //  _/ /  |/  // ____// __ \   /   |
 / /    / /__/ / / /  / /|_/ // __/  / /_/ /  / /| |
/ /___ / __  / _/ /  / /  / // /___ / _, _/  / ___ |
\____//_/ /_/ /___/ /_/  /_//_____//_/ |_|  /_/  |_|
)" << "\n";
    set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    std::cout << "   EDR/AV Evasion Toolkit  v" << CHIMERA_VERSION
              << "   |   Authorized Use Only\n\n";
}

static void vprint(WORD color, const char* prefix, const char* fmt, va_list ap) {
    set_color(color);
    std::printf("%s ", prefix);
    set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    std::vprintf(fmt, ap);
    std::printf("\n");
}

void ch_ok(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vprint(FOREGROUND_GREEN | FOREGROUND_INTENSITY, "[+]", fmt, ap);
    va_end(ap);
}
void ch_err(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vprint(FOREGROUND_RED | FOREGROUND_INTENSITY, "[-]", fmt, ap);
    va_end(ap);
}
void ch_warn(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vprint(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY, "[!]", fmt, ap);
    va_end(ap);
}
void ch_info(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vprint(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY, "[i]", fmt, ap);
    va_end(ap);
}

void ch_hex(const void* data, size_t len, const char* label) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    if (label) std::printf("    %s: ", label);
    for (size_t i = 0; i < len; ++i) {
        std::printf("%02X ", bytes[i]);
        if ((i + 1) % 16 == 0 && i + 1 < len) std::printf("\n              ");
    }
    std::printf("\n");
}

std::vector<uint8_t> ch_read_file(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return {};
    std::streamsize size = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(size);
    if (!f.read(reinterpret_cast<char*>(buf.data()), size)) return {};
    return buf;
}

PIMAGE_SECTION_HEADER ch_find_section(LPVOID image_base, const char* name) {
    auto* dos = static_cast<PIMAGE_DOS_HEADER>(image_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(static_cast<BYTE*>(image_base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (std::strncmp(reinterpret_cast<const char*>(sec->Name), name, 8) == 0) {
            return sec;
        }
    }
    return nullptr;
}

FARPROC ch_resolve(HMODULE mod, const char* name) {
    if (!mod) return nullptr;
    return GetProcAddress(mod, name);
}

bool ch_authorization_prompt() {
    set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    std::cout << "\n================================================================\n";
    std::cout << "  AUTHORIZED USE ONLY\n";
    std::cout << "  This tool executes EDR/AV evasion techniques. Use without\n";
    std::cout << "  written authorization may violate CFAA, CMA, and equivalent\n";
    std::cout << "  computer misuse laws. Ensure you have signed RoE on file.\n";
    std::cout << "================================================================\n";
    set_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    std::cout << "\n  Confirm you have written authorization for this target [y/N]: ";
    std::string response;
    std::getline(std::cin, response);
    return !response.empty() && (response[0] == 'y' || response[0] == 'Y');
}
