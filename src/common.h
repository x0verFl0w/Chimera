// Chimera — Shared declarations
// Authorized red team use only.

#pragma once

#include <windows.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>

#define CHIMERA_VERSION "1.0"

// ── Console output helpers ──────────────────────────────────────────────────
void ch_banner();
void ch_ok(const char* fmt, ...);
void ch_err(const char* fmt, ...);
void ch_warn(const char* fmt, ...);
void ch_info(const char* fmt, ...);
void ch_hex(const void* data, size_t len, const char* label = nullptr);

// ── File and PE helpers ─────────────────────────────────────────────────────
std::vector<uint8_t> ch_read_file(const std::wstring& path);
PIMAGE_SECTION_HEADER ch_find_section(LPVOID image_base, const char* name);
FARPROC ch_resolve(HMODULE mod, const char* name);

// ── Technique entry points ──────────────────────────────────────────────────
int cmd_amsi(int argc, char** argv);
int cmd_etw(int argc, char** argv);
int cmd_unhook(int argc, char** argv);
int cmd_syscalls(int argc, char** argv);
int cmd_hollow(int argc, char** argv);
int cmd_reflective(int argc, char** argv);
int cmd_ghost(int argc, char** argv);
int cmd_ppid(int argc, char** argv);
int cmd_stomp(int argc, char** argv);
int cmd_sleep_obf(int argc, char** argv);
int cmd_stack_spoof(int argc, char** argv);
int cmd_heavens_gate(int argc, char** argv);

// ── NT definitions not in winternl.h ────────────────────────────────────────
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

typedef NTSTATUS(NTAPI* pNtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS(NTAPI* pNtCreateSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                          PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS(NTAPI* pNtMapViewOfSection)(HANDLE, HANDLE, PVOID*, ULONG_PTR,
                                             SIZE_T, PLARGE_INTEGER, PSIZE_T,
                                             DWORD, ULONG, ULONG);

// ── Authorization check ─────────────────────────────────────────────────────
bool ch_authorization_prompt();
