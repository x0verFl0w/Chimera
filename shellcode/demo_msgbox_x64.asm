; demo_msgbox_x64.asm — MessageBox PIC shellcode (x64)
;
; A zero-side-effect alternative to calc.exe.  Pops a dialog box using
; MessageBoxA from user32.dll, then returns cleanly.
;
; Technique walkthrough:
;   1. Find kernel32 via PEB walk (same ROR13 hash approach as demo_calc_x64)
;   2. Resolve LoadLibraryA from kernel32 exports
;   3. Call LoadLibraryA("user32.dll") to ensure user32 is mapped
;   4. Resolve MessageBoxA from user32 exports
;   5. Call MessageBoxA(NULL, text, title, MB_OK)
;
; The ROR13 hash values used here:
;   kernel32.dll   = 0x6A4ABC5B
;   LoadLibraryA   = 0xEC0E4E8E
;   user32.dll str  (embedded directly, not hashed)
;   MessageBoxA    = 0xBC4DA2A8
;
; Build (in x64 Native Tools Command Prompt):
;   ml64 /c demo_msgbox_x64.asm /Fo demo_msgbox_x64.obj
;   link /subsystem:console /entry:shellcode_entry /nodefaultlib demo_msgbox_x64.obj
;
; Blue Team detection signals:
;   - PEB walk at gs:[0x60] from non-image memory (signatures exist)
;   - LoadLibraryA("user32") call from non-module region
;   - MessageBox pop from thread that has no import table
;   - NULL HWND + no parent window → spawned from injection

.code

shellcode_entry PROC
    cld
    sub     rsp, 48h                ; shadow space + local storage

    ; ---- Step 1: find kernel32 base ----
    xor     rax, rax
    mov     rax, gs:[rax+60h]       ; PEB
    mov     rax, [rax+18h]          ; Ldr
    mov     rax, [rax+20h]          ; InMemoryOrderModuleList.Flink
    mov     rax, [rax]              ; skip current image
    mov     rax, [rax]              ; skip ntdll
    mov     rbx, [rax+20h]          ; RBX = kernel32 base

    ; ---- Step 2: resolve LoadLibraryA (hash 0xEC0E4E8E) ----
    mov     rsi, rbx
    call    find_export             ; RCX = hash in, RAX = VA out
    dd      0EC0E4E8Eh              ; LoadLibraryA ROR13 hash
    mov     r12, rax                ; R12 = LoadLibraryA

    ; ---- Step 3: LoadLibraryA("user32.dll") ----
    lea     rcx, [rip + user32_str]
    call    r12
    mov     r13, rax                ; R13 = user32.dll base

    ; ---- Step 4: resolve MessageBoxA (hash 0xBC4DA2A8) ----
    mov     rsi, r13
    call    find_export
    dd      0BC4DA2A8h              ; MessageBoxA ROR13 hash
    mov     r14, rax                ; R14 = MessageBoxA

    ; ---- Step 5: MessageBoxA(NULL, text, title, MB_OK) ----
    xor     rcx, rcx                ; hWnd = NULL
    lea     rdx, [rip + msg_text]   ; lpText
    lea     r8,  [rip + msg_title]  ; lpCaption
    xor     r9d, r9d                ; uType = MB_OK
    call    r14

    add     rsp, 48h
    ret

; ---- find_export: ROR13 hash-based export resolver ----
; Input:  RSI = module base, [return address] = hash dword
; Output: RAX = VA of matching function, advances past the hash
find_export PROC
    pop     rdi                     ; RDI = pointer to hash dword
    mov     eax, [rdi]              ; EAX = target hash
    add     rdi, 4                  ; advance past hash
    push    rdi                     ; push as new return address

    ; parse PE export directory
    xor     rcx, rcx
    mov     ecx, [rsi+3Ch]
    add     rcx, rsi
    mov     eax, [rcx+88h]
    add     rax, rsi                ; IMAGE_EXPORT_DIRECTORY
    mov     r8d,  [rax+18h]         ; NumberOfNames (loop count)
    mov     r9d,  [rax+20h]
    add     r9, rsi                 ; AddressOfNames
    mov     r10d, [rax+24h]
    add     r10, rsi                ; AddressOfNameOrdinals
    mov     r11d, [rax+1Ch]
    add     r11, rsi                ; AddressOfFunctions
    mov     rbp, rax                ; save export dir VA
    pop     rax                     ; get target hash back into rax
    push    rax                     ; keep on stack

fe_loop:
    test    r8d, r8d
    jz      fe_fail
    dec     r8d

    mov     edi, [r9 + r8*4]
    add     rdi, rsi                ; name string VA
    xor     eax, eax
fe_hash:
    movsx   edx, byte ptr [rdi]
    test    dl, dl
    jz      fe_check
    ror     eax, 13
    add     eax, edx
    inc     rdi
    jmp     fe_hash
fe_check:
    cmp     eax, [rsp]              ; compare against saved target hash
    jne     fe_loop

    ; match — resolve VA
    movzx   eax, word ptr [r10 + r8*2]
    mov     eax, [r11 + rax*4]
    add     rax, rsi
    pop     rdx                     ; clean stack (discard saved hash)
    ret

fe_fail:
    pop     rax
    xor     rax, rax                ; return NULL on failure
    ret
find_export ENDP

user32_str  db  "user32.dll", 0
msg_text    db  "Chimera EDR Validation — shellcode executed successfully.", 0
msg_title   db  "Chimera Red Team Demo", 0

shellcode_entry ENDP
END
