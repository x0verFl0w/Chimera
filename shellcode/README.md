# Shellcode Directory

Place raw shellcode binaries here for use with techniques that require a
payload. Commands expecting shellcode:

- `chimera stomp --payload shellcode/my_payload.bin`
- `chimera hollow --payload shellcode/my_pe.exe`
- `chimera reflective --dll shellcode/my_agent.dll`

## Generating test shellcode

A harmless calc.exe popper is the standard EDR validation payload. Generate
it with msfvenom:

```bash
msfvenom -p windows/x64/exec CMD=calc.exe -f raw -o calc.bin
```

Or with donut for PE -> shellcode conversion:

```bash
donut -i mytool.exe -o payload.bin
```

## Authorization reminder

Only place payloads here that you have authorization to deploy in the scope
of your engagement. See ../LEGAL.md.
