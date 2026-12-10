# CherryPak (public educational build)
This release uses a usermode process-memory backend.
This is a PLACEHOLDER please replace with your own logic and Driver
and replace Memory.cpp and Memory.h.
No kernel driver is included.

CherryPak is a project that studies Dead By Daylights Pak
loading and signature checks work. This Includes - process discovery
, PE parsing, IDA-style signature scanning, and runtime code
patches.

## What the code does

1. **Find the game process** with a Toolhelp32 process snapshot
   (`FindGameProcess` / `bananas::c_process_memory::find_process_id`).
2. **Open the process** with `OpenProcess` and keep the handle for the rest of
   the session.
3. **Locate the main module** with a Toolhelp32 module snapshot and parse its PE
   headers to get `SizeOfImage` and the `.text` range.
4. **Scan for byte signatures** in `.text` using an IDA-style pattern parser.
   `?` and `??` are wildcards.
5. **Patch the matches** with `VirtualProtectEx` + `WriteProcessMemory`, restore
   the original page protection, and call `FlushInstructionCache`.
6. **PAK housekeeping** (runs automatically before memory access) renames mod
   PAKs in `Content\Paks` so their platform suffix (`-Windows`, `-EGS`,
   `-WinGDK`, `-GRDK`) matches the running build. It never overwrites an
   existing file and still runs if `OpenProcess` is denied.

The patch table in `findcall()` is tied to the game build this project was
developed against. After a game update, re-scan the executable and update the
signatures.

## Files

```text
CherryPak/
  OFPakBypass.cpp              main program and signature table
  Memory/
    Memory.h                   usermode process-memory interface
    Memory.cpp                 Toolhelp32 + ReadProcessMemory/WriteProcessMemory
  OFPakBypass.vcxproj          Visual Studio project
  OFPakBypass.vcxproj.filters
  README.md
  .gitignore
```

## Build

Requirements:

- Windows 10/11 x64
- Visual Studio 2022 or newer with the **Desktop development with C++** workload
- Windows SDK

Open `OFPakBypass.vcxproj` in Visual Studio, select **Release | x64**, and build.
```

The Release build uses the static CRT (`/MT`) and does not generate a PDB.

## Run

Start the game first, then run `CherryPak.exe`. The program waits for one of the
supported `DeadByDaylight-*-Shipping.exe` processes, applies the patch table,
and waits for a key press.

If `OpenProcess` fails with access denied, run the program as administrator.
Some games additionally protect their process against usermode access; this
public build intentionally does not bypass kernel-level protections.

## Important limitations

- This is a **learning/reference build**, not a cheat loader or a protected
  release. It has no driver.
- The signatures and patch bytes are version-specific. They will not work on a
  different game build without being updated.