# KPP-Phantom

> **EDUCATIONAL AND AUTHORIZED SECURITY RESEARCH USE ONLY**
>
> KPP-Phantom is a Windows kernel-internals research tool published for
> **education and authorised security testing** — to study how the kernel's
> callback registries work and how callback neutralisation interacts with
> PatchGuard (KPP) and kernel code-integrity rules on x64 Windows.
>
> - Use it **only** on systems you own or have explicit written authorisation
>   to test: disposable lab VMs, CTFs, coursework, or your own research rig.
> - Do **not** deploy it on production machines, other people's systems, or
>   any environment you do not own or administer.
> - This is a kernel driver that modifies executable kernel code. It can crash
>   or destabilise the machine, and may conflict with Secure Boot, HVCI/VBS,
>   PatchGuard, anti-cheat, or EDR software. **Snapshot the VM first.**
> - You are solely responsible for complying with all applicable laws,
>   software licences, and terms of service. The author and contributors
>   accept no liability for misuse, damage, data loss, or legal consequences.
> - Provided **"as is"**, without warranty of any kind, express or implied,
>   under the MIT License. By building, loading, or using this software you
>   accept these terms.

---

`KPP-Phantom` is a Windows x64 kernel-internals project: a WDM driver + Rust
user-mode CLI that (1) enumerates the kernel's registered notification and
handle callbacks and (2) **neutralises** them without writing anything
PatchGuard (KPP) checksums.

The enumeration half resolves the undocumented registries at runtime from the
running `ntoskrnl.exe` image (PE export table, `.pdata` function ranges,
instruction byte scanning), never from hard-coded build offsets.

The neutralisation half has two styles:

- **Ghost mode (default, `hide` / `hide --ghost`)** — leaves every callback
  pointer in the notify arrays and pool blocks untouched and disarms the
  callback entry itself: `C3` (`ret`) for void callbacks, `33 C0 C3`
  (`xor eax,eax; ret`) for Ob pre-operation callbacks. Writes go through a
  writable MDL alias of the code page, never through CR0.WP. Because the
  pointers stay bit-identical, callback-list baseline/diff detectors read a
  clean table while the callbacks never execute.
- **Pointer swap (`--own`, `--nt`)** — rewrites the `Function` pointer inside
  each callback's `NonPagedPoolNx` block (`KppStub*` inside this driver, or a
  real `xor eax,eax; ret` function in `ntoskrnl.exe`). Useful for comparing
  what baseline-diff scanners see; a pointer swap is visible to them.

Both styles are recorded, read-back verified, and reversible; `DriverUnload`
restores everything before the image goes away.

---

## What it enumerates

| Registry | Registered by | Located via |
|---|---|---|
| `PspCreateProcessNotifyRoutine` (64 slots) | `PsSetCreateProcessNotifyRoutine[Ex/Ex2]` | `PsSetCreateProcessNotifyRoutine` trampoline → internal worker → RIP-relative `lea` to `.data` array |
| `PspCreateThreadNotifyRoutine` (64 slots) | `PsSetCreateThreadNotifyRoutine[Ex]` | `PsSetCreateThreadNotifyRoutine` trampoline → internal worker → `lea` |
| `PspLoadImageNotifyRoutine` (64 slots) | `PsSetLoadImageNotifyRoutine[Ex]` | `PsSetLoadImageNotifyRoutineEx` body → `lea` |
| Per-`OBJECT_TYPE` `CallbackList` at `+0xC8` | `ObRegisterCallbacks` | Exported `*Type` data variables (e.g. `PsProcessType`, `PsThreadType`) → `POBJECT_TYPE` → `TypeInfo.ObjectTypeFlags & 0x40` → walk `CallbackList` |
| `IopFsRegistrationChangeList` | `IoRegisterFsRegistrationChange[MountAware]` | Intersection of RIP-relative `lea` targets in `IoRegisterFsRegistrationChangeMountAware` and `IoUnregisterFsRegistrationChange` |

Every table is documented in `driver/kpp_ioctl.h` and mirrored byte-for-byte in
`cli/src/abi.rs` (compile-time size assertions on both sides).

---

## Project structure

```
KPP-Phantom/
├── build.ps1                      # cl/link + cargo build driver & CLI
├── LICENSE
├── driver/
│   ├── driver.c                   # DriverEntry, unload, IRP dispatch, IOCTLs
│   ├── hide.c                     # ghost entry disarm + pointer swap, reversible patch store
│   ├── hide.h
│   ├── callbacks.c                # table resolvers + read-only enumerators
│   ├── callbacks.h
│   ├── resolve.c                  # ntoskrnl discovery, PE/export/.pdata, safe reads, byte scans
│   ├── resolve.h
│   └── kpp_ioctl.h                # shared kernel/user ABI
├── cli/
│   ├── Cargo.toml                 # zero external crates
│   └── src/
│       ├── main.rs                # command dispatch + table output
│       ├── abi.rs                 # kernel/user ABI mirror + tests
│       ├── modules.rs             # EnumDeviceDrivers-based module resolution
│       └── winapi.rs              # minimal Win32 FFI + service control
├── scripts/
│   └── sign-test.ps1              # self-signed cert + test-signing helper
└── README.md
```

---

## Build

Requirements: MSVC x64 build tools (`cl.exe`, `link.exe`, headers/libs), WDK 10
kernel headers + libs (tested with 10.0.26100.0), Rust toolchain with the
`x86_64-pc-windows-msvc` target. No WDK Visual Studio workload/MSBuild is
required — `build.ps1` sets `INCLUDE`/`LIB`/`PATH` itself.

```powershell
cd <path-to-KPP-Phantom>
.\build.ps1
```

Outputs:

```
build\KppPhantom.sys        # WDM driver, /W4 /WX clean
build\KppPhantom.pdb
build\kpp-cli.exe           # Rust client
```

Driver compile flags: `/GS- /Gm- /Gy /Oi /O2 /W4 /WX /D_KERNEL_MODE /D_WIN64`
and kernel links `ntoskrnl.lib wdmsec.lib BufferOverflowK.lib libcntpr.lib`
(`/DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB`).

Run client tests with `cargo test --manifest-path cli\Cargo.toml`.

---

## Test-signing VM setup

The driver is unsigned. Use a **disposable x64 Windows 10/11 VM you own** with
test signing enabled; do not enable this on a production machine.

```powershell
# elevated PowerShell
.\scripts\sign-test.ps1 -CreateCert -InstallTrust
bcdedit /set testsigning on
# reboot, then (elevated):
.\build\kpp-cli.exe install ".\build\KppPhantom.sys"
.\build\kpp-cli.exe all
```

`kpp-cli install <path.sys>` creates a demand-start kernel service named
`KppPhantom` (`\??\<absolute path>`), starts it, and the diagnostic commands
talk to `\\.\KppPhantom` (device ACL: SYSTEM + Builtin Administrators only,
via `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`).

Manual alternative:

```powershell
sc.exe create KppPhantom type= kernel start= demand binPath= "\??\C:\path\KppPhantom.sys"
sc.exe start KppPhantom
```

Service control is built into the CLI: `install <path>`, `start`, `stop`,
`status`, `uninstall`.

To return a VM to normal: `.\build\kpp-cli.exe uninstall`, then
`bcdedit /deletevalue testsigning` and reboot.

---

## CLI usage

```
kpp-cli info                Driver interface: ntoskrnl base/size/build, resolved table addresses, Ob type count
kpp-cli notify              Process / thread / image notify callbacks (slot, callback, module+offset, context, block)
kpp-cli ob                  ObRegisterCallbacks operations (object type, altitude, operations, pre/post, context)
kpp-cli fs                  IoRegisterFsRegistrationChange callbacks (driver name, callback, module+offset)
kpp-cli all                 info + notify + ob + fs

kpp-cli hide                Ghost mode (default): disarm callback entries in place; pointers untouched
kpp-cli hide --ghost        Same as `hide` (entry disarm, pointers untouched)
kpp-cli hide --nt           Legacy pointer swap: point slots at a real ntoskrnl `xor eax,eax; ret`
kpp-cli hide --own          Legacy pointer swap: point slots at stubs inside this driver
kpp-cli restore             Restore every patched pointer and code head
kpp-cli restore-one <idx>   Restore one patch entry by index
kpp-cli patches             List recorded patches (field, original, replacement)

kpp-cli install <path.sys>  Install and start the kernel service
kpp-cli start|stop|status|uninstall
kpp-cli --help | --version
```

Kernel addresses are annotated from user mode with `K32EnumDeviceDrivers` /
`K32GetDeviceDriverBaseNameW` as `module.exe+0xoffset` (raw addresses for
anything that does not resolve to a loaded module).

### IOCTLs (all `METHOD_BUFFERED`, `FILE_READ_ACCESS`)

| Name | Function | Request | Response |
|---|---|---|---|
| `KPP_IOCTL_GET_INFO` | `0x800` | — | `KPP_INFO_RESPONSE` (88 bytes) |
| `KPP_IOCTL_ENUM_NOTIFY` | `0x801` | — | `KPP_NOTIFY_RESPONSE` (7,688 bytes) |
| `KPP_IOCTL_ENUM_OB` | `0x802` | — | `KPP_OB_RESPONSE` (15,880 bytes) |
| `KPP_IOCTL_ENUM_FS` | `0x803` | — | `KPP_FS_RESPONSE` (10,248 bytes) |
| `KPP_IOCTL_HIDE_NOTIFY` | `0x804` | optional `KPP_HIDE_REQUEST` (8 bytes) | `KPP_HIDE_RESPONSE` (20 bytes) |
| `KPP_IOCTL_HIDE_OB` | `0x805` | optional `KPP_HIDE_REQUEST` (8 bytes) | `KPP_HIDE_RESPONSE` (20 bytes) |
| `KPP_IOCTL_PATCH_STATUS` | `0x806` | — | `KPP_PATCH_RESPONSE` (8 + 384×40 bytes) |
| `KPP_IOCTL_RESTORE_ALL` | `0x807` | — | `KPP_HIDE_RESPONSE` (20 bytes) |
| `KPP_IOCTL_RESTORE_ONE` | `0x808` | `KPP_RESTORE_ONE_REQUEST` (8 bytes) | `KPP_HIDE_RESPONSE` (20 bytes) |

Codes are `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800+n, METHOD_BUFFERED, FILE_READ_ACCESS)`.
`KPP_HIDE_REQUEST.Mode` is `0 = own`, `1 = nt`, `2 = ghost` (the driver also
defaults to ghost when the input buffer is omitted).

### Neutralisation internals (`driver/hide.c`)

**Mode 0/1 — pool-level pointer swap (`--own` / `--nt`).** PatchGuard checksums
the static notify arrays and `PsLoadedModuleList`; it does not checksum the
`NonPagedPoolNx` blocks those arrays reference. This path rewrites only pointers
inside those pool blocks:

- `EX_CALLBACK_ROUTINE_BLOCK->Function` (`+0x08`) → `KppStubNotify` (`--own`) or
  the real ntoskrnl `xor eax,eax; ret` function (`--nt`)
- `OB` operation block `PreOperation` (`+0x28`) / `PostOperation` (`+0x30`) →
  `KppStubObPre` (returns `OB_PREOP_SUCCESS`) / `KppStubObPost`

A baseline-diff detector (one that snapshots the arrays' `Function` pointers at
load and compares on scan) sees this swap immediately.

**Mode 2 — ghost entry disarm (`--ghost`, default).** Never writes a callback
pointer, notify array slot, or `PsLoadedModuleList`. For each registered
callback, it rewrites the first instruction(s) of the callback entry itself:

| Callback kind | Entry bytes after patch | Meaning |
|---|---|---|
| Ps notify (process / thread / image), OB post-op (void) | `C3` | `ret` — returns immediately, body never runs |
| OB pre-operation (returns `OB_PREOP_CALLBACK_STATUS`) | `33 C0 C3` | `xor eax,eax; ret` → `OB_PREOP_SUCCESS` (0) |

The registered pointer stays bit-identical, so pointer-diff scanners read the
same `raw` slot, `block` and `Function` values as their baseline while the
callback is inert. The original 8-byte code head is stored in the patch table;
`restore` (and `DriverUnload`) put the exact original bytes back.

Entry writes go through a writable MDL alias of the target code page:
`IoAllocateMdl` → `MmProbeAndLockPages` (write access, read-access fallback) →
`MmMapLockedPagesSpecifyCache(MmNonCached)` → store → `MmUnmapLockedPages` →
`MmUnlockPages` → `IoFreeMdl`. **CR0.WP is never touched** (on a guest whose
hypervisor pins CR0.WP, `mov cr0` with WP cleared raises #GP). Stores are
1-byte for `C3` or one aligned 4-byte store for the `33 C0 C3` image (byte 3
preserved), so no other CPU can observe a torn instruction. The write is
SEH-guarded; if locking or mapping is refused (for example by HVCI/VBS) the
entry is counted in `failed`, nothing is written, and the driver keeps running.

**Patch records.** `patches` lists up to 384 records. Legacy pointer patches
carry `Kind = NOTIFY / OB_PRE / OB_POST` with `Field` = pointer field address,
`Original`/`Replacement` = pointer values. Ghost records carry
`Kind = ENTRY_RET / ENTRY_ZERO` with `Field` = callback entry address and
`Original`/`Replacement` = the 8-byte little-endian code head.

Safety invariants: never write NULL, never write outside a validated pool block
or kernel executable image code, original read first and read-back verified,
idempotent on re-run, all patches restored in `KppDriverUnload` before the
device is deleted. The device object is `\Device\KppPhantom`, symlink
`\DosDevices\KppPhantom`, win32 path `\\.\KppPhantom`.

---

## Kernel internals notes (Windows 10/11 x64)

### Notify arrays

```c
/* PspCreateProcessNotifyRoutine[64], PspCreateThreadNotifyRoutine[64],
   PspLoadImageNotifyRoutine[64] are arrays of EX_FAST_REFs;
   low 4 bits of each slot are a reference count. */
typedef struct _EX_CALLBACK_ROUTINE_BLOCK {
    /* +0x00 */ ULONG_PTR RundownRef;
    /* +0x08 */ PVOID     Function;
    /* +0x10 */ PVOID     Context;
} EX_CALLBACK_ROUTINE_BLOCK;
/* slot = raw & ~0xF; function = block->Function; context = block->Context */
```

- Arrays live in writable `.data` of `ntoskrnl.exe`; each has 64 slots.
- The exported `PsSet...NotifyRoutine` functions are tiny trampolines (`call`
  rel32) in front of the real worker (`PspSetCreateProcessNotifyRoutine`,
  `PspSetCreateThreadNotifyRoutine`). `resolve.c` follows those direct calls up
  to two levels and scans the `.pdata`-bounded function bodies for
  RIP-relative `lea` instructions (`REX.W 8D /r` with mod=00, rm=101).
- Candidates must point into a writable, non-executable `ntoskrnl` section,
  every non-zero slot must decode to a valid `EX_CALLBACK` block whose
  `Function` is a canonical kernel address, and the referencing function must
  contain the `cmp r32, 0x40` loop-bound pattern near the `lea`.
- The driver uses the same path on every build; no offsets are baked in.

### ObRegisterCallbacks

- `ObRegisterCallbacks` allocates an `OB_CALLBACK` block (version, operation
  count, `RegistrationContext` at `+0x08`, embedded `UNICODE_STRING Altitude`
  at `+0x10`) plus one `0x40`-byte operation block per `OB_OPERATION_REGISTRATION`.
- Operation blocks are linked into the target object type's
  `_OBJECT_TYPE.CallbackList` (`+0xC8`; `TypeLock` at `+0xB8`, `Key` at `+0xC0` —
  stable across Windows 10 19041 through Windows 11 24H2/25H2/26H2):

```
Operation block (+0x00 LIST_ENTRY, +0x10 Operations, +0x14 flags (bit0 active),
+0x18 OB_CALLBACK*, +0x20 POBJECT_TYPE, +0x28 PreOperation, +0x30 PostOperation)
```

- `ObRegisterCallbacks` requires `OBJECT_TYPE.TypeInfo.ObjectTypeFlags (+0x42)`
  bit `0x40` to be set. The driver scans exported data symbols whose names end
  in `Type` (e.g. `PsProcessType`, `PsThreadType`, `ExDesktopObjectType`,
  `ExWindowStationObjectType`, ...), dereferences the exported `POBJECT_TYPE *`,
  applies the same flag test, validates the `CallbackList` head, and walks it.
  The object type name is read from `OBJECT_TYPE.Name` (`+0x10`).

### IoRegisterFsRegistrationChange

- `IopFsRegistrationChangeList` is an unexported `LIST_ENTRY` in `ntoskrnl` `.data`.
- Entry layout (0x20-byte pool allocation, `ExAllocatePool2` tag `'Iofs'`):
  `+0x00 LIST_ENTRY`, `+0x10 PDRIVER_OBJECT`, `+0x18` callback function.
- The driver resolves the list head as the RIP-relative `lea` target shared by
  `IoRegisterFsRegistrationChangeMountAware` and
  `IoUnregisterFsRegistrationChange` that also passes `LIST_ENTRY` back-link
  validation (the shared push lock fails that test).
- Entry driver names come from `DRIVER_OBJECT.DriverName` (`UNICODE_STRING`).

### KPP / PatchGuard safety and detection surfaces

- The read-only IOCTLs (`GET_INFO`, `ENUM_*`) have **no write path** to any
  kernel data: no array writes, no hooks, no SSDT/IAT patching, no
  `CRITICAL_STRUCTURE` touches.
- The notify arrays, `PsLoadedModuleList`, IDT/GDT, SSDT, and all MSRs are
  never written in any mode.
- Pointer modes (`--own`, `--nt`) write only `NonPagedPoolNx` callback block
  fields. Ghost mode writes only the first instruction byte(s) at registered
  callback entries (kernel executable image code in `ntoskrnl.exe` or the
  registering driver) through a transient MDL alias freed before the IOCTL
  returns. No CR0.WP manipulation.
- Ghost mode is designed to be clean against **callback-list pointer baseline /
  diff** detection: the registered `Function`, block, and raw slot values are
  unchanged, and an own-callback presence probe still finds the owner's pointer
  in the array. The callback simply never runs.
- Ghost mode is **not** invisible to code-integrity checks: a detector that
  reads and hashes the first bytes of each callback entry, a hypervisor/HVCI
  that blocks writes to executable image pages, or a module-list scanner (the
  loaded `KppPhantom.sys` image is still listed) can observe it. `hide` reports
  `failed=N` if a write is refused.
- Restore is automatic in `KppDriverUnload`; stopping the service never leaves
  a callback pointing into freed memory or a patched entry behind.
- It registers no callbacks of its own and allocates no kernel objects beyond
  the control device created in `DriverEntry` (MDLs used for ghost writes are
  freed in the same call).
- The PE view of `ntoskrnl.exe` is validated once at load and snapshotted
  (`resolve.c: KppPeViewBuild`): image bounds, header layout, section table,
  export directory arrays, and `.pdata` range are all checked before use.
  Export names/ordinals/functions, `.pdata` entries, sections, and all scanned
  targets are bounds-checked against that snapshot; forwarder exports and
  out-of-image RVAs are rejected.
- Reads of untrusted pointers go through `KppIsKernelAddress` (canonical high
  half) + `MmIsAddressValid` + `__try/__except`, and every list walk is bounded
  (64 entries max emitted, 256 nodes max traversed, back-link checked at each
  step). A race with an unregistering callback can at worst drop an entry from
  the snapshot; it cannot corrupt state.
- Candidate notify arrays must live in a writable, non-executable `ntoskrnl`
  section; every non-zero slot must decode to a block whose `Function` is a
  plausible kernel code pointer (`KppIsPlausibleCodeAddress`).

---

## Limits and troubleshooting

| Symptom | Cause / action |
|---|---|
| `info` → `cannot open \\.\KppPhantom: ... cannot find the file` | Service not loaded. Run `kpp-cli install <sys>` from an elevated prompt. |
| `StartServiceW failed: ... (os error 577)` | Image signature/hash rejected. Test-sign the driver (`scripts\sign-test.ps1`), trust the cert, enable test signing, reboot. |
| `access denied` opening device | Driver device ACL only allows SYSTEM + Administrators; run elevated. |
| Table shows `UNRESOLVED` | The resolver heuristic did not match the running `ntoskrnl.exe` build. Check `DbgPrint` output (`KppPhantom: ... unresolved`) in DebugView/WinDbg; the exports `PsSetCreateProcessNotifyRoutine`, `PsSetCreateThreadNotifyRoutine`, `PsSetLoadImageNotifyRoutine` and `IoRegisterFsRegistrationChangeMountAware`/`IoUnregisterFsRegistrationChange` are the anchors. |
| Ob list is empty while EDR is active | That EDR's object type may not be an exported `*Type` symbol, or the registration was made against a type whose export name does not end in `Type`/`ObjectType`; the `info` command reports how many callback-capable types were discovered. |
| `Altitude` ends early | `KPP_OB_ALTITUDE_CHARS` is 64 wchar; `KPP_OB_FLAG_ALTITUDE_TRUNC` is set when truncated (real altitudes are short numeric strings). |
| `hide` reports `failed=N` (ghost) | MDL lock/map/write was refused (e.g. HVCI/VBS or the callback was unregistered mid-walk), or the callback entry is not readable code. Nothing was written for that entry; check `kpp-cli patches`. |
| `hide` reports `failed=N` (pointer modes) | The target field no longer held a plausible kernel code pointer (e.g. unregistered mid-walk), or the patch table (384) is full. Nothing was written for that entry. |
| `hide --nt` → `STATUS_NOT_FOUND` | No ntoskrnl function with body `33 C0 C3` was found in `.pdata` on this build; use ghost or `--own`. |
| `patches` shows `[restored]` | That entry was already restored (via `restore`, `restore-one`, or a prior unload). Re-running `hide` re-patches it. |
| Machine bugchecks while testing | Kernel code patching is inherently risky and may conflict with PatchGuard/EDR/anti-cheat on non-lab machines. Restore from VM snapshot; test only in a disposable VM. |

- x64 Windows 10/11 only (x64 WDM driver).
- Tested build toolchain: MSVC 14.44 + WDK 10.0.26100.0; kernel structure
  layouts cross-checked against Windows 10 19041 and Windows 11 24H2/25H2/26H2
  symbol data.
- The driver image was compiled and linked on a lab host; loading it requires a
  test-signing-enabled VM.

## License

MIT License — see `LICENSE`.
