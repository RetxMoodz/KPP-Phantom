/*
 * KPP-Phantom - kernel image discovery, safe reads, export lookup and
 * instruction scanning helpers.
 *
 * Every read of kernel memory goes through the guarded KppSafeRead helpers
 * (canonical-address check + MmIsAddressValid + SEH). PE header and
 * export directory fields are validated against the image size before any
 * table is dereferenced, so a malformed or tampered image cannot turn a lookup
 * into a kernel fault.
 */
#ifndef KPP_RESOLVE_H
#define KPP_RESOLVE_H

#include <ntddk.h>

#define KPP_POOL_TAG        'KppP'
#define KPP_SCAN_MAX_BYTES  0x800u
#define KPP_EXPORT_NAME_MAX 128u

extern PVOID g_KppNtBase;
extern ULONG g_KppNtSize;
extern ULONG g_KppNtBuild;

NTSTATUS KppResolveInitialize(PDRIVER_OBJECT DriverObject);

ULONG_PTR KppGetSelfBase(VOID);
ULONG     KppGetSelfSize(VOID);

BOOLEAN  KppIsKernelAddress(ULONG_PTR Address);
BOOLEAN  KppSafeReadU8(ULONG_PTR Address, PUCHAR Value);
BOOLEAN  KppSafeReadU16(ULONG_PTR Address, PUSHORT Value);
BOOLEAN  KppSafeReadU32(ULONG_PTR Address, PULONG Value);
BOOLEAN  KppSafeReadU64(ULONG_PTR Address, PULONG64 Value);
BOOLEAN  KppSafeReadBytes(ULONG_PTR Address, PVOID Buffer, ULONG Length);

BOOLEAN  KppNtContains(ULONG_PTR Address);
BOOLEAN  KppNtDataContains(ULONG_PTR Address);
BOOLEAN  KppNtCodeContains(ULONG_PTR Address);

/* TRUE when Address is a canonical kernel pointer that is not inside a
 * writable ntoskrnl data section (i.e. a plausible executable target). */
BOOLEAN  KppIsPlausibleCodeAddress(ULONG_PTR Address);

PVOID    KppGetKernelExport(PCSTR ExportName);
ULONG    KppGetExportCount(VOID);
BOOLEAN  KppGetExportNameBuf(ULONG Index, char *Buffer, ULONG BufferChars, PULONG OutLength);
ULONG_PTR KppGetExportAddress(ULONG Index);
BOOLEAN  KppAsciiEndsWith(PCSTR Name, PCSTR Suffix);

BOOLEAN  KppGetFunctionRange(ULONG_PTR Address, PULONG_PTR FunctionStart, PULONG FunctionSize);

/* TRUE and *AddressOut set when a real ntoskrnl .text function entry whose
 * entire body is `xor eax,eax; ret` (returns 0, touches nothing) is found.
 * That is a KCFG-valid indirect-call target owned by ntoskrnl itself. */
BOOLEAN  KppFindNtZeroRetStub(PULONG_PTR AddressOut);

ULONG    KppScanRipLeaTargets(ULONG_PTR CodeAddress, const UCHAR *Code, ULONG Length,
                              PULONG_PTR Targets, PULONG Offsets, ULONG MaxTargets);
ULONG    KppScanRelCalls(ULONG_PTR CodeAddress, const UCHAR *Code, ULONG Length,
                         PULONG_PTR Targets, ULONG MaxTargets);
BOOLEAN  KppCodeHasCompare40(const UCHAR *Code, ULONG Length);

BOOLEAN  KppReadUnicodeStringAt(ULONG_PTR UnicodeStringAddress, PWCHAR Dest,
                                ULONG DestChars, PBOOLEAN Truncated);
VOID     KppCopyAnsiToWide(PCSTR Source, PWCHAR Dest, ULONG DestChars);

#endif /* KPP_RESOLVE_H */
