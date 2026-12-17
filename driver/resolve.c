/*
 * KPP-Phantom - resolve.c
 *
 * Read-only helpers for locating the running ntoskrnl image, parsing its PE
 * headers, reading kernel memory with SEH guards, and scanning instruction
 * bytes for RIP-relative LEA targets.
 *
 * The PE view is validated once at load (image bounds, header layout, section
 * table, export directory arrays, exception directory). Every later lookup
 * works against that validated snapshot; table entries and names are read
 * through the guarded read helpers and bounds-checked against the image size.
 */
#include <ntddk.h>
#include <ntimage.h>
#include "resolve.h"

PVOID g_KppNtBase = NULL;
ULONG g_KppNtSize = 0;
ULONG g_KppNtBuild = 0;

static ULONG_PTR g_KppSelfBase = 0;
static ULONG     g_KppSelfSize = 0;

/* Undocumented loader entry layout - stable on x64 since Vista. */
typedef struct _KPP_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} KPP_LDR_DATA_TABLE_ENTRY, *PKPP_LDR_DATA_TABLE_ENTRY;

typedef struct _KPP_RUNTIME_FUNCTION {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG UnwindInfoAddress;
} KPP_RUNTIME_FUNCTION, *PKPP_RUNTIME_FUNCTION;

C_ASSERT(sizeof(KPP_RUNTIME_FUNCTION) == 12);

#define KPP_KERNEL_ADDRESS_MIN  0xFFFF800000000000ULL
#define KPP_KERNEL_ADDRESS_MAX  0xFFFFFFFFFFFFFFF0ULL

#define KPP_IMAGE_SIZE_MIN      0x10000u
#define KPP_IMAGE_SIZE_MAX      0x20000000u
#define KPP_HEADER_MAX          0x2000u
#define KPP_SECTION_MAX         96u
#define KPP_EXPORT_COUNT_MAX    0x10000u
#define KPP_SAFE_READ_MAX       0x10000u
#define KPP_SYMBOL_SCAN_PAGES   0x2000u
#define KPP_LIST_WALK_MAX       512u

typedef struct _KPP_PE_VIEW {
    BOOLEAN Valid;
    ULONG ImageSize;
    USHORT SectionCount;
    IMAGE_SECTION_HEADER Sections[KPP_SECTION_MAX];
    ULONG ExportDirRva;
    ULONG ExportDirSize;
    ULONG ExportNameCount;
    ULONG ExportFunctionCount;
    ULONG ExportNamesRva;
    ULONG ExportFunctionsRva;
    ULONG ExportOrdinalsRva;
    ULONG ExceptionDirRva;
    ULONG ExceptionDirSize;
} KPP_PE_VIEW;

static KPP_PE_VIEW g_Pe;

/* ------------------------------------------------------------------------- */
/* Safe reads                                                                */
/* ------------------------------------------------------------------------- */

BOOLEAN
KppIsKernelAddress(ULONG_PTR Address)
{
    return Address >= KPP_KERNEL_ADDRESS_MIN && Address <= KPP_KERNEL_ADDRESS_MAX;
}

static BOOLEAN
KppSafeReadRange(ULONG_PTR Address, ULONG Length)
{
    if (!KppIsKernelAddress(Address)) {
        return FALSE;
    }
    if (Address > KPP_KERNEL_ADDRESS_MAX - Length) {
        return FALSE;
    }
    if (!MmIsAddressValid((PVOID)Address) || !MmIsAddressValid((PVOID)(Address + Length - 1))) {
        return FALSE;
    }
    return TRUE;
}

BOOLEAN
KppSafeReadU8(ULONG_PTR Address, PUCHAR Value)
{
    if (Value == NULL || !KppSafeReadRange(Address, 1)) {
        return FALSE;
    }
    __try {
        *Value = *(volatile UCHAR *)Address;
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

BOOLEAN
KppSafeReadU16(ULONG_PTR Address, PUSHORT Value)
{
    if (Value == NULL || !KppSafeReadRange(Address, sizeof(USHORT))) {
        return FALSE;
    }
    __try {
        *Value = *(volatile USHORT *)Address;
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

BOOLEAN
KppSafeReadU32(ULONG_PTR Address, PULONG Value)
{
    if (Value == NULL || !KppSafeReadRange(Address, sizeof(ULONG))) {
        return FALSE;
    }
    __try {
        *Value = *(volatile ULONG *)Address;
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

BOOLEAN
KppSafeReadU64(ULONG_PTR Address, PULONG64 Value)
{
    if (Value == NULL || !KppSafeReadRange(Address, sizeof(ULONG64))) {
        return FALSE;
    }
    __try {
        *Value = *(volatile ULONG64 *)Address;
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

BOOLEAN
KppSafeReadBytes(ULONG_PTR Address, PVOID Buffer, ULONG Length)
{
    ULONG offset;

    if (Length == 0) {
        return TRUE;
    }
    if (Buffer == NULL || Length > KPP_SAFE_READ_MAX) {
        return FALSE;
    }
    if (!KppSafeReadRange(Address, Length)) {
        return FALSE;
    }

    for (offset = 0; offset < Length; offset += 0x1000) {
        if (!MmIsAddressValid((PVOID)(Address + offset))) {
            return FALSE;
        }
    }

    __try {
        RtlCopyMemory(Buffer, (const VOID *)Address, Length);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

/* ------------------------------------------------------------------------- */
/* Validated ntoskrnl PE view                                                */
/* ------------------------------------------------------------------------- */

static BOOLEAN
KppPeViewBuild(ULONG_PTR Base, ULONG ReportedSize)
{
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    ULONG eLfanew;
    ULONG imageSize;
    ULONG sectionTableRva;
    ULONG sectionBytes;
    USHORT i;
    IMAGE_DATA_DIRECTORY exportDir;
    IMAGE_DATA_DIRECTORY exceptionDir;
    IMAGE_EXPORT_DIRECTORY exp;

    RtlZeroMemory(&g_Pe, sizeof(g_Pe));

    if (!KppIsKernelAddress(Base) || (Base & 0xFFFu) != 0) {
        return FALSE;
    }
    if (ReportedSize != 0 &&
        (ReportedSize < KPP_IMAGE_SIZE_MIN || ReportedSize > KPP_IMAGE_SIZE_MAX)) {
        return FALSE;
    }

    if (!KppSafeReadBytes(Base, &dos, sizeof(dos))) {
        return FALSE;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return FALSE;
    }
    eLfanew = (ULONG)dos.e_lfanew;
    if (eLfanew < 0x40u || eLfanew > 0x1000u) {
        return FALSE;
    }
    if (eLfanew > KPP_HEADER_MAX - sizeof(IMAGE_NT_HEADERS64)) {
        return FALSE;
    }
    if (ReportedSize != 0 && eLfanew > ReportedSize - sizeof(IMAGE_NT_HEADERS64)) {
        return FALSE;
    }
    if (!KppSafeReadBytes(Base + eLfanew, &nt, sizeof(nt))) {
        return FALSE;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        return FALSE;
    }
    if (nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return FALSE;
    }
    if (nt.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64)) {
        return FALSE;
    }
    if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return FALSE;
    }
    if (nt.FileHeader.NumberOfSections == 0 || nt.FileHeader.NumberOfSections > KPP_SECTION_MAX) {
        return FALSE;
    }

    imageSize = nt.OptionalHeader.SizeOfImage;
    if (imageSize < KPP_IMAGE_SIZE_MIN || imageSize > KPP_IMAGE_SIZE_MAX) {
        return FALSE;
    }
    if (ReportedSize != 0 && imageSize > ReportedSize) {
        return FALSE;
    }

    sectionTableRva = eLfanew + sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) +
                      nt.FileHeader.SizeOfOptionalHeader;
    sectionBytes = (ULONG)nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (sectionTableRva > imageSize || sectionBytes > imageSize - sectionTableRva) {
        return FALSE;
    }
    if (sectionBytes > sizeof(g_Pe.Sections)) {
        return FALSE;
    }
    if (!KppSafeReadBytes(Base + sectionTableRva, g_Pe.Sections, sectionBytes)) {
        return FALSE;
    }

    for (i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER *sec = &g_Pe.Sections[i];
        ULONG virtualSize = sec->Misc.VirtualSize;
        if (virtualSize == 0) {
            virtualSize = sec->SizeOfRawData;
        }
        if (virtualSize == 0) {
            continue;
        }
        if (sec->VirtualAddress >= imageSize || virtualSize > imageSize - sec->VirtualAddress) {
            return FALSE;
        }
    }
    g_Pe.SectionCount = nt.FileHeader.NumberOfSections;
    g_Pe.ImageSize = imageSize;

    exceptionDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exceptionDir.VirtualAddress != 0 &&
        exceptionDir.Size >= sizeof(KPP_RUNTIME_FUNCTION) &&
        exceptionDir.VirtualAddress < imageSize &&
        exceptionDir.Size <= imageSize - exceptionDir.VirtualAddress) {
        g_Pe.ExceptionDirRva = exceptionDir.VirtualAddress;
        g_Pe.ExceptionDirSize = exceptionDir.Size -
                                (exceptionDir.Size % sizeof(KPP_RUNTIME_FUNCTION));
    }

    exportDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDir.VirtualAddress != 0 &&
        exportDir.Size >= sizeof(IMAGE_EXPORT_DIRECTORY) &&
        exportDir.VirtualAddress < imageSize &&
        exportDir.Size <= imageSize - exportDir.VirtualAddress &&
        KppSafeReadBytes(Base + exportDir.VirtualAddress, &exp, sizeof(exp))) {
        ULONG nameCount = exp.NumberOfNames;
        ULONG functionCount = exp.NumberOfFunctions;

        if (nameCount != 0 && nameCount <= KPP_EXPORT_COUNT_MAX &&
            functionCount != 0 && functionCount <= KPP_EXPORT_COUNT_MAX &&
            exp.AddressOfNames != 0 && exp.AddressOfFunctions != 0 &&
            exp.AddressOfNameOrdinals != 0 &&
            exp.AddressOfNames < imageSize &&
            nameCount <= (imageSize - exp.AddressOfNames) / sizeof(ULONG) &&
            exp.AddressOfFunctions < imageSize &&
            functionCount <= (imageSize - exp.AddressOfFunctions) / sizeof(ULONG) &&
            exp.AddressOfNameOrdinals < imageSize &&
            nameCount <= (imageSize - exp.AddressOfNameOrdinals) / sizeof(USHORT)) {
            g_Pe.ExportDirRva = exportDir.VirtualAddress;
            g_Pe.ExportDirSize = exportDir.Size;
            g_Pe.ExportNameCount = nameCount;
            g_Pe.ExportFunctionCount = functionCount;
            g_Pe.ExportNamesRva = exp.AddressOfNames;
            g_Pe.ExportFunctionsRva = exp.AddressOfFunctions;
            g_Pe.ExportOrdinalsRva = exp.AddressOfNameOrdinals;
        }
    }

    g_Pe.Valid = TRUE;
    return TRUE;
}

BOOLEAN
KppNtContains(ULONG_PTR Address)
{
    if (g_KppNtBase == NULL || !g_Pe.Valid || Address < (ULONG_PTR)g_KppNtBase) {
        return FALSE;
    }
    return (Address - (ULONG_PTR)g_KppNtBase) < (ULONG_PTR)g_Pe.ImageSize;
}

static BOOLEAN
KppNtSectionLookup(ULONG_PTR Address, PULONG Characteristics)
{
    ULONG rva;
    USHORT i;

    if (!KppNtContains(Address)) {
        return FALSE;
    }
    rva = (ULONG)(Address - (ULONG_PTR)g_KppNtBase);
    for (i = 0; i < g_Pe.SectionCount; i++) {
        ULONG va = g_Pe.Sections[i].VirtualAddress;
        ULONG vs = g_Pe.Sections[i].Misc.VirtualSize;
        if (vs == 0) {
            vs = g_Pe.Sections[i].SizeOfRawData;
        }
        if (rva >= va && (rva - va) < vs) {
            if (Characteristics != NULL) {
                *Characteristics = g_Pe.Sections[i].Characteristics;
            }
            return TRUE;
        }
    }
    return FALSE;
}

/* TRUE for writable, non-executable image sections (.data, ALMOSTRO, ...). */
BOOLEAN
KppNtDataContains(ULONG_PTR Address)
{
    ULONG characteristics = 0;

    if (!KppNtSectionLookup(Address, &characteristics)) {
        return FALSE;
    }
    return (characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
           (characteristics & IMAGE_SCN_MEM_EXECUTE) == 0;
}

BOOLEAN
KppNtCodeContains(ULONG_PTR Address)
{
    ULONG characteristics = 0;

    if (!KppNtSectionLookup(Address, &characteristics)) {
        return FALSE;
    }
    return (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
           (characteristics & IMAGE_SCN_MEM_WRITE) == 0;
}

BOOLEAN
KppIsPlausibleCodeAddress(ULONG_PTR Address)
{
    return KppIsKernelAddress(Address) && !KppNtDataContains(Address);
}

/* ------------------------------------------------------------------------- */
/* Export directory                                                          */
/* ------------------------------------------------------------------------- */

static BOOLEAN
KppAsciiEquals(PCSTR A, PCSTR B)
{
    while (*A != '\0' && *A == *B) {
        A++;
        B++;
    }
    return *A == *B;
}

BOOLEAN
KppAsciiEndsWith(PCSTR Name, PCSTR Suffix)
{
    SIZE_T nameLen;
    SIZE_T suffixLen;

    if (Name == NULL || Suffix == NULL) {
        return FALSE;
    }
    nameLen = strlen(Name);
    suffixLen = strlen(Suffix);
    if (suffixLen > nameLen) {
        return FALSE;
    }
    return KppAsciiEquals(Name + (nameLen - suffixLen), Suffix);
}

ULONG
KppGetExportCount(VOID)
{
    return (g_Pe.Valid && g_KppNtBase != NULL) ? g_Pe.ExportNameCount : 0;
}

BOOLEAN
KppGetExportNameBuf(ULONG Index, char *Buffer, ULONG BufferChars, PULONG OutLength)
{
    ULONG_PTR base;
    ULONG nameRva = 0;
    ULONG i;

    if (Buffer == NULL || BufferChars == 0) {
        return FALSE;
    }
    Buffer[0] = '\0';
    if (OutLength != NULL) {
        *OutLength = 0;
    }
    if (!g_Pe.Valid || g_KppNtBase == NULL || g_Pe.ExportNamesRva == 0 ||
        Index >= g_Pe.ExportNameCount) {
        return FALSE;
    }
    base = (ULONG_PTR)g_KppNtBase;
    if (!KppSafeReadU32(base + g_Pe.ExportNamesRva + (ULONG_PTR)Index * sizeof(ULONG), &nameRva)) {
        return FALSE;
    }
    if (nameRva == 0 || nameRva >= g_Pe.ImageSize) {
        return FALSE;
    }

    for (i = 0; i + 1 < BufferChars; i++) {
        UCHAR c = 0;
        if (nameRva + i >= g_Pe.ImageSize) {
            Buffer[0] = '\0';
            return FALSE;
        }
        if (!KppSafeReadU8(base + nameRva + i, &c)) {
            Buffer[0] = '\0';
            return FALSE;
        }
        Buffer[i] = (char)c;
        if (c == '\0') {
            if (OutLength != NULL) {
                *OutLength = i;
            }
            return TRUE;
        }
    }
    Buffer[BufferChars - 1] = '\0';
    if (OutLength != NULL) {
        *OutLength = BufferChars - 1;
    }
    return TRUE;
}

ULONG_PTR
KppGetExportAddress(ULONG Index)
{
    ULONG_PTR base;
    USHORT ordinal = 0;
    ULONG rva = 0;

    if (!g_Pe.Valid || g_KppNtBase == NULL || g_Pe.ExportFunctionsRva == 0 ||
        g_Pe.ExportOrdinalsRva == 0 || Index >= g_Pe.ExportNameCount) {
        return 0;
    }
    base = (ULONG_PTR)g_KppNtBase;
    if (!KppSafeReadU16(base + g_Pe.ExportOrdinalsRva + (ULONG_PTR)Index * sizeof(USHORT), &ordinal)) {
        return 0;
    }
    if ((ULONG)ordinal >= g_Pe.ExportFunctionCount) {
        return 0;
    }
    if (!KppSafeReadU32(base + g_Pe.ExportFunctionsRva + (ULONG_PTR)ordinal * sizeof(ULONG), &rva)) {
        return 0;
    }
    if (rva == 0 || rva >= g_Pe.ImageSize) {
        return 0;
    }
    /* Reject forwarder strings: the RVA points into the export directory. */
    if (g_Pe.ExportDirRva != 0 && rva >= g_Pe.ExportDirRva &&
        (rva - g_Pe.ExportDirRva) < g_Pe.ExportDirSize) {
        return 0;
    }
    return base + rva;
}

PVOID
KppGetKernelExport(PCSTR ExportName)
{
    char nameBuf[KPP_EXPORT_NAME_MAX];
    ULONG count;
    ULONG i;

    if (ExportName == NULL) {
        return NULL;
    }
    count = KppGetExportCount();
    for (i = 0; i < count; i++) {
        ULONG len = 0;
        if (!KppGetExportNameBuf(i, nameBuf, sizeof(nameBuf), &len)) {
            continue;
        }
        if (KppAsciiEquals(nameBuf, ExportName)) {
            return (PVOID)KppGetExportAddress(i);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Function ranges via the exception directory (.pdata)                      */
/* ------------------------------------------------------------------------- */

BOOLEAN
KppGetFunctionRange(ULONG_PTR Address, PULONG_PTR FunctionStart, PULONG FunctionSize)
{
    ULONG_PTR base;
    ULONG count;
    ULONG rva;
    ULONG lo;
    ULONG hi;

    if (!KppNtContains(Address) || g_Pe.ExceptionDirRva == 0) {
        return FALSE;
    }
    count = g_Pe.ExceptionDirSize / sizeof(KPP_RUNTIME_FUNCTION);
    if (count == 0) {
        return FALSE;
    }
    base = (ULONG_PTR)g_KppNtBase;
    rva = (ULONG)(Address - base);

    lo = 0;
    hi = count;
    while (lo < hi) {
        ULONG mid = lo + (hi - lo) / 2;
        ULONG begin = 0;
        if (!KppSafeReadU32(base + g_Pe.ExceptionDirRva +
                            (ULONG_PTR)mid * sizeof(KPP_RUNTIME_FUNCTION), &begin)) {
            return FALSE;
        }
        if (begin <= rva) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) {
        return FALSE;
    }

    {
        KPP_RUNTIME_FUNCTION rf;
        if (!KppSafeReadBytes(base + g_Pe.ExceptionDirRva +
                              (ULONG_PTR)(lo - 1) * sizeof(KPP_RUNTIME_FUNCTION),
                              &rf, sizeof(rf))) {
            return FALSE;
        }
        if (rva < rf.BeginAddress || rva >= rf.EndAddress || rf.EndAddress <= rf.BeginAddress) {
            return FALSE;
        }
        if (rf.EndAddress > g_Pe.ImageSize) {
            return FALSE;
        }
        if (FunctionStart != NULL) {
            *FunctionStart = base + rf.BeginAddress;
        }
        if (FunctionSize != NULL) {
            *FunctionSize = rf.EndAddress - rf.BeginAddress;
        }
    }
    return TRUE;
}

/* ------------------------------------------------------------------------- */
/* Instruction byte scanners                                                 */
/* ------------------------------------------------------------------------- */

/* TRUE when Address sits in the executable, non-paged `.text` section. */
static BOOLEAN
KppNtTextSectionContains(ULONG_PTR Address)
{
    ULONG rva;
    USHORT i;

    if (!KppNtContains(Address)) {
        return FALSE;
    }
    rva = (ULONG)(Address - (ULONG_PTR)g_KppNtBase);
    for (i = 0; i < g_Pe.SectionCount; i++) {
        ULONG va = g_Pe.Sections[i].VirtualAddress;
        ULONG vs = g_Pe.Sections[i].Misc.VirtualSize;
        const UCHAR *n = g_Pe.Sections[i].Name;

        if (vs == 0) {
            vs = g_Pe.Sections[i].SizeOfRawData;
        }
        if (rva < va || (rva - va) >= vs) {
            continue;
        }
        return (g_Pe.Sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
               (g_Pe.Sections[i].Characteristics & IMAGE_SCN_MEM_WRITE) == 0 &&
               n[0] == '.' && n[1] == 't' && n[2] == 'e' && n[3] == 'x' && n[4] == 't' && n[5] == 0;
    }
    return FALSE;
}

static BOOLEAN
KppReadCode3(ULONG_PTR Address, UCHAR Out[3])
{
    __try {
        Out[0] = *(volatile UCHAR *)Address;
        Out[1] = *(volatile UCHAR *)(Address + 1);
        Out[2] = *(volatile UCHAR *)(Address + 2);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

#define KPP_PDATA_CHUNK 128u

/*
 * Finds a real ntoskrnl function whose whole body is `xor eax,eax; ret`.
 * Because it is a genuine .pdata function start, it is a valid Kernel CFG
 * indirect-call target, and because the body is a single self-contained
 * instruction pair, entering it with any argument set is safe.
 * Lowest RVA wins (the .pdata table is sorted by BeginAddress).
 */
BOOLEAN
KppFindNtZeroRetStub(PULONG_PTR AddressOut)
{
    ULONG_PTR base;
    ULONG count;
    ULONG index;

    if (AddressOut == NULL) {
        return FALSE;
    }
    *AddressOut = 0;
    if (g_KppNtBase == NULL || !g_Pe.Valid || g_Pe.ExceptionDirRva == 0) {
        return FALSE;
    }

    base = (ULONG_PTR)g_KppNtBase;
    count = g_Pe.ExceptionDirSize / sizeof(KPP_RUNTIME_FUNCTION);

    for (index = 0; index < count; index += KPP_PDATA_CHUNK) {
        KPP_RUNTIME_FUNCTION chunk[KPP_PDATA_CHUNK];
        ULONG batch = count - index;
        ULONG i;

        if (batch > KPP_PDATA_CHUNK) {
            batch = KPP_PDATA_CHUNK;
        }
        if (!KppSafeReadBytes(base + g_Pe.ExceptionDirRva +
                              ((ULONG_PTR)index * sizeof(KPP_RUNTIME_FUNCTION)),
                              chunk, batch * sizeof(KPP_RUNTIME_FUNCTION))) {
            return FALSE;
        }

        for (i = 0; i < batch; i++) {
            ULONG_PTR start;
            UCHAR code[3];

            if (chunk[i].EndAddress <= chunk[i].BeginAddress) {
                continue;
            }
            if (chunk[i].BeginAddress >= g_Pe.ImageSize) {
                continue;
            }
            start = base + chunk[i].BeginAddress;
            if (!KppNtTextSectionContains(start)) {
                continue;
            }
            if (!KppReadCode3(start, code)) {
                continue;
            }
            if (code[0] == 0x33 && code[1] == 0xC0 && code[2] == 0xC3) {
                *AddressOut = start;
                return TRUE;
            }
        }
    }
    return FALSE;
}

/*
 * Finds every RIP-relative LEA (REX.W 8D /r with mod=00, rm=101) in a copied
 * code window and returns its absolute target plus the instruction offset.
 */
ULONG
KppScanRipLeaTargets(ULONG_PTR CodeAddress, const UCHAR *Code, ULONG Length,
                     PULONG_PTR Targets, PULONG Offsets, ULONG MaxTargets)
{
    ULONG found = 0;
    ULONG i;

    if (Code == NULL || Length < 7 || Targets == NULL || Offsets == NULL || MaxTargets == 0) {
        return 0;
    }

    for (i = 0; i + 7 <= Length && found < MaxTargets; i++) {
        LONG disp;
        ULONG_PTR target;

        if (Code[i] < 0x48 || Code[i] > 0x4F || Code[i + 1] != 0x8D || (Code[i + 2] & 0xC7) != 0x05) {
            continue;
        }
        RtlCopyMemory(&disp, Code + i + 3, sizeof(disp));
        target = (ULONG_PTR)(CodeAddress + i + 7) + (LONG_PTR)disp;
        Targets[found] = target;
        Offsets[found] = i;
        found++;
    }

    return found;
}

/* Direct rel32 CALL/JMP targets (E8/E9) in a copied code window. */
ULONG
KppScanRelCalls(ULONG_PTR CodeAddress, const UCHAR *Code, ULONG Length,
                PULONG_PTR Targets, ULONG MaxTargets)
{
    ULONG found = 0;
    ULONG i;

    if (Code == NULL || Length < 5 || Targets == NULL || MaxTargets == 0) {
        return 0;
    }

    for (i = 0; i + 5 <= Length && found < MaxTargets; i++) {
        LONG disp;
        if (Code[i] != 0xE8 && Code[i] != 0xE9) {
            continue;
        }
        RtlCopyMemory(&disp, Code + i + 1, sizeof(disp));
        Targets[found] = (ULONG_PTR)(CodeAddress + i + 5) + (LONG_PTR)disp;
        found++;
    }

    return found;
}

/* Looks for `cmp r32, 0x40` / `cmp r32, 0x3F` (loop bound of the 64-slot walk). */
BOOLEAN
KppCodeHasCompare40(const UCHAR *Code, ULONG Length)
{
    ULONG i;

    if (Code == NULL || Length < 3) {
        return FALSE;
    }

    for (i = 0; i + 3 <= Length; i++) {
        if (Code[i] == 0x83 && Code[i + 1] >= 0xF8 && Code[i + 1] <= 0xFF &&
            (Code[i + 2] == 0x40 || Code[i + 2] == 0x3F)) {
            return TRUE;
        }
        if (i + 4 <= Length && Code[i] == 0x41 && Code[i + 1] == 0x83 &&
            Code[i + 2] >= 0xF8 && Code[i + 2] <= 0xFF &&
            (Code[i + 3] == 0x40 || Code[i + 3] == 0x3F)) {
            return TRUE;
        }
        if (i + 6 <= Length && Code[i] == 0x81 && Code[i + 1] >= 0xF8 && Code[i + 1] <= 0xFF &&
            Code[i + 2] == 0x40 && Code[i + 3] == 0 && Code[i + 4] == 0 && Code[i + 5] == 0) {
            return TRUE;
        }
    }

    return FALSE;
}

/* ------------------------------------------------------------------------- */
/* String helpers                                                            */
/* ------------------------------------------------------------------------- */

BOOLEAN
KppReadUnicodeStringAt(ULONG_PTR UnicodeStringAddress, PWCHAR Dest,
                       ULONG DestChars, PBOOLEAN Truncated)
{
    USHORT lengthBytes = 0;
    ULONG_PTR buffer = 0;
    ULONG chars;

    if (Dest == NULL || DestChars == 0) {
        return FALSE;
    }
    Dest[0] = L'\0';
    if (Truncated != NULL) {
        *Truncated = FALSE;
    }

    if (!KppSafeReadU16(UnicodeStringAddress, &lengthBytes) ||
        !KppSafeReadU64(UnicodeStringAddress + 8, &buffer)) {
        return FALSE;
    }
    if (buffer == 0 || lengthBytes == 0) {
        return TRUE;
    }

    chars = (ULONG)lengthBytes / 2u;
    if (chars >= DestChars) {
        chars = DestChars - 1u;
        if (Truncated != NULL) {
            *Truncated = TRUE;
        }
    }
    if (chars == 0) {
        return TRUE;
    }
    if (!KppSafeReadBytes(buffer, Dest, chars * sizeof(WCHAR))) {
        Dest[0] = L'\0';
        return FALSE;
    }
    Dest[chars] = L'\0';
    return TRUE;
}

VOID
KppCopyAnsiToWide(PCSTR Source, PWCHAR Dest, ULONG DestChars)
{
    ULONG i = 0;

    if (Dest == NULL || DestChars == 0) {
        return;
    }
    Dest[0] = L'\0';
    if (Source == NULL) {
        return;
    }
    while (Source[i] != '\0' && (i + 1) < DestChars) {
        Dest[i] = (WCHAR)(UCHAR)Source[i];
        i++;
    }
    Dest[i] = L'\0';
}

/* ------------------------------------------------------------------------- */
/* ntoskrnl discovery                                                        */
/* ------------------------------------------------------------------------- */

ULONG_PTR
KppGetSelfBase(VOID)
{
    return g_KppSelfBase;
}

ULONG
KppGetSelfSize(VOID)
{
    return g_KppSelfSize;
}

/*
 * Fallback for finding ntoskrnl without the loader list: walk down from an
 * exported ntoskrnl routine one page at a time until a valid PE header is hit.
 */
static PVOID
KppFindNtBaseBelow(PVOID Address)
{
    ULONG_PTR page = (ULONG_PTR)Address & ~(ULONG_PTR)0xFFF;
    ULONG i;

    for (i = 0; i < KPP_SYMBOL_SCAN_PAGES; i++, page -= 0x1000) {
        UCHAR mz[2];
        LONG eLfanew = 0;
        ULONG signature = 0;

        if (page < KPP_KERNEL_ADDRESS_MIN || page > KPP_KERNEL_ADDRESS_MAX) {
            break;
        }
        if (!KppSafeReadBytes(page, mz, sizeof(mz)) || mz[0] != 'M' || mz[1] != 'Z') {
            continue;
        }
        if (!KppSafeReadU32(page + 0x3C, (PULONG)&eLfanew) || eLfanew <= 0 || eLfanew > 0x1000) {
            continue;
        }
        if (!KppSafeReadU32(page + (ULONG)eLfanew, &signature) || signature != IMAGE_NT_SIGNATURE) {
            continue;
        }
        if (KppPeViewBuild(page, 0)) {
            return (PVOID)page;
        }
    }
    return NULL;
}

/*
 * Loader-list lookup with SEH around the pointer chase. The list is a core
 * kernel structure, but a torn/corrupt entry must fail closed rather than
 * fault the driver.
 */
static PVOID
KppFindNtByLoaderList(PDRIVER_OBJECT DriverObject, PULONG OutSize)
{
    UNICODE_STRING target = RTL_CONSTANT_STRING(L"ntoskrnl.exe");
    PVOID foundBase = NULL;
    ULONG foundSize = 0;
    PKPP_LDR_DATA_TABLE_ENTRY self;
    LIST_ENTRY *head;
    LIST_ENTRY *cursor;
    ULONG i;

    *OutSize = 0;
    if (DriverObject->DriverSection == NULL) {
        return NULL;
    }

    __try {
        self = (PKPP_LDR_DATA_TABLE_ENTRY)DriverObject->DriverSection;
        if (self->DllBase != NULL && self->SizeOfImage != 0) {
            g_KppSelfBase = (ULONG_PTR)self->DllBase;
            g_KppSelfSize = self->SizeOfImage;
        }
        head = &self->InLoadOrderLinks;
        cursor = head->Flink;
        for (i = 0; i < KPP_LIST_WALK_MAX && cursor != head; i++) {
            PKPP_LDR_DATA_TABLE_ENTRY entry = (PKPP_LDR_DATA_TABLE_ENTRY)cursor;
            if (entry->BaseDllName.Buffer != NULL && entry->DllBase != NULL &&
                entry->SizeOfImage != 0 &&
                RtlCompareUnicodeString(&entry->BaseDllName, &target, TRUE) == 0) {
                foundBase = entry->DllBase;
                foundSize = entry->SizeOfImage;
                break;
            }
            cursor = cursor->Flink;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        foundBase = NULL;
        foundSize = 0;
    }

    *OutSize = foundSize;
    return foundBase;
}

NTSTATUS
KppResolveInitialize(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING anchorName = RTL_CONSTANT_STRING(L"PsSetCreateProcessNotifyRoutine");
    PVOID candidateBase = NULL;
    ULONG candidateSize = 0;
    PVOID buildVariable;
    ULONG build = 0;

    if (DriverObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    g_KppSelfBase = (ULONG_PTR)DriverObject->DriverStart;
    g_KppSelfSize = DriverObject->DriverSize;

    candidateBase = KppFindNtByLoaderList(DriverObject, &candidateSize);
    if (candidateBase != NULL && KppPeViewBuild((ULONG_PTR)candidateBase, candidateSize)) {
        g_KppNtBase = candidateBase;
        g_KppNtSize = g_Pe.ImageSize;
    }

    if (g_KppNtBase == NULL) {
        PVOID anchor = MmGetSystemRoutineAddress(&anchorName);
        if (anchor != NULL) {
            PVOID found = KppFindNtBaseBelow(anchor);
            if (found != NULL && KppPeViewBuild((ULONG_PTR)found, 0)) {
                g_KppNtBase = found;
                g_KppNtSize = g_Pe.ImageSize;
            }
        }
    }

    if (g_KppNtBase == NULL || !g_Pe.Valid) {
        return STATUS_NOT_FOUND;
    }

    /* NtBuildNumber is an exported ULONG data symbol. */
    buildVariable = KppGetKernelExport("NtBuildNumber");
    if (buildVariable != NULL && KppNtDataContains((ULONG_PTR)buildVariable)) {
        (VOID)KppSafeReadU32((ULONG_PTR)buildVariable, &build);
    }
    g_KppNtBuild = build;

    return STATUS_SUCCESS;
}
