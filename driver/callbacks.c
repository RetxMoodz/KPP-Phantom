/*
 * KPP-Phantom - callbacks.c
 *
 * Read-only enumeration of kernel callback registries:
 *   - PspCreateProcessNotifyRoutine  (EX_CALLBACK[64])
 *   - PspCreateThreadNotifyRoutine   (EX_CALLBACK[64])
 *   - PspLoadImageNotifyRoutine      (EX_CALLBACK[64])
 *   - _OBJECT_TYPE.CallbackList      (ObRegisterCallbacks operations)
 *   - IopFsRegistrationChangeList    (IoRegisterFsRegistrationChange)
 *
 * Nothing in this file writes to a kernel structure. Every pointer is
 * validated (canonical high-half VA + MmIsAddressValid + SEH) before use.
 */
#include <ntddk.h>
#include "kpp_ioctl.h"
#include "callbacks.h"
#include "resolve.h"

C_ASSERT(sizeof(KPP_INFO_RESPONSE) == 88);
C_ASSERT(sizeof(KPP_NOTIFY_ENTRY) == 40);
C_ASSERT(sizeof(KPP_NOTIFY_RESPONSE) == 8 + (192 * 40));
C_ASSERT(sizeof(KPP_OB_ENTRY) == 248);
C_ASSERT(sizeof(KPP_OB_RESPONSE) == 8 + (64 * 248));
C_ASSERT(sizeof(KPP_FS_ENTRY) == 160);
C_ASSERT(sizeof(KPP_FS_RESPONSE) == 8 + (64 * 160));

/* ---- undocumented layout constants (Windows 10/11 x64) ------------------ */

/* EX_CALLBACK_ROUTINE_BLOCK: RundownRef(8), Function(8), Context(8).
 * Array slots are EX_FAST_REFs whose low 4 bits hold a reference count. */
#define KPP_EX_CALLBACK_FUNCTION_OFFSET   0x08u
#define KPP_EX_CALLBACK_CONTEXT_OFFSET    0x10u
#define KPP_FAST_REF_MASK                 (~(ULONG_PTR)0x0Fu)

/* _OBJECT_TYPE: TypeLock at 0xb8, CallbackList at 0xc8 (stable 10/11). */
#define KPP_OB_TYPEINFO_FLAGS_OFFSET      0x42u
#define KPP_OB_TYPE_NAME_OFFSET           0x10u
#define KPP_OB_CALLBACKLIST_OFFSET        0xC8u
#define KPP_OB_CALLBACK_SUPPORTED_FLAG    0x40u

/* Per-object-type operation block linked into CallbackList (0x40 bytes). */
#define KPP_OB_ENTRY_OPERATIONS_OFFSET    0x10u
#define KPP_OB_ENTRY_FLAGS_OFFSET         0x14u
#define KPP_OB_ENTRY_BLOCK_OFFSET         0x18u
#define KPP_OB_ENTRY_OBJECTTYPE_OFFSET    0x20u
#define KPP_OB_ENTRY_PRE_OFFSET           0x28u
#define KPP_OB_ENTRY_POST_OFFSET          0x30u

/* OB_CALLBACK block: RegistrationContext(8) at +8, UNICODE_STRING Altitude
 * at +0x10 (Buffer at +0x18). */
#define KPP_OB_BLOCK_CONTEXT_OFFSET       0x08u
#define KPP_OB_BLOCK_ALTITUDE_OFFSET      0x10u

/* IOP_FS_REGISTRATION_CHANGE entry (0x20 bytes, pool tag 'Iofs'). */
#define KPP_FS_ENTRY_DRIVER_OFFSET        0x10u
#define KPP_FS_ENTRY_CALLBACK_OFFSET      0x18u

#define KPP_LIST_WALK_LIMIT               256u
#define KPP_MAX_WINDOWS                   6u
#define KPP_MAX_CALL_DEPTH                2u

typedef struct _KPP_CODE_WINDOW {
    ULONG_PTR Base;
    ULONG     Size;
} KPP_CODE_WINDOW;

static ULONG_PTR g_ProcessArray = 0;
static ULONG_PTR g_ThreadArray = 0;
static ULONG_PTR g_ImageArray = 0;
static ULONG_PTR g_FsListHead = 0;
static ULONG_PTR g_NotifyMask = 0;

/* Cached callback-capable OBJECT_TYPEs (resolved once at DriverEntry) so the
 * phantom-mode watchdog can re-walk the lists cheaply. */
static ULONG_PTR g_ObTypes[64];
static WCHAR     g_ObTypeNames[64][KPP_OB_TYPENAME_CHARS];
static ULONG     g_ObTypeCount = 0;
static BOOLEAN   g_ObTypesReady = FALSE;

/* ------------------------------------------------------------------------- */
/* Generic list validation                                                   */
/* ------------------------------------------------------------------------- */

static BOOLEAN
KppValidateListHead(ULONG_PTR Head)
{
    ULONG_PTR flink = 0;
    ULONG_PTR blink = 0;
    ULONG_PTR cur;
    ULONG_PTR prev;
    ULONG_PTR next = 0;
    ULONG_PTR back = 0;
    ULONG guard;

    if (!KppIsKernelAddress(Head) || (Head & 7u) != 0) {
        return FALSE;
    }
    if (!KppSafeReadU64(Head, &flink) || !KppSafeReadU64(Head + 8, &blink)) {
        return FALSE;
    }
    if (flink == Head && blink == Head) {
        return TRUE;
    }
    if (!KppIsKernelAddress(flink) || (flink & 7u) != 0) {
        return FALSE;
    }
    if (!KppIsKernelAddress(blink) || (blink & 7u) != 0) {
        return FALSE;
    }

    cur = flink;
    prev = Head;
    for (guard = 0; guard < KPP_LIST_WALK_LIMIT; guard++) {
        if (cur == Head) {
            return prev == blink;
        }
        if (!KppIsKernelAddress(cur) || (cur & 7u) != 0) {
            return FALSE;
        }
        if (!KppSafeReadU64(cur, &next) || !KppSafeReadU64(cur + 8, &back)) {
            return FALSE;
        }
        if (back != prev) {
            return FALSE;
        }
        prev = cur;
        cur = next;
    }
    return FALSE;
}

/* ------------------------------------------------------------------------- */
/* Ps notify routine arrays                                                  */
/* ------------------------------------------------------------------------- */

static BOOLEAN
KppAddCodeWindow(KPP_CODE_WINDOW *Windows, ULONG *Count, ULONG MaxWindows, ULONG_PTR Address)
{
    ULONG_PTR start = 0;
    ULONG size = 0;
    ULONG i;

    if (*Count >= MaxWindows || Address == 0 || !KppNtContains(Address)) {
        return FALSE;
    }
    for (i = 0; i < *Count; i++) {
        if (Windows[i].Base == Address) {
            return FALSE;
        }
    }

    if (!KppGetFunctionRange(Address, &start, &size) || start != Address || size == 0) {
        /* Leaf function without unwind info (or not at a function start). */
        start = Address;
        size = 0x60;
    }
    if (!KppNtContains(start)) {
        return FALSE;
    }
    {
        ULONG_PTR remaining = (ULONG_PTR)g_KppNtSize - (start - (ULONG_PTR)g_KppNtBase);
        if ((ULONG_PTR)size > remaining) {
            size = (ULONG)remaining;
        }
    }
    if (size > KPP_SCAN_MAX_BYTES) {
        size = KPP_SCAN_MAX_BYTES;
    }
    if (size == 0) {
        return FALSE;
    }

    Windows[*Count].Base = start;
    Windows[*Count].Size = size;
    (*Count)++;
    return TRUE;
}

/*
 * Collects the scan windows for a wrapper export: the export itself plus the
 * direct call targets found near its entry (up to two levels deep). The
 * wrappers in ps/notify.c are one-instruction trampolines to the internal
 * worker that holds the `lea reg, [rip+PspXxxNotifyRoutine]`.
 */
static ULONG
KppCollectCodeWindows(ULONG_PTR Root, KPP_CODE_WINDOW *Windows, ULONG MaxWindows)
{
    ULONG_PTR queue[8];
    ULONG depth[8];
    ULONG_PTR seen[8];
    ULONG qhead = 0;
    ULONG qtail = 0;
    ULONG seenCount = 0;
    ULONG windowCount = 0;

    if (Root == 0 || MaxWindows == 0) {
        return 0;
    }
    queue[qtail] = Root;
    depth[qtail] = 0;
    qtail++;

    while (qhead < qtail && windowCount < MaxWindows) {
        ULONG_PTR address = queue[qhead];
        ULONG level = depth[qhead];
        ULONG i;
        UCHAR code[0x40];
        ULONG_PTR callees[8];
        ULONG calleeCount;
        ULONG scanSize;

        qhead++;

        for (i = 0; i < seenCount; i++) {
            if (seen[i] == address) {
                break;
            }
        }
        if (i < seenCount) {
            continue;
        }
        if (seenCount < 8) {
            seen[seenCount++] = address;
        }

        if (!KppAddCodeWindow(Windows, &windowCount, MaxWindows, address)) {
            continue;
        }
        if (level >= KPP_MAX_CALL_DEPTH) {
            continue;
        }

        scanSize = Windows[windowCount - 1].Size;
        if (scanSize > 0x40) {
            scanSize = 0x40;
        }
        if (scanSize < 5 || !KppSafeReadBytes(address, code, scanSize)) {
            continue;
        }

        calleeCount = KppScanRelCalls(address, code, scanSize, callees, 8);
        for (i = 0; i < calleeCount && qtail < 8; i++) {
            ULONG_PTR target = callees[i];
            ULONG_PTR fnStart = 0;
            ULONG fnSize = 0;
            ULONG j;

            if (target == address || !KppNtContains(target)) {
                continue;
            }
            /* Only follow real function starts listed in .pdata. */
            if (!KppGetFunctionRange(target, &fnStart, &fnSize) || fnStart != target) {
                continue;
            }
            for (j = 0; j < seenCount; j++) {
                if (seen[j] == target) {
                    break;
                }
            }
            if (j < seenCount) {
                continue;
            }
            queue[qtail] = target;
            depth[qtail] = level + 1;
            qtail++;
        }
    }

    return windowCount;
}

/* Every non-zero slot must decode to an EX_CALLBACK block whose Function
 * field is a canonical kernel pointer. All-zero arrays are accepted because
 * a freshly booted machine can legitimately have no registrations. */
static BOOLEAN
KppValidateNotifyArray(ULONG_PTR ArrayAddress, PULONG Populated)
{
    ULONG count = 0;
    ULONG i;

    for (i = 0; i < KPP_NOTIFY_SLOTS; i++) {
        ULONG64 raw = 0;
        ULONG64 function = 0;
        ULONG_PTR block;

        if (!KppSafeReadU64(ArrayAddress + ((ULONG_PTR)i * sizeof(ULONG64)), &raw)) {
            return FALSE;
        }
        if (raw == 0) {
            continue;
        }
        block = (ULONG_PTR)raw & KPP_FAST_REF_MASK;
        if (!KppIsKernelAddress(block) || (block & 0x0Fu) != 0) {
            return FALSE;
        }
        if (!KppSafeReadU64(block + KPP_EX_CALLBACK_FUNCTION_OFFSET, &function)) {
            return FALSE;
        }
        if (!KppIsPlausibleCodeAddress((ULONG_PTR)function)) {
            return FALSE;
        }
        count++;
    }

    *Populated = count;
    return TRUE;
}

static PVOID
KppFindNotifyArrayByName(PCSTR ExportName)
{
    KPP_CODE_WINDOW windows[KPP_MAX_WINDOWS];
    ULONG windowCount;
    ULONG w;
    ULONG_PTR bestTarget = 0;
    LONG bestScore = -1;
    ULONG_PTR exportAddress;

    if (ExportName == NULL) {
        return NULL;
    }

    exportAddress = (ULONG_PTR)KppGetKernelExport(ExportName);
    if (exportAddress == 0 || !KppNtContains(exportAddress)) {
        return NULL;
    }
    windowCount = KppCollectCodeWindows(exportAddress, windows, KPP_MAX_WINDOWS);

    for (w = 0; w < windowCount; w++) {
        UCHAR code[KPP_SCAN_MAX_BYTES];
        ULONG size = windows[w].Size;
        ULONG_PTR targets[32];
        ULONG offsets[32];
        ULONG found;
        ULONG k;

        if (size > sizeof(code)) {
            size = sizeof(code);
        }
        if (size < 7 || !KppSafeReadBytes(windows[w].Base, code, size)) {
            continue;
        }

        found = KppScanRipLeaTargets(windows[w].Base, code, size, targets, offsets, 32);
        for (k = 0; k < found; k++) {
            ULONG_PTR target = targets[k];
            ULONG offset = offsets[k];
            ULONG populated = 0;
            LONG score = 0;

            if ((target & 7u) != 0 || !KppNtDataContains(target)) {
                continue;
            }
            if (!KppValidateNotifyArray(target, &populated)) {
                continue;
            }

            if (populated > 0) {
                score += 4;
            }
            if ((offset + 7) < size &&
                KppCodeHasCompare40(code + offset + 7, size - offset - 7)) {
                score += 2;
            }

            if (score > bestScore) {
                bestScore = score;
                bestTarget = target;
            }
        }
    }

    return (PVOID)bestTarget;
}

static PVOID
KppFindNotifyArray(PCSTR PrimaryName, PCSTR FallbackName)
{
    PVOID result = KppFindNotifyArrayByName(PrimaryName);
    if (result == NULL && FallbackName != NULL) {
        result = KppFindNotifyArrayByName(FallbackName);
    }
    return result;
}

/*
 * PspNotifyEnableMask resolution.
 *
 * Every PsSet*NotifyRoutine registration worker updates the same global
 * ULONG bitfield with `lock bts dword ptr [rip+disp32], imm8` (bits 0..4
 * correspond to image / legacy process / Ex process / legacy thread / Ex
 * thread). Scanning the registration workers for that instruction yields the
 * exact dynamic global without any hard-coded build offset. Require the same
 * target to be referenced by at least two distinct registration exports.
 */
#define KPP_BTS_RIP_LEN 9u

static ULONG_PTR
KppFindNotifyEnableMask(VOID)
{
    static const PCSTR names[3] = {
        "PsSetCreateProcessNotifyRoutine",
        "PsSetCreateThreadNotifyRoutine",
        "PsSetLoadImageNotifyRoutineEx"
    };
    ULONG_PTR candTarget[16];
    ULONG candVotes[16];
    ULONG candBits[16];
    LONG candLastExport[16];
    ULONG candCount = 0;
    ULONG e;
    ULONG best = 0;
    ULONG bestVotes = 0;

    for (e = 0; e < 3; e++) {
        KPP_CODE_WINDOW windows[KPP_MAX_WINDOWS];
        ULONG windowCount;
        ULONG w;
        ULONG_PTR exportAddress = (ULONG_PTR)KppGetKernelExport(names[e]);

        if (exportAddress == 0 || !KppNtContains(exportAddress)) {
            continue;
        }
        windowCount = KppCollectCodeWindows(exportAddress, windows, KPP_MAX_WINDOWS);
        for (w = 0; w < windowCount; w++) {
            UCHAR code[KPP_SCAN_MAX_BYTES];
            ULONG size = windows[w].Size;
            ULONG i;

            if (size > sizeof(code)) {
                size = sizeof(code);
            }
            if (size < KPP_BTS_RIP_LEN || !KppSafeReadBytes(windows[w].Base, code, size)) {
                continue;
            }
            for (i = 0; i + KPP_BTS_RIP_LEN <= size; i++) {
                LONG disp;
                ULONG imm;
                ULONG_PTR target;
                ULONG c;

                if (code[i] != 0xF0 || code[i + 1] != 0x0F ||
                    code[i + 2] != 0xBA || code[i + 3] != 0x2D) {
                    continue;
                }
                RtlCopyMemory(&disp, code + i + 4, sizeof(disp));
                imm = code[i + 8];
                target = windows[w].Base + i + KPP_BTS_RIP_LEN + (LONG_PTR)disp;
                if (imm > 4 || (target & 3u) != 0) {
                    continue;
                }
                if (!KppNtDataContains(target) || !KppNtDataContains(target + 3)) {
                    continue;
                }
                for (c = 0; c < candCount; c++) {
                    if (candTarget[c] == target) {
                        break;
                    }
                }
                if (c == candCount) {
                    if (candCount >= 16) {
                        continue;
                    }
                    candTarget[candCount] = target;
                    candVotes[candCount] = 0;
                    candBits[candCount] = 0;
                    candLastExport[candCount] = -1;
                    candCount++;
                }
                candBits[c] |= (1u << imm);
                if (candLastExport[c] != (LONG)e) {
                    candLastExport[c] = (LONG)e;
                    candVotes[c]++;
                }
            }
        }
    }

    for (e = 0; e < candCount; e++) {
        if (candVotes[e] > bestVotes) {
            bestVotes = candVotes[e];
            best = e;
        }
    }
    if (candCount == 0 || bestVotes < 2 || candBits[best] == 0) {
        return 0;
    }
    return candTarget[best];
}

/* ------------------------------------------------------------------------- */
/* File-system registration change list                                      */
/* ------------------------------------------------------------------------- */

static ULONG
KppCollectExportLeaTargets(PCSTR ExportName, PULONG_PTR Targets, ULONG MaxTargets)
{
    ULONG_PTR function;
    ULONG_PTR fnStart = 0;
    ULONG fnSize = 0;
    UCHAR code[KPP_SCAN_MAX_BYTES];
    ULONG offsets[32];
    ULONG size;

    if (ExportName == NULL || MaxTargets == 0 || MaxTargets > 32) {
        return 0;
    }
    function = (ULONG_PTR)KppGetKernelExport(ExportName);
    if (function == 0) {
        return 0;
    }
    if (!KppGetFunctionRange(function, &fnStart, &fnSize) || fnStart != function) {
        fnStart = function;
        fnSize = 0x100;
    }
    size = fnSize;
    if (size > sizeof(code)) {
        size = sizeof(code);
    }
    if (size < 7 || !KppSafeReadBytes(function, code, size)) {
        return 0;
    }
    return KppScanRipLeaTargets(function, code, size, Targets, offsets, MaxTargets);
}

/*
 * IopFsRegistrationChangeList is referenced by both the registration and the
 * unregistration path. Intersecting their LEA targets leaves the list head
 * and its push lock; only the list head passes list validation.
 */
static ULONG_PTR
KppFindFsListHead(VOID)
{
    ULONG_PTR reg[32];
    ULONG_PTR unreg[32];
    ULONG regCount;
    ULONG unregCount;
    ULONG i;
    ULONG j;

    regCount = KppCollectExportLeaTargets("IoRegisterFsRegistrationChangeMountAware", reg, 32);
    if (regCount == 0) {
        regCount = KppCollectExportLeaTargets("IoRegisterFsRegistrationChange", reg, 32);
    }
    unregCount = KppCollectExportLeaTargets("IoUnregisterFsRegistrationChange", unreg, 32);

    for (i = 0; i < regCount; i++) {
        if ((reg[i] & 7u) != 0 || !KppNtDataContains(reg[i])) {
            continue;
        }
        for (j = 0; j < unregCount; j++) {
            if (reg[i] == unreg[j]) {
                if (KppValidateListHead(reg[i])) {
                    return reg[i];
                }
                break;
            }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Object handle callbacks (ObRegisterCallbacks)                             */
/* ------------------------------------------------------------------------- */

/*
 * A callback-capable OBJECT_TYPE export (e.g. PsProcessType) is a data
 * variable holding POBJECT_TYPE. ObRegisterCallbacks itself requires
 * OBJECT_TYPE+0x42 to have 0x40 set before it inserts an operation block,
 * so the same flag is the filter here. The type's CallbackList at +0xc8 must
 * also pass list validation before we trust the pointer.
 */
static BOOLEAN
KppProbeObjectType(ULONG_PTR VariableAddress, PULONG_PTR ObjectTypeOut,
                   PWCHAR NameOut, ULONG NameChars)
{
    ULONG_PTR objectType = 0;
    UCHAR flags = 0;
    ULONG_PTR listHead;
    BOOLEAN truncated = FALSE;

    *ObjectTypeOut = 0;
    if (NameOut != NULL && NameChars > 0) {
        NameOut[0] = L'\0';
    }
    if (!KppNtDataContains(VariableAddress)) {
        return FALSE;
    }
    if (!KppSafeReadU64(VariableAddress, &objectType)) {
        return FALSE;
    }
    if (!KppIsKernelAddress(objectType) || (objectType & 7u) != 0) {
        return FALSE;
    }
    if (!KppSafeReadU8(objectType + KPP_OB_TYPEINFO_FLAGS_OFFSET, &flags)) {
        return FALSE;
    }
    if ((flags & KPP_OB_CALLBACK_SUPPORTED_FLAG) == 0) {
        return FALSE;
    }
    listHead = objectType + KPP_OB_CALLBACKLIST_OFFSET;
    if (!KppValidateListHead(listHead)) {
        return FALSE;
    }
    if (NameOut != NULL && NameChars > 0) {
        (VOID)KppReadUnicodeStringAt(objectType + KPP_OB_TYPE_NAME_OFFSET, NameOut, NameChars, &truncated);
    }
    *ObjectTypeOut = objectType;
    return TRUE;
}

static VOID
KppDeriveTypeName(PCSTR ExportName, PWCHAR Dest, ULONG DestChars)
{
    char buffer[64];
    ULONG len;
    ULONG i;
    ULONG cut;

    if (Dest == NULL || DestChars == 0) {
        return;
    }
    Dest[0] = L'\0';
    if (ExportName == NULL) {
        return;
    }

    len = (ULONG)strlen(ExportName);
    if (len >= sizeof(buffer)) {
        len = sizeof(buffer) - 1;
    }
    for (i = 0; i < len; i++) {
        buffer[i] = ExportName[i];
    }
    buffer[len] = '\0';
    cut = len;

    if (len > 10 && KppAsciiEndsWith(buffer, "ObjectType")) {
        cut = len - 10;
    } else if (len > 4 && KppAsciiEndsWith(buffer, "Type")) {
        cut = len - 4;
    }
    buffer[cut] = '\0';
    KppCopyAnsiToWide(buffer, Dest, DestChars);
}

static BOOLEAN
KppIsTypeExportName(PCSTR Name)
{
    if (Name == NULL) {
        return FALSE;
    }
    return KppAsciiEndsWith(Name, "Type");
}

static VOID
KppWalkObjectTypeList(KPP_OB_RESPONSE *Response, ULONG_PTR ObjectType, PCWSTR TypeName)
{
    ULONG_PTR head = ObjectType + KPP_OB_CALLBACKLIST_OFFSET;
    ULONG_PTR cur = 0;
    ULONG_PTR prev = head;
    ULONG guard;

    if (!KppSafeReadU64(head, &cur)) {
        return;
    }

    for (guard = 0; guard < KPP_LIST_WALK_LIMIT && cur != head &&
                    Response->Count < KPP_OB_MAX_ENTRIES; guard++) {
        ULONG_PTR next = 0;
        ULONG_PTR back = 0;
        ULONG_PTR block = 0;
        ULONG_PTR objTypeField = 0;
        ULONG_PTR pre = 0;
        ULONG_PTR post = 0;
        ULONG operations = 0;
        ULONG entryFlags = 0;
        KPP_OB_ENTRY *entry;
        ULONG i;
        BOOLEAN truncated = FALSE;

        if (!KppIsKernelAddress(cur) || (cur & 7u) != 0) {
            break;
        }
        if (!KppSafeReadU64(cur, &next) || !KppSafeReadU64(cur + 8, &back)) {
            break;
        }
        if (back != prev) {
            break;
        }

        entry = &Response->Entries[Response->Count];
        RtlZeroMemory(entry, sizeof(*entry));

        (VOID)KppSafeReadU32(cur + KPP_OB_ENTRY_OPERATIONS_OFFSET, &operations);
        (VOID)KppSafeReadU32(cur + KPP_OB_ENTRY_FLAGS_OFFSET, &entryFlags);
        (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_BLOCK_OFFSET, &block);
        (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_OBJECTTYPE_OFFSET, &objTypeField);
        (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_PRE_OFFSET, &pre);
        (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_POST_OFFSET, &post);

        entry->ListEntry = cur;
        entry->PreOperation = pre;
        entry->PostOperation = post;
        entry->ObjectType = (objTypeField != 0) ? objTypeField : ObjectType;
        entry->Operations = operations;
        if ((entryFlags & 1u) != 0) {
            entry->Flags |= KPP_OB_FLAG_ACTIVE;
        }

        if (KppIsKernelAddress(block)) {
            ULONG_PTR context = 0;
            (VOID)KppSafeReadU64(block + KPP_OB_BLOCK_CONTEXT_OFFSET, &context);
            entry->RegistrationContext = context;
            truncated = FALSE;
            if (KppReadUnicodeStringAt(block + KPP_OB_BLOCK_ALTITUDE_OFFSET,
                                       entry->Altitude, KPP_OB_ALTITUDE_CHARS, &truncated)) {
                if (truncated) {
                    entry->Flags |= KPP_OB_FLAG_ALTITUDE_TRUNC;
                }
                for (i = 0; i < KPP_OB_ALTITUDE_CHARS && entry->Altitude[i] != L'\0'; i++) {
                    entry->AltitudeChars++;
                }
            }
        }

        if (TypeName != NULL) {
            truncated = FALSE;
            for (i = 0; i + 1 < KPP_OB_TYPENAME_CHARS && TypeName[i] != L'\0'; i++) {
                entry->ObjectTypeName[i] = TypeName[i];
            }
            entry->ObjectTypeName[i] = L'\0';
            entry->ObjectTypeNameChars = i;
            if (TypeName[i] != L'\0') {
                entry->Flags |= KPP_OB_FLAG_TYPENAME_TRUNC;
            }
        }

        Response->Count++;
        prev = cur;
        cur = next;
    }
}

/* Resolves every exported callback-capable OBJECT_TYPE once. Safe to call
 * repeatedly; DriverEntry runs it before any IOCTL or watchdog starts. */
static VOID
KppBuildObTypeCache(VOID)
{
    ULONG exportCount;
    ULONG index;

    if (g_ObTypesReady) {
        return;
    }
    g_ObTypeCount = 0;
    exportCount = KppGetExportCount();

    for (index = 0; index < exportCount && g_ObTypeCount < 64; index++) {
        char nameBuf[KPP_EXPORT_NAME_MAX];
        ULONG_PTR variableAddress;
        ULONG_PTR objectType = 0;
        WCHAR typeName[KPP_OB_TYPENAME_CHARS];
        ULONG i;

        if (!KppGetExportNameBuf(index, nameBuf, sizeof(nameBuf), NULL)) {
            continue;
        }
        if (!KppIsTypeExportName(nameBuf)) {
            continue;
        }
        variableAddress = KppGetExportAddress(index);
        if (!KppProbeObjectType(variableAddress, &objectType, typeName, KPP_OB_TYPENAME_CHARS)) {
            continue;
        }
        for (i = 0; i < g_ObTypeCount; i++) {
            if (g_ObTypes[i] == objectType) {
                break;
            }
        }
        if (i < g_ObTypeCount) {
            continue;
        }
        if (typeName[0] == L'\0') {
            KppDeriveTypeName(nameBuf, typeName, KPP_OB_TYPENAME_CHARS);
        }
        g_ObTypes[g_ObTypeCount] = objectType;
        RtlCopyMemory(g_ObTypeNames[g_ObTypeCount], typeName, sizeof(typeName));
        g_ObTypeNames[g_ObTypeCount][KPP_OB_TYPENAME_CHARS - 1] = L'\0';
        g_ObTypeCount++;
    }
    g_ObTypesReady = TRUE;
}

NTSTATUS
KppEnumerateOb(KPP_OB_RESPONSE *Response)
{
    ULONG index;

    RtlZeroMemory(Response, sizeof(*Response));
    KppBuildObTypeCache();

    for (index = 0; index < g_ObTypeCount; index++) {
        Response->TypeCount++;
        KppWalkObjectTypeList(Response, g_ObTypes[index], g_ObTypeNames[index]);
    }

    return STATUS_SUCCESS;
}

ULONG
KppCountObCallbackTypes(VOID)
{
    KppBuildObTypeCache();
    return g_ObTypeCount;
}

/* ------------------------------------------------------------------------- */
/* Neutralization targets                                                    */
/* ------------------------------------------------------------------------- */

ULONG
KppCollectNotifyTargets(KPP_CALLBACK_TARGET *Targets, ULONG MaxTargets)
{
    ULONG_PTR arrays[3];
    ULONG tables[3];
    ULONG out = 0;
    ULONG a;
    ULONG slot;

    if (Targets == NULL || MaxTargets == 0) {
        return 0;
    }

    arrays[0] = g_ProcessArray; tables[0] = KPP_PATCH_TABLE_PROCESS;
    arrays[1] = g_ThreadArray;  tables[1] = KPP_PATCH_TABLE_THREAD;
    arrays[2] = g_ImageArray;   tables[2] = KPP_PATCH_TABLE_IMAGE;

    for (a = 0; a < 3; a++) {
        if (arrays[a] == 0) {
            continue;
        }
        for (slot = 0; slot < KPP_NOTIFY_SLOTS && out < MaxTargets; slot++) {
            ULONG64 raw = 0;
            ULONG64 function = 0;
            ULONG64 context = 0;
            ULONG_PTR block;

            if (!KppSafeReadU64(arrays[a] + ((ULONG_PTR)slot * sizeof(ULONG64)), &raw) || raw == 0) {
                continue;
            }
            block = (ULONG_PTR)raw & KPP_FAST_REF_MASK;
            if (!KppIsKernelAddress(block)) {
                continue;
            }
            if (!KppSafeReadU64(block + KPP_EX_CALLBACK_FUNCTION_OFFSET, &function) || function == 0) {
                continue;
            }
            if (!KppIsPlausibleCodeAddress((ULONG_PTR)function)) {
                continue;
            }
            (VOID)KppSafeReadU64(block + KPP_EX_CALLBACK_CONTEXT_OFFSET, &context);

            Targets[out].FunctionField = block + KPP_EX_CALLBACK_FUNCTION_OFFSET;
            Targets[out].Block = block;
            Targets[out].Context = (ULONG_PTR)context;
            Targets[out].Slot = slot;
            Targets[out].Table = tables[a];
            Targets[out].Kind = KPP_PATCH_KIND_NOTIFY;
            Targets[out].Reserved = 0;
            out++;
        }
    }
    return out;
}

static ULONG
KppCollectObjectTypeTargets(KPP_CALLBACK_TARGET *Targets, ULONG MaxTargets, ULONG_PTR ObjectType)
{
    ULONG_PTR head = ObjectType + KPP_OB_CALLBACKLIST_OFFSET;
    ULONG_PTR cur = 0;
    ULONG_PTR prev = head;
    ULONG out = 0;
    ULONG guard;

    if (Targets == NULL || MaxTargets == 0) {
        return 0;
    }
    if (!KppSafeReadU64(head, &cur)) {
        return 0;
    }

    for (guard = 0; guard < KPP_LIST_WALK_LIMIT && cur != head; guard++) {
        ULONG_PTR next = 0;
        ULONG_PTR back = 0;
        ULONG_PTR pre = 0;
        ULONG_PTR post = 0;

        if (out >= MaxTargets) {
            break;
        }
        if (!KppIsKernelAddress(cur) || (cur & 7u) != 0) {
            break;
        }
        if (!KppSafeReadU64(cur, &next) || !KppSafeReadU64(cur + 8, &back)) {
            break;
        }
        if (back != prev) {
            break;
        }

        (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_PRE_OFFSET, &pre);
        (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_POST_OFFSET, &post);

        if (pre != 0 && KppIsPlausibleCodeAddress(pre) && out < MaxTargets) {
            Targets[out].FunctionField = cur + KPP_OB_ENTRY_PRE_OFFSET;
            Targets[out].Block = cur;
            Targets[out].Context = 0;
            Targets[out].Slot = guard;
            Targets[out].Table = KPP_PATCH_TABLE_OB;
            Targets[out].Kind = KPP_PATCH_KIND_OB_PRE;
            Targets[out].Reserved = 0;
            out++;
        }
        if (post != 0 && KppIsPlausibleCodeAddress(post) && out < MaxTargets) {
            Targets[out].FunctionField = cur + KPP_OB_ENTRY_POST_OFFSET;
            Targets[out].Block = cur;
            Targets[out].Context = 0;
            Targets[out].Slot = guard;
            Targets[out].Table = KPP_PATCH_TABLE_OB;
            Targets[out].Kind = KPP_PATCH_KIND_OB_POST;
            Targets[out].Reserved = 0;
            out++;
        }

        prev = cur;
        cur = next;
    }
    return out;
}

ULONG
KppCollectObTargets(KPP_CALLBACK_TARGET *Targets, ULONG MaxTargets)
{
    ULONG index;
    ULONG out = 0;

    if (Targets == NULL || MaxTargets == 0) {
        return 0;
    }

    KppBuildObTypeCache();
    for (index = 0; index < g_ObTypeCount && out < MaxTargets; index++) {
        out += KppCollectObjectTypeTargets(Targets + out, MaxTargets - out, g_ObTypes[index]);
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* Own-entry self-audit (read-only)                                          */
/* ------------------------------------------------------------------------- */

static BOOLEAN
KppOwnRangeContains(ULONG_PTR ImageBase, ULONG ImageSize, ULONG_PTR Address)
{
    if (ImageBase == 0 || ImageSize == 0 || Address < ImageBase) {
        return FALSE;
    }
    return (Address - ImageBase) < (ULONG_PTR)ImageSize;
}

static BOOLEAN
KppOwnRef(ULONG_PTR ImageBase, ULONG ImageSize, ULONG_PTR DriverObject,
          ULONG_PTR CodeAddress, ULONG_PTR Context)
{
    if (KppOwnRangeContains(ImageBase, ImageSize, CodeAddress)) {
        return TRUE;
    }
    if (KppOwnRangeContains(ImageBase, ImageSize, Context)) {
        return TRUE;
    }
    return DriverObject != 0 && Context == DriverObject;
}

static ULONG
KppCountOwnNotifyEntries(ULONG_PTR ImageBase, ULONG ImageSize, ULONG_PTR DriverObject)
{
    ULONG_PTR arrays[3];
    ULONG a;
    ULONG total = 0;

    arrays[0] = g_ProcessArray;
    arrays[1] = g_ThreadArray;
    arrays[2] = g_ImageArray;

    for (a = 0; a < 3; a++) {
        ULONG slot;

        if (arrays[a] == 0) {
            continue;
        }
        for (slot = 0; slot < KPP_NOTIFY_SLOTS; slot++) {
            ULONG64 raw = 0;
            ULONG64 function = 0;
            ULONG64 context = 0;
            ULONG_PTR block;

            if (!KppSafeReadU64(arrays[a] + ((ULONG_PTR)slot * sizeof(ULONG64)), &raw) || raw == 0) {
                continue;
            }
            block = (ULONG_PTR)raw & KPP_FAST_REF_MASK;
            if (!KppIsKernelAddress(block)) {
                continue;
            }
            if (!KppSafeReadU64(block + KPP_EX_CALLBACK_FUNCTION_OFFSET, &function)) {
                continue;
            }
            (VOID)KppSafeReadU64(block + KPP_EX_CALLBACK_CONTEXT_OFFSET, &context);
            if (KppOwnRef(ImageBase, ImageSize, DriverObject,
                          (ULONG_PTR)function, (ULONG_PTR)context)) {
                total++;
            }
        }
    }
    return total;
}

static ULONG
KppCountOwnObEntries(ULONG_PTR ImageBase, ULONG ImageSize, ULONG_PTR DriverObject)
{
    ULONG index;
    ULONG total = 0;

    KppBuildObTypeCache();
    for (index = 0; index < g_ObTypeCount; index++) {
        ULONG_PTR head = g_ObTypes[index] + KPP_OB_CALLBACKLIST_OFFSET;
        ULONG_PTR cur = 0;
        ULONG_PTR prev = head;
        ULONG guard;

        if (!KppSafeReadU64(head, &cur)) {
            continue;
        }
        for (guard = 0; guard < KPP_LIST_WALK_LIMIT && cur != head; guard++) {
            ULONG_PTR next = 0;
            ULONG_PTR back = 0;
            ULONG_PTR pre = 0;
            ULONG_PTR post = 0;
            ULONG_PTR block = 0;
            ULONG_PTR context = 0;

            if (!KppIsKernelAddress(cur) || (cur & 7u) != 0) {
                break;
            }
            if (!KppSafeReadU64(cur, &next) || !KppSafeReadU64(cur + 8, &back)) {
                break;
            }
            if (back != prev) {
                break;
            }
            (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_PRE_OFFSET, &pre);
            (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_POST_OFFSET, &post);
            (VOID)KppSafeReadU64(cur + KPP_OB_ENTRY_BLOCK_OFFSET, &block);
            if (KppIsKernelAddress(block)) {
                (VOID)KppSafeReadU64(block + KPP_OB_BLOCK_CONTEXT_OFFSET, &context);
            }
            if (KppOwnRangeContains(ImageBase, ImageSize, pre) ||
                KppOwnRangeContains(ImageBase, ImageSize, post) ||
                KppOwnRef(ImageBase, ImageSize, DriverObject, 0, context)) {
                total++;
            }
            prev = cur;
            cur = next;
        }
    }
    return total;
}

static ULONG
KppCountOwnFsEntries(ULONG_PTR ImageBase, ULONG ImageSize, ULONG_PTR DriverObject)
{
    ULONG_PTR head = g_FsListHead;
    ULONG_PTR cur = 0;
    ULONG_PTR prev;
    ULONG guard;
    ULONG total = 0;

    if (head == 0 || !KppSafeReadU64(head, &cur)) {
        return 0;
    }
    prev = head;
    for (guard = 0; guard < KPP_LIST_WALK_LIMIT && cur != head; guard++) {
        ULONG_PTR next = 0;
        ULONG_PTR back = 0;
        ULONG_PTR entryDriver = 0;
        ULONG_PTR callback = 0;

        if (!KppIsKernelAddress(cur) || (cur & 7u) != 0) {
            break;
        }
        if (!KppSafeReadU64(cur, &next) || !KppSafeReadU64(cur + 8, &back)) {
            break;
        }
        if (back != prev) {
            break;
        }
        (VOID)KppSafeReadU64(cur + KPP_FS_ENTRY_DRIVER_OFFSET, &entryDriver);
        (VOID)KppSafeReadU64(cur + KPP_FS_ENTRY_CALLBACK_OFFSET, &callback);
        if (KppOwnRangeContains(ImageBase, ImageSize, callback) ||
            KppOwnRangeContains(ImageBase, ImageSize, entryDriver) ||
            (DriverObject != 0 && entryDriver == DriverObject)) {
            total++;
        }
        prev = cur;
        cur = next;
    }
    return total;
}

ULONG
KppCountOwnCallbackEntries(ULONG_PTR ImageBase, ULONG ImageSize, ULONG_PTR DriverObject)
{
    if (ImageBase == 0 || ImageSize == 0) {
        return 0;
    }
    return KppCountOwnNotifyEntries(ImageBase, ImageSize, DriverObject) +
           KppCountOwnObEntries(ImageBase, ImageSize, DriverObject) +
           KppCountOwnFsEntries(ImageBase, ImageSize, DriverObject);
}

/* ------------------------------------------------------------------------- */
/* Public initialization / table access                                      */
/* ------------------------------------------------------------------------- */

NTSTATUS
KppCallbacksInitialize(VOID)
{
    g_ProcessArray = (ULONG_PTR)KppFindNotifyArray("PsSetCreateProcessNotifyRoutine",
                                                   "PsSetCreateProcessNotifyRoutineEx");
    g_ThreadArray = (ULONG_PTR)KppFindNotifyArray("PsSetCreateThreadNotifyRoutine",
                                                  "PsSetCreateThreadNotifyRoutineEx");
    g_ImageArray = (ULONG_PTR)KppFindNotifyArray("PsSetLoadImageNotifyRoutineEx",
                                                 "PsSetLoadImageNotifyRoutine");
    g_FsListHead = KppFindFsListHead();
    g_NotifyMask = KppFindNotifyEnableMask();
    KppBuildObTypeCache();
    return STATUS_SUCCESS;
}

ULONG_PTR
KppGetTableAddress(KPP_TABLE_ID Id)
{
    switch (Id) {
    case KppTableProcess:    return g_ProcessArray;
    case KppTableThread:     return g_ThreadArray;
    case KppTableImage:      return g_ImageArray;
    case KppTableFsList:     return g_FsListHead;
    case KppTableNotifyMask: return g_NotifyMask;
    default:                 return 0;
    }
}

ULONG_PTR
KppGetNotifyMask(VOID)
{
    return g_NotifyMask;
}

/* ------------------------------------------------------------------------- */
/* Enumerators                                                               */
/* ------------------------------------------------------------------------- */

static VOID
KppEmitNotifyTable(KPP_NOTIFY_RESPONSE *Response, ULONG Kind, ULONG_PTR ArrayAddress)
{
    ULONG slot;

    if (ArrayAddress == 0) {
        return;
    }

    for (slot = 0; slot < KPP_NOTIFY_SLOTS && Response->Count < KPP_NOTIFY_MAX_ENTRIES; slot++) {
        ULONG64 raw = 0;
        ULONG64 function = 0;
        ULONG64 context = 0;
        ULONG_PTR block;
        KPP_NOTIFY_ENTRY *entry;

        if (!KppSafeReadU64(ArrayAddress + ((ULONG_PTR)slot * sizeof(ULONG64)), &raw) || raw == 0) {
            continue;
        }
        block = (ULONG_PTR)raw & KPP_FAST_REF_MASK;
        if (!KppIsKernelAddress(block)) {
            continue;
        }
        if (!KppSafeReadU64(block + KPP_EX_CALLBACK_FUNCTION_OFFSET, &function) || function == 0) {
            continue;
        }
        (VOID)KppSafeReadU64(block + KPP_EX_CALLBACK_CONTEXT_OFFSET, &context);

        entry = &Response->Entries[Response->Count];
        entry->Function = function;
        entry->Context = context;
        entry->Block = (ULONG64)block;
        entry->RawEntry = raw;
        entry->Slot = slot;
        entry->Kind = Kind;
        Response->Count++;
    }
}

NTSTATUS
KppEnumerateNotify(KPP_NOTIFY_RESPONSE *Response)
{
    RtlZeroMemory(Response, sizeof(*Response));
    KppEmitNotifyTable(Response, KPP_NOTIFY_PROCESS, g_ProcessArray);
    KppEmitNotifyTable(Response, KPP_NOTIFY_THREAD, g_ThreadArray);
    KppEmitNotifyTable(Response, KPP_NOTIFY_IMAGE, g_ImageArray);
    return STATUS_SUCCESS;
}

NTSTATUS
KppEnumerateFs(KPP_FS_RESPONSE *Response)
{
    ULONG_PTR head = g_FsListHead;
    ULONG_PTR cur = 0;
    ULONG_PTR prev;
    ULONG guard;

    RtlZeroMemory(Response, sizeof(*Response));
    if (head == 0 || !KppSafeReadU64(head, &cur)) {
        return STATUS_SUCCESS;
    }

    prev = head;
    for (guard = 0; guard < KPP_LIST_WALK_LIMIT && cur != head &&
                    Response->Count < KPP_FS_MAX_ENTRIES; guard++) {
        ULONG_PTR next = 0;
        ULONG_PTR back = 0;
        ULONG_PTR driverObject = 0;
        ULONG_PTR callback = 0;
        KPP_FS_ENTRY *entry;
        BOOLEAN truncated = FALSE;
        ULONG chars = 0;

        if (!KppIsKernelAddress(cur) || (cur & 7u) != 0) {
            break;
        }
        if (!KppSafeReadU64(cur, &next) || !KppSafeReadU64(cur + 8, &back)) {
            break;
        }
        if (back != prev) {
            break;
        }

        (VOID)KppSafeReadU64(cur + KPP_FS_ENTRY_DRIVER_OFFSET, &driverObject);
        (VOID)KppSafeReadU64(cur + KPP_FS_ENTRY_CALLBACK_OFFSET, &callback);

        entry = &Response->Entries[Response->Count];
        RtlZeroMemory(entry, sizeof(*entry));
        entry->EntryAddress = cur;
        entry->DriverObject = driverObject;
        entry->Callback = callback;

        if (KppIsKernelAddress(driverObject)) {
            PDRIVER_OBJECT driver = (PDRIVER_OBJECT)driverObject;
            ULONG_PTR driverNameAddress = (ULONG_PTR)&driver->DriverName;
            truncated = FALSE;
            if (KppReadUnicodeStringAt(driverNameAddress, entry->DriverName,
                                       KPP_FS_DRIVERNAME_CHARS, &truncated)) {
                while (chars < KPP_FS_DRIVERNAME_CHARS && entry->DriverName[chars] != L'\0') {
                    chars++;
                }
                entry->DriverNameChars = chars;
                if (chars > 0) {
                    entry->Flags |= KPP_FS_FLAG_DRIVER_NAMED;
                }
            }
        }

        Response->Count++;
        prev = cur;
        cur = next;
    }

    return STATUS_SUCCESS;
}

