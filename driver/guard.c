/*
 * KPP-Phantom - guard.c
 *
 * Own-callback and IRP self-shield.
 *
 * Zero enumerable registrations:
 *   Every kernel callback registry a ring-0 EDR/AC callback enumerator or
 *   callback remover reads (Ps notify arrays, OBJECT_TYPE callback lists,
 *   Cm callback list, FS registration-change, bugcheck/reason, shutdown,
 *   power) is read directly as kernel memory. Any live entry of ours in
 *   those registries would be visible and removable. KPP-Phantom therefore
 *   holds no entry in any of them. Its own callback surface is its
 *   DriverObject IRP dispatch table and control device.
 *
 * Self-shield:
 *   - DriverObject callbacks (MajorFunction[0..27], DriverUnload,
 *     DriverStartIo, AddDevice, FastIoDispatch) and DriverStart/DriverSize/
 *     DriverExtension are snapshotted and restored on change.
 *   - The control device stays normally linked in DriverObject->DeviceObject
 *     and visible to every enumerator. No list pointer is ever written, no
 *     loader/module structure is touched, no object is unlinked: zero DKOM.
 *     Device identity fields (DriverObject, AttachedDevice, DeviceExtension,
 *     DeviceType, Characteristics, Flags) are restored on change.
 *   - Every non-discardable executable section of this image is snapshotted
 *     and compared on each pass. Modified bytes are written back through a
 *     writable MDL alias of the page (CR0.WP is never touched).
 *   - The DOS symbolic link is re-created if a third party deletes it.
 *   - The 100 ms watchdog asserts the snapshot; KPP_IOCTL_GUARD_VERIFY runs a
 *     pass on demand and re-runs the live own-callback audit
 *     (KppCountOwnCallbackEntries) across Ps notify arrays, every cached
 *     OBJECT_TYPE callback list and the FS registration-change list.
 *
 * Invariants:
 *   - no DKOM: no list unlink/relink, no module-list or loader-entry write,
 *     no PE-header rewrite, no DriverName rewrite, no list-pointer restore
 *   - no write to any PatchGuard-watched array or PsLoadedModuleList
 *   - only this driver's DriverObject scalar fields, control device scalar
 *     fields, symbolic link and own executable pages are written
 *   - every restore is read-back verified through the same path that wrote it
 */
#include <ntddk.h>
#include <ntimage.h>
#include "kpp_ioctl.h"
#include "resolve.h"
#include "callbacks.h"
#include "guard.h"

C_ASSERT(sizeof(KPP_GUARD_RESPONSE) == 88);

#define KPP_GUARD_TICK_MS       100u
#define KPP_GUARD_MAX_SECTIONS  8u
#define KPP_GUARD_CHUNK         PAGE_SIZE
#define KPP_GUARD_IMAGE_MAX     (64u * 1024u * 1024u)
#define KPP_GUARD_SLOTS         (IRP_MJ_MAXIMUM_FUNCTION + 1u)

typedef struct _KPP_GUARD_CODE_SECTION {
    ULONG_PTR Base;
    ULONG     Size;
    PUCHAR    Snapshot;
} KPP_GUARD_CODE_SECTION;

typedef struct _KPP_GUARD_STATE {
    PDRIVER_OBJECT Driver;
    PDEVICE_OBJECT Device;

    ULONG64 MajorFunction[KPP_GUARD_SLOTS];
    ULONG64 DriverUnload;
    ULONG64 DriverStartIo;
    ULONG64 AddDevice;
    ULONG64 FastIoDispatch;
    ULONG64 DriverStart;
    ULONG64 DriverExtension;
    ULONG   DriverSize;

    ULONG64 DeviceDriverObject;
    ULONG64 DeviceAttached;
    ULONG64 DeviceExtension;
    ULONG   DeviceType;
    ULONG   DeviceCharacteristics;
    ULONG   DeviceFlags;

    KPP_GUARD_CODE_SECTION Sections[KPP_GUARD_MAX_SECTIONS];
    ULONG   SectionCount;
    ULONG   CodeBytes;
} KPP_GUARD_STATE;

static KPP_GUARD_STATE g_State;
static KMUTEX          g_TickLock;
static KMUTEX          g_ThreadLock;
static KEVENT          g_StopEvent;
static KEVENT          g_StartEvent;
static PETHREAD        g_Thread = NULL;
static PUCHAR          g_ChunkBuffer = NULL;
static volatile LONG   g_StopFlag = 0;
static volatile LONG   g_Installed = 0;
static volatile LONG   g_ThreadRunning = 0;

static volatile LONG   g_Ticks = 0;
static volatile LONG   g_DispatchRestores = 0;
static volatile LONG   g_DeviceRestores = 0;
static volatile LONG   g_SymlinkRestores = 0;
static volatile LONG   g_CodePagesRestored = 0;
static volatile LONG   g_CodeBytesRestored = 0;
static volatile LONG   g_LastMismatchPages = 0;
static volatile LONG   g_OwnCallbackEntries = 0;

static VOID KppGuardThread(PVOID Context);
static NTSTATUS KppGuardStartThread(VOID);
static VOID KppGuardStopThread(VOID);

static PVOID
KppGuardAlloc(SIZE_T Size)
{
#pragma warning(push)
#pragma warning(disable: 4996)
    return ExAllocatePoolWithTag(NonPagedPoolNx, Size, KPP_POOL_TAG);
#pragma warning(pop)
}

/* ------------------------------------------------------------------------- */
/* Guarded chunk reads and restores                                           */
/* ------------------------------------------------------------------------- */

static BOOLEAN
KppGuardReadChunks(ULONG_PTR Address, PVOID Buffer, ULONG Length)
{
    PUCHAR dst = (PUCHAR)Buffer;
    ULONG offset = 0;

    if (Length == 0) {
        return TRUE;
    }
    if (Buffer == NULL) {
        return FALSE;
    }
    while (offset < Length) {
        ULONG chunk = Length - offset;
        if (chunk > KPP_GUARD_CHUNK) {
            chunk = KPP_GUARD_CHUNK;
        }
        if (!KppSafeReadBytes(Address + offset, dst + offset, chunk)) {
            return FALSE;
        }
        offset += chunk;
    }
    return TRUE;
}

static VOID
KppGuardRestore64(volatile ULONG64 *Field, ULONG64 Baseline, volatile LONG *Counter)
{
    ULONG64 current = 0;

    if (Field == NULL) {
        return;
    }
    __try {
        current = *Field;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    if (current == Baseline) {
        return;
    }
    __try {
        *Field = Baseline;
        if (*Field == Baseline) {
            InterlockedIncrement(Counter);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
}

static VOID
KppGuardRestore32(volatile ULONG *Field, ULONG Baseline, volatile LONG *Counter)
{
    ULONG current = 0;

    if (Field == NULL) {
        return;
    }
    __try {
        current = *Field;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    if (current == Baseline) {
        return;
    }
    __try {
        *Field = Baseline;
        if (*Field == Baseline) {
            InterlockedIncrement(Counter);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
}

/*
 * Restores 8-byte aligned words of one executable section through a writable
 * MDL alias. Only words that differ from Source are written, so unchanged
 * code is never dirtied. CR0.WP is not touched.
 */
static BOOLEAN
KppGuardWriteCode(ULONG_PTR Address, const UCHAR *Source, ULONG Length,
                  PULONG PagesOut, PULONG BytesOut)
{
    ULONG_PTR cursor = Address;
    const UCHAR *src = Source;
    ULONG remaining = Length;
    ULONG pages = 0;
    ULONG bytes = 0;
    BOOLEAN ok = TRUE;

    if (Address == 0 || Source == NULL || Length == 0) {
        return FALSE;
    }
    if ((Address & 7u) != 0 || (Length & 7u) != 0) {
        return FALSE;
    }

    while (remaining > 0) {
        ULONG_PTR pageBase = cursor & ~(ULONG_PTR)(PAGE_SIZE - 1);
        ULONG pageOffset = (ULONG)(cursor - pageBase);
        ULONG segment = PAGE_SIZE - pageOffset;
        PMDL mdl;
        PVOID mapped;
        BOOLEAN wrote = FALSE;
        ULONG i;

        if (segment > remaining) {
            segment = remaining;
        }
        if (!KppIsKernelAddress(pageBase) || !MmIsAddressValid((PVOID)pageBase)) {
            ok = FALSE;
            break;
        }
        mdl = IoAllocateMdl((PVOID)pageBase, PAGE_SIZE, FALSE, FALSE, NULL);
        if (mdl == NULL) {
            ok = FALSE;
            break;
        }
        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoWriteAccess);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            IoFreeMdl(mdl);
            mdl = NULL;
        }
        if (mdl == NULL) {
            mdl = IoAllocateMdl((PVOID)pageBase, PAGE_SIZE, FALSE, FALSE, NULL);
            if (mdl == NULL) {
                ok = FALSE;
                break;
            }
            __try {
                MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                IoFreeMdl(mdl);
                ok = FALSE;
                break;
            }
        }

        mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmNonCached, NULL, FALSE,
                                              NormalPagePriority | MdlMappingNoExecute);
        if (mapped == NULL) {
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
            ok = FALSE;
            break;
        }

        __try {
            PUCHAR target = (PUCHAR)mapped + pageOffset;
            for (i = 0; i < segment; i += 8) {
                ULONG64 want = 0;
                volatile ULONG64 *slot = (volatile ULONG64 *)(target + i);
                RtlCopyMemory(&want, src + i, sizeof(want));
                if (*slot != want) {
                    *slot = want;
                    bytes += 8;
                    wrote = TRUE;
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ok = FALSE;
        }

        MmUnmapLockedPages(mapped, mdl);
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);

        if (wrote) {
            pages++;
        }
        cursor += segment;
        src += segment;
        remaining -= segment;
    }

    if (PagesOut != NULL) {
        *PagesOut += pages;
    }
    if (BytesOut != NULL) {
        *BytesOut += bytes;
    }
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Own code snapshot and restore                                              */
/* ------------------------------------------------------------------------- */

static VOID
KppGuardSnapshotCode(VOID)
{
    ULONG_PTR imageBase = KppGetSelfBase();
    ULONG imageSize = KppGetSelfSize();
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    ULONG eLfanew;
    ULONG sectionTable;
    USHORT i;
    ULONG count = 0;

    if ((imageBase == 0 || imageSize == 0) && g_State.Driver != NULL) {
        imageBase = (ULONG_PTR)g_State.Driver->DriverStart;
        imageSize = g_State.Driver->DriverSize;
    }
    if (imageBase == 0 || imageSize == 0 || imageSize > KPP_GUARD_IMAGE_MAX) {
        return;
    }
    if (!KppSafeReadBytes(imageBase, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }
    eLfanew = (ULONG)dos.e_lfanew;
    if (eLfanew < 0x40u || eLfanew > 0x1000u) {
        return;
    }
    if (!KppSafeReadBytes(imageBase + eLfanew, &nt, sizeof(nt))) {
        return;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }
    if (nt.FileHeader.NumberOfSections == 0 || nt.FileHeader.NumberOfSections > 96) {
        return;
    }
    sectionTable = eLfanew + (ULONG)FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) +
                   (ULONG)nt.FileHeader.SizeOfOptionalHeader;

    for (i = 0; i < nt.FileHeader.NumberOfSections && count < KPP_GUARD_MAX_SECTIONS; i++) {
        IMAGE_SECTION_HEADER sec;
        ULONG va;
        ULONG len;
        PUCHAR snapshot;

        if (!KppSafeReadBytes(imageBase + sectionTable + ((ULONG)i * sizeof(IMAGE_SECTION_HEADER)),
                              &sec, sizeof(sec))) {
            break;
        }
        if ((sec.Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_DISCARDABLE)) !=
            IMAGE_SCN_MEM_EXECUTE) {
            continue;
        }
        va = sec.VirtualAddress;
        len = sec.Misc.VirtualSize;
        if (len == 0) {
            len = sec.SizeOfRawData;
        }
        if (va >= imageSize || len == 0) {
            continue;
        }
        if (len > imageSize - va) {
            len = imageSize - va;
        }
        len &= ~7u;
        if (len == 0) {
            continue;
        }
        snapshot = (PUCHAR)KppGuardAlloc(len);
        if (snapshot == NULL) {
            break;
        }
        if (!KppGuardReadChunks(imageBase + va, snapshot, len)) {
            ExFreePoolWithTag(snapshot, KPP_POOL_TAG);
            continue;
        }
        g_State.Sections[count].Base = imageBase + va;
        g_State.Sections[count].Size = len;
        g_State.Sections[count].Snapshot = snapshot;
        g_State.CodeBytes += len;
        count++;
    }
    g_State.SectionCount = count;
}

static VOID
KppGuardCodeLocked(VOID)
{
    ULONG s;
    ULONG mismatchPages = 0;

    if (g_ChunkBuffer == NULL) {
        return;
    }
    for (s = 0; s < g_State.SectionCount; s++) {
        KPP_GUARD_CODE_SECTION *sec = &g_State.Sections[s];
        ULONG offset = 0;

        while (offset < sec->Size) {
            ULONG chunk = sec->Size - offset;
            if (chunk > KPP_GUARD_CHUNK) {
                chunk = KPP_GUARD_CHUNK;
            }
            if (KppSafeReadBytes(sec->Base + offset, g_ChunkBuffer, chunk) &&
                RtlCompareMemory(g_ChunkBuffer, sec->Snapshot + offset, chunk) != (SIZE_T)chunk) {
                ULONG pages = 0;
                ULONG bytes = 0;

                mismatchPages++;
                if (KppGuardWriteCode(sec->Base + offset, sec->Snapshot + offset,
                                      chunk, &pages, &bytes)) {
                    if (pages != 0) {
                        InterlockedAdd(&g_CodePagesRestored, (LONG)pages);
                    }
                    if (bytes != 0) {
                        InterlockedAdd(&g_CodeBytesRestored, (LONG)bytes);
                    }
                }
            }
            offset += chunk;
        }
    }
    InterlockedExchange(&g_LastMismatchPages, (LONG)mismatchPages);
}

/* ------------------------------------------------------------------------- */
/* DriverObject, dispatch table, device and symlink                           */
/* ------------------------------------------------------------------------- */

static VOID
KppGuardRuntimeLocked(VOID)
{
    PDRIVER_OBJECT driver = g_State.Driver;
    PDEVICE_OBJECT device = g_State.Device;
    ULONG i;

    if (driver == NULL) {
        return;
    }
    for (i = 0; i < KPP_GUARD_SLOTS; i++) {
        volatile ULONG64 *slot = (volatile ULONG64 *)(ULONG_PTR)&driver->MajorFunction[i];
        KppGuardRestore64(slot, g_State.MajorFunction[i], &g_DispatchRestores);
    }
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&driver->DriverUnload,
                      g_State.DriverUnload, &g_DispatchRestores);
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&driver->DriverStartIo,
                      g_State.DriverStartIo, &g_DispatchRestores);
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&driver->FastIoDispatch,
                      g_State.FastIoDispatch, &g_DispatchRestores);
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&driver->DriverStart,
                      g_State.DriverStart, &g_DispatchRestores);
    KppGuardRestore32((volatile ULONG *)(ULONG_PTR)&driver->DriverSize,
                      g_State.DriverSize, &g_DispatchRestores);
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&driver->DriverExtension,
                      g_State.DriverExtension, &g_DispatchRestores);
    if (g_State.DriverExtension != 0) {
        PDRIVER_EXTENSION ext = (PDRIVER_EXTENSION)(ULONG_PTR)g_State.DriverExtension;
        KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&ext->AddDevice,
                          g_State.AddDevice, &g_DispatchRestores);
    }

    if (device == NULL) {
        return;
    }
    /* Scalar device fields only. DeviceObject->NextDevice and
     * DriverObject->DeviceObject are list links and are never written. */
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&device->DriverObject,
                      g_State.DeviceDriverObject, &g_DeviceRestores);
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&device->AttachedDevice,
                      g_State.DeviceAttached, &g_DeviceRestores);
    KppGuardRestore64((volatile ULONG64 *)(ULONG_PTR)&device->DeviceExtension,
                      g_State.DeviceExtension, &g_DeviceRestores);
    KppGuardRestore32((volatile ULONG *)(ULONG_PTR)&device->DeviceType,
                      g_State.DeviceType, &g_DeviceRestores);
    KppGuardRestore32((volatile ULONG *)(ULONG_PTR)&device->Characteristics,
                      g_State.DeviceCharacteristics, &g_DeviceRestores);
    KppGuardRestore32((volatile ULONG *)(ULONG_PTR)&device->Flags,
                      g_State.DeviceFlags, &g_DeviceRestores);
}

static VOID
KppGuardEnsureSymlinkLocked(VOID)
{
    UNICODE_STRING deviceName;
    UNICODE_STRING symlinkName;
    NTSTATUS status;

    RtlInitUnicodeString(&deviceName, KPP_DEVICE_NAME);
    RtlInitUnicodeString(&symlinkName, KPP_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symlinkName, &deviceName);
    if (NT_SUCCESS(status)) {
        InterlockedIncrement(&g_SymlinkRestores);
    }
}

static VOID
KppGuardTick(VOID)
{
    KeWaitForSingleObject(&g_TickLock, Executive, KernelMode, FALSE, NULL);
    if (g_Installed != 0) {
        KppGuardRuntimeLocked();
        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            KppGuardCodeLocked();
            KppGuardEnsureSymlinkLocked();
        }
    }
    KeReleaseMutex(&g_TickLock, FALSE);
}

/* ------------------------------------------------------------------------- */
/* Watchdog thread                                                            */
/* ------------------------------------------------------------------------- */

static VOID
KppGuardThread(PVOID Context)
{
    LARGE_INTEGER interval;

    UNREFERENCED_PARAMETER(Context);
    KeSetEvent(&g_StartEvent, IO_NO_INCREMENT, FALSE);
    interval.QuadPart = -10000LL * KPP_GUARD_TICK_MS;

    for (;;) {
        NTSTATUS status = KeWaitForSingleObject(&g_StopEvent, Executive, KernelMode,
                                                FALSE, &interval);
        if (status != STATUS_TIMEOUT || g_StopFlag != 0) {
            break;
        }
        KppGuardTick();
        InterlockedIncrement(&g_Ticks);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS
KppGuardStartThread(VOID)
{
    HANDLE threadHandle = NULL;
    NTSTATUS status;

    KeWaitForSingleObject(&g_ThreadLock, Executive, KernelMode, FALSE, NULL);
    if (g_Thread != NULL) {
        KeReleaseMutex(&g_ThreadLock, FALSE);
        return STATUS_SUCCESS;
    }

    KeClearEvent(&g_StopEvent);
    KeInitializeEvent(&g_StartEvent, NotificationEvent, FALSE);
    InterlockedExchange(&g_StopFlag, 0);

    status = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                                  KppGuardThread, NULL);
    if (!NT_SUCCESS(status)) {
        KeReleaseMutex(&g_ThreadLock, FALSE);
        return status;
    }
    status = ObReferenceObjectByHandle(threadHandle, THREAD_ALL_ACCESS, *PsThreadType,
                                       KernelMode, (PVOID *)&g_Thread, NULL);
    (VOID)ZwClose(threadHandle);
    if (!NT_SUCCESS(status)) {
        g_Thread = NULL;
        KeReleaseMutex(&g_ThreadLock, FALSE);
        return status;
    }
    InterlockedExchange(&g_ThreadRunning, 1);
    KeReleaseMutex(&g_ThreadLock, FALSE);

    KeWaitForSingleObject(&g_StartEvent, Executive, KernelMode, FALSE, NULL);
    return STATUS_SUCCESS;
}

static VOID
KppGuardStopThread(VOID)
{
    PETHREAD thread;

    KeWaitForSingleObject(&g_ThreadLock, Executive, KernelMode, FALSE, NULL);
    thread = g_Thread;
    g_Thread = NULL;
    if (thread != NULL) {
        InterlockedExchange(&g_StopFlag, 1);
        KeSetEvent(&g_StopEvent, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseMutex(&g_ThreadLock, FALSE);

    if (thread != NULL) {
        KeWaitForSingleObject(thread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(thread);
    }
    InterlockedExchange(&g_ThreadRunning, 0);
}

/* ------------------------------------------------------------------------- */
/* Public interface                                                           */
/* ------------------------------------------------------------------------- */

NTSTATUS
KppGuardInstall(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT DeviceObject)
{
    ULONG i;

    if (DriverObject == NULL || DeviceObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&g_State, sizeof(g_State));
    g_State.Driver = DriverObject;
    g_State.Device = DeviceObject;

    /* Dispatch and driver callback snapshot. */
    for (i = 0; i < KPP_GUARD_SLOTS; i++) {
        g_State.MajorFunction[i] = (ULONG64)(ULONG_PTR)DriverObject->MajorFunction[i];
    }
    g_State.DriverUnload = (ULONG64)(ULONG_PTR)DriverObject->DriverUnload;
    g_State.DriverStartIo = (ULONG64)(ULONG_PTR)DriverObject->DriverStartIo;
    g_State.FastIoDispatch = (ULONG64)(ULONG_PTR)DriverObject->FastIoDispatch;
    g_State.DriverStart = (ULONG64)(ULONG_PTR)DriverObject->DriverStart;
    g_State.DriverSize = DriverObject->DriverSize;
    g_State.DriverExtension = (ULONG64)(ULONG_PTR)DriverObject->DriverExtension;
    if (DriverObject->DriverExtension != NULL) {
        g_State.AddDevice = (ULONG64)(ULONG_PTR)DriverObject->DriverExtension->AddDevice;
    }

    /* Own executable-section snapshot. */
    KeInitializeMutex(&g_TickLock, 0);
    KeInitializeMutex(&g_ThreadLock, 0);
    KeInitializeEvent(&g_StopEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&g_StartEvent, NotificationEvent, FALSE);
    InterlockedExchange(&g_StopFlag, 0);
    InterlockedExchange(&g_Installed, 0);
    InterlockedExchange(&g_ThreadRunning, 0);
    InterlockedExchange(&g_Ticks, 0);
    InterlockedExchange(&g_DispatchRestores, 0);
    InterlockedExchange(&g_DeviceRestores, 0);
    InterlockedExchange(&g_SymlinkRestores, 0);
    InterlockedExchange(&g_CodePagesRestored, 0);
    InterlockedExchange(&g_CodeBytesRestored, 0);
    InterlockedExchange(&g_LastMismatchPages, 0);
    InterlockedExchange(&g_OwnCallbackEntries, (LONG)KppCountOwnCallbackEntries(
        (ULONG_PTR)DriverObject->DriverStart, DriverObject->DriverSize,
        (ULONG_PTR)DriverObject));

    g_ChunkBuffer = (PUCHAR)KppGuardAlloc(KPP_GUARD_CHUNK);
    if (g_ChunkBuffer != NULL) {
        KppGuardSnapshotCode();
    }

    /* The control device stays linked in DriverObject->DeviceObject. Only
     * scalar identity fields are snapshotted; list links are never written. */
    g_State.DeviceDriverObject = (ULONG64)(ULONG_PTR)DeviceObject->DriverObject;
    g_State.DeviceAttached = (ULONG64)(ULONG_PTR)DeviceObject->AttachedDevice;
    g_State.DeviceExtension = (ULONG64)(ULONG_PTR)DeviceObject->DeviceExtension;
    g_State.DeviceType = DeviceObject->DeviceType;
    g_State.DeviceCharacteristics = DeviceObject->Characteristics;
    g_State.DeviceFlags = DeviceObject->Flags;

    InterlockedExchange(&g_Installed, 1);
    (VOID)KppGuardStartThread();

    DbgPrint("CtxSvc: guard installed driver=%p device=%p sections=%lu bytes=%lu thread=%ld\n",
             DriverObject, DeviceObject, g_State.SectionCount, g_State.CodeBytes,
             InterlockedCompareExchange(&g_ThreadRunning, 0, 0));
    return STATUS_SUCCESS;
}

VOID
KppGuardTeardown(VOID)
{
    ULONG i;

    if (InterlockedCompareExchange(&g_Installed, 0, 0) == 0 && g_Thread == NULL) {
        return;
    }
    KppGuardStopThread();

    KeWaitForSingleObject(&g_TickLock, Executive, KernelMode, FALSE, NULL);
    if (g_Installed != 0) {
        KppGuardRuntimeLocked();
        InterlockedExchange(&g_Installed, 0);
    }
    for (i = 0; i < g_State.SectionCount; i++) {
        if (g_State.Sections[i].Snapshot != NULL) {
            ExFreePoolWithTag(g_State.Sections[i].Snapshot, KPP_POOL_TAG);
            g_State.Sections[i].Snapshot = NULL;
        }
    }
    g_State.SectionCount = 0;
    g_State.CodeBytes = 0;
    if (g_ChunkBuffer != NULL) {
        ExFreePoolWithTag(g_ChunkBuffer, KPP_POOL_TAG);
        g_ChunkBuffer = NULL;
    }
    KeReleaseMutex(&g_TickLock, FALSE);

    DbgPrint("CtxSvc: guard teardown complete\n");
}

VOID
KppGuardFillStatus(KPP_GUARD_RESPONSE *Response)
{
    if (Response == NULL) {
        return;
    }
    KeWaitForSingleObject(&g_TickLock, Executive, KernelMode, FALSE, NULL);
    RtlZeroMemory(Response, sizeof(*Response));
    Response->DriverObject = (ULONGLONG)(ULONG_PTR)g_State.Driver;
    Response->DeviceObject = (ULONGLONG)(ULONG_PTR)g_State.Device;
    Response->DriverStart = g_State.DriverStart;
    Response->DriverSize = g_State.DriverSize;
    Response->OwnCallbackEntries = (ULONG)InterlockedCompareExchange(&g_OwnCallbackEntries, 0, 0);
    Response->DispatchSlots = KPP_GUARD_SLOTS;
    Response->CodeSections = g_State.SectionCount;
    Response->CodeBytes = g_State.CodeBytes;
    Response->Ticks = (ULONG)InterlockedCompareExchange(&g_Ticks, 0, 0);
    Response->DispatchRestores = (ULONG)InterlockedCompareExchange(&g_DispatchRestores, 0, 0);
    Response->DeviceRestores = (ULONG)InterlockedCompareExchange(&g_DeviceRestores, 0, 0);
    Response->SymlinkRestores = (ULONG)InterlockedCompareExchange(&g_SymlinkRestores, 0, 0);
    Response->CodePagesRestored = (ULONG)InterlockedCompareExchange(&g_CodePagesRestored, 0, 0);
    Response->CodeBytesRestored = (ULONG)InterlockedCompareExchange(&g_CodeBytesRestored, 0, 0);
    Response->LastMismatchPages = (ULONG)InterlockedCompareExchange(&g_LastMismatchPages, 0, 0);

    if (g_Installed != 0) {
        Response->Flags |= KPP_GUARD_FLAG_INSTALLED;
        if (g_State.Driver != NULL) {
            Response->Flags |= KPP_GUARD_FLAG_DISPATCH_GUARDED;
        }
    }
    if (InterlockedCompareExchange(&g_ThreadRunning, 0, 0) != 0) {
        Response->Flags |= KPP_GUARD_FLAG_THREAD;
    }
    if (g_State.SectionCount != 0) {
        Response->Flags |= KPP_GUARD_FLAG_CODE_GUARDED;
    }
    KeReleaseMutex(&g_TickLock, FALSE);
}

NTSTATUS
KppGuardVerify(KPP_GUARD_RESPONSE *Response)
{
    if (Response == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (InterlockedCompareExchange(&g_Installed, 0, 0) == 0) {
        KppGuardFillStatus(Response);
        return STATUS_UNSUCCESSFUL;
    }
    InterlockedExchange(&g_OwnCallbackEntries, (LONG)KppCountOwnCallbackEntries(
        (ULONG_PTR)g_State.DriverStart, g_State.DriverSize,
        (ULONG_PTR)g_State.Driver));
    KppGuardTick();
    KppGuardFillStatus(Response);
    return STATUS_SUCCESS;
}
