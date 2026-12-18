/*
 * KPP-Phantom - shared kernel/user ABI.
 *
 * Included by the WDK driver only. The Rust client (cli/src/abi.rs) mirrors
 * these declarations byte for byte; the size assertions in abi.rs guard it.
 *
 * Every IOCTL is METHOD_BUFFERED and takes no input buffer.
 */
#ifndef KPP_IOCTL_H
#define KPP_IOCTL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

#define KPP_DRIVER_VERSION      0x0201u

/* The control device intentionally does not carry the project name. */
#define KPP_DEVICE_NAME         L"\\Device\\CtxSvc"
#define KPP_SYMLINK_NAME        L"\\DosDevices\\CtxSvc"
#define KPP_WIN32_DEVICE_PATH   L"\\\\.\\CtxSvc"

#define KPP_IOCTL_GET_INFO      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_ENUM_NOTIFY   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_ENUM_OB       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_ENUM_FS       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)

/* KPP-safe pool-level callback neutralization (see hide.c). */
#define KPP_IOCTL_HIDE_NOTIFY   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_HIDE_OB       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_PATCH_STATUS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_RESTORE_ALL   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_RESTORE_ONE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_RUNTIME_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_GUARD_STATUS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_READ_ACCESS)
#define KPP_IOCTL_GUARD_VERIFY   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_READ_ACCESS)

#define KPP_PATCH_MAX           384u

#define KPP_PATCH_KIND_NOTIFY   0u
#define KPP_PATCH_KIND_OB_PRE   1u
#define KPP_PATCH_KIND_OB_POST  2u
/* Ghost-mode entry patches: Field = callback entry, Original/Replacement =
 * 8-byte little-endian code head (first bytes are what changed). */
#define KPP_PATCH_KIND_ENTRY_VOID 3u  /* C3 at entry (VOID callback) */
#define KPP_PATCH_KIND_ENTRY_ZERO 4u  /* 33 C0 C3 at entry (OB pre-op) */
/* Phantom-mode patches: no callback pointer or callback code is modified.
 *   MASK_NOTIFY: Field = PspNotifyEnableMask, Original = value found,
 *                Replacement = bits cleared (restore ORs them back).
 *   OB_RUNDOWN : Field = op block rundown ref (+0x38), Original = value found,
 *                Replacement = completed value (1). */
#define KPP_PATCH_KIND_MASK_NOTIFY 5u
#define KPP_PATCH_KIND_OB_RUNDOWN  6u

/* Replacement source for the neutralization stubs. */
#define KPP_HIDE_MODE_OWN       0u  /* stubs inside this driver */
#define KPP_HIDE_MODE_NT        1u  /* real ntoskrnl function: xor eax,eax; ret */
#define KPP_HIDE_MODE_GHOST     2u  /* entry disarm in place; pointers untouched */
#define KPP_HIDE_MODE_PHANTOM   3u  /* notify mask + OB rundown; zero code edits */

/* KPP_PATCH_RECORD.Table */
#define KPP_PATCH_TABLE_PROCESS 0u
#define KPP_PATCH_TABLE_THREAD  1u
#define KPP_PATCH_TABLE_IMAGE   2u
#define KPP_PATCH_TABLE_OB      3u
#define KPP_PATCH_TABLE_NOTIFY_MASK 4u

/* The notify tables are fixed arrays of 64 EX_CALLBACK pointers each. */
#define KPP_NOTIFY_SLOTS        64u
#define KPP_NOTIFY_MAX_ENTRIES  (3u * KPP_NOTIFY_SLOTS)
#define KPP_OB_MAX_ENTRIES      64u
#define KPP_FS_MAX_ENTRIES      64u
#define KPP_OB_ALTITUDE_CHARS   64u
#define KPP_OB_TYPENAME_CHARS   32u
#define KPP_FS_DRIVERNAME_CHARS 64u

/* KPP_NOTIFY_ENTRY.Kind */
#define KPP_NOTIFY_PROCESS      0u
#define KPP_NOTIFY_THREAD       1u
#define KPP_NOTIFY_IMAGE        2u

/* KPP_INFO_RESPONSE.Flags */
#define KPP_INFO_FLAG_PROCESS   (1u << 0)
#define KPP_INFO_FLAG_THREAD    (1u << 1)
#define KPP_INFO_FLAG_IMAGE     (1u << 2)
#define KPP_INFO_FLAG_FS_LIST   (1u << 3)

/* KPP_OB_ENTRY.Flags */
#define KPP_OB_FLAG_ALTITUDE_TRUNC  (1u << 0)
#define KPP_OB_FLAG_ACTIVE          (1u << 1)
#define KPP_OB_FLAG_TYPENAME_TRUNC  (1u << 2)

/* KPP_FS_ENTRY.Flags */
#define KPP_FS_FLAG_DRIVER_NAMED    (1u << 0)

typedef struct _KPP_INFO_RESPONSE {
    ULONG     Version;
    ULONG     NtBuildNumber;
    ULONGLONG NtBase;
    ULONGLONG NtSize;
    ULONGLONG ProcessArray;
    ULONGLONG ThreadArray;
    ULONGLONG ImageArray;
    ULONGLONG FsListHead;
    ULONG     Flags;
    ULONG     ObTypeCount;
    ULONG     Reserved[2];
    ULONGLONG DriverBase;
    ULONGLONG DriverSize;
} KPP_INFO_RESPONSE;

typedef struct _KPP_NOTIFY_ENTRY {
    ULONGLONG Function;
    ULONGLONG Context;
    ULONGLONG Block;
    ULONGLONG RawEntry;
    ULONG     Slot;
    ULONG     Kind;
} KPP_NOTIFY_ENTRY;

typedef struct _KPP_NOTIFY_RESPONSE {
    ULONG            Count;
    ULONG            Reserved;
    KPP_NOTIFY_ENTRY Entries[KPP_NOTIFY_MAX_ENTRIES];
} KPP_NOTIFY_RESPONSE;

typedef struct _KPP_OB_ENTRY {
    ULONGLONG ListEntry;
    ULONGLONG PreOperation;
    ULONGLONG PostOperation;
    ULONGLONG RegistrationContext;
    ULONGLONG ObjectType;
    ULONG     ObjectTypeNameChars;
    ULONG     Operations;
    ULONG     AltitudeChars;
    ULONG     Flags;
    WCHAR     Altitude[KPP_OB_ALTITUDE_CHARS];
    WCHAR     ObjectTypeName[KPP_OB_TYPENAME_CHARS];
} KPP_OB_ENTRY;

typedef struct _KPP_OB_RESPONSE {
    ULONG         Count;
    ULONG         TypeCount;
    KPP_OB_ENTRY  Entries[KPP_OB_MAX_ENTRIES];
} KPP_OB_RESPONSE;

typedef struct _KPP_FS_ENTRY {
    ULONGLONG EntryAddress;
    ULONGLONG DriverObject;
    ULONGLONG Callback;
    ULONG     DriverNameChars;
    ULONG     Flags;
    WCHAR     DriverName[KPP_FS_DRIVERNAME_CHARS];
} KPP_FS_ENTRY;

typedef struct _KPP_FS_RESPONSE {
    ULONG        Count;
    ULONG        Reserved;
    KPP_FS_ENTRY Entries[KPP_FS_MAX_ENTRIES];
} KPP_FS_RESPONSE;

/* ---- hide engine ABI ---------------------------------------------------- */

typedef struct _KPP_PATCH_RECORD {
    ULONGLONG Field;        /* address of the pool pointer we rewrote */
    ULONGLONG Original;     /* value found before the patch */
    ULONGLONG Replacement;  /* stub installed */
    ULONG     Kind;         /* KPP_PATCH_KIND_* */
    ULONG     Table;        /* KPP_PATCH_TABLE_* */
    ULONG     Slot;
    ULONG     Active;
} KPP_PATCH_RECORD;

typedef struct _KPP_PATCH_RESPONSE {
    ULONG            Count;
    ULONG            Reserved;
    KPP_PATCH_RECORD Records[KPP_PATCH_MAX];
} KPP_PATCH_RESPONSE;

typedef struct _KPP_HIDE_RESPONSE {
    ULONG Patched;
    ULONG Skipped;
    ULONG Failed;
    ULONG TotalActive;
    ULONG Mode;        /* KPP_HIDE_MODE_* actually applied */
} KPP_HIDE_RESPONSE;

typedef struct _KPP_RESTORE_ONE_REQUEST {
    ULONG Index;
    ULONG Reserved;
} KPP_RESTORE_ONE_REQUEST;

typedef struct _KPP_HIDE_REQUEST {
    ULONG Mode;        /* KPP_HIDE_MODE_* */
    ULONG Reserved;
} KPP_HIDE_REQUEST;

/* ---- runtime status (neutralization watchdog / notify mask) ------------- */

#define KPP_RUNTIME_FLAG_MASK_RESOLVED  (1u << 0)
#define KPP_RUNTIME_FLAG_WATCHDOG       (1u << 1)

typedef struct _KPP_RUNTIME_RESPONSE {
    ULONG     NotifyMaskPatched; /* 1 when mask patch record is active */
    ULONG     WatchdogRuns;      /* periodic reapply ticks */
    ULONGLONG NotifyMask;
    ULONG     NotifyMaskValue;
    ULONG     Flags;             /* KPP_RUNTIME_FLAG_* */
} KPP_RUNTIME_RESPONSE;

/* ---- own-callback / IRP self-shield ------------------------------------ */

#define KPP_GUARD_FLAG_INSTALLED          (1u << 0)
#define KPP_GUARD_FLAG_THREAD             (1u << 1)
#define KPP_GUARD_FLAG_CODE_GUARDED       (1u << 3)
#define KPP_GUARD_FLAG_DISPATCH_GUARDED   (1u << 4)

typedef struct _KPP_GUARD_RESPONSE {
    ULONGLONG DriverObject;
    ULONGLONG DeviceObject;
    ULONGLONG DriverStart;
    ULONG     DriverSize;
    ULONG     Flags;              /* KPP_GUARD_FLAG_* */
    ULONG     OwnCallbackEntries; /* entries in enumerable callback registries (0) */
    ULONG     DispatchSlots;      /* IRP_MJ_* slots snapshotted */
    ULONG     CodeSections;       /* own executable sections guarded */
    ULONG     CodeBytes;          /* bytes snapshotted */
    ULONG     Ticks;              /* watchdog passes completed */
    ULONG     DispatchRestores;   /* DriverObject/dispatch field restores */
    ULONG     DeviceRestores;     /* device object field restores */
    ULONG     SymlinkRestores;    /* DOS symlink re-creations */
    ULONG     CodePagesRestored;  /* code pages rewritten */
    ULONG     CodeBytesRestored;  /* code bytes rewritten */
    ULONG     LastMismatchPages;  /* mismatching pages on the last pass */
    ULONG     Reserved;
    ULONG     Reserved2;
    ULONG     Reserved3;
} KPP_GUARD_RESPONSE;

#endif /* KPP_IOCTL_H */
