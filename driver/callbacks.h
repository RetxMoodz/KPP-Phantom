/*
 * KPP-Phantom - callback table resolution and enumeration (read-only).
 */
#ifndef KPP_CALLBACKS_H
#define KPP_CALLBACKS_H

#include <ntddk.h>
#include "kpp_ioctl.h"

typedef enum _KPP_TABLE_ID {
    KppTableProcess = 0,
    KppTableThread = 1,
    KppTableImage = 2,
    KppTableFsList = 3
} KPP_TABLE_ID;

/* Resolves the tables once (DriverEntry, PASSIVE_LEVEL). Never returns a
 * failure for partially resolved tables; query the flags via GET_INFO. */
NTSTATUS KppCallbacksInitialize(VOID);

ULONG_PTR KppGetTableAddress(KPP_TABLE_ID Id);

/* Number of exported OBJECT_TYPEs that permit ObRegisterCallbacks. */
ULONG KppCountObCallbackTypes(VOID);

/* All three clear the response before filling it. */
NTSTATUS KppEnumerateNotify(KPP_NOTIFY_RESPONSE *Response);
NTSTATUS KppEnumerateOb(KPP_OB_RESPONSE *Response);
NTSTATUS KppEnumerateFs(KPP_FS_RESPONSE *Response);

/* ---- neutralization targets (read-only description of live pool blocks) -- */

#define KPP_TARGET_MAX 384u

typedef struct _KPP_CALLBACK_TARGET {
    ULONG_PTR FunctionField;  /* address of Function / PreOperation / PostOperation */
    ULONG_PTR Block;          /* owning pool block */
    ULONG_PTR Context;
    ULONG     Slot;
    ULONG     Table;          /* KPP_PATCH_TABLE_* */
    ULONG     Kind;           /* KPP_PATCH_KIND_* */
    ULONG     Reserved;
} KPP_CALLBACK_TARGET;

/* Both emit only entries whose current field holds a plausible kernel code
 * pointer; invalid/empty slots are skipped. Returns the number emitted. */
ULONG KppCollectNotifyTargets(KPP_CALLBACK_TARGET *Targets, ULONG MaxTargets);
ULONG KppCollectObTargets(KPP_CALLBACK_TARGET *Targets, ULONG MaxTargets);

#endif /* KPP_CALLBACKS_H */
