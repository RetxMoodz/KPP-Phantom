/*
 * KPP-Phantom - hide.h
 *
 * KPP-safe callback neutralization: pool-block pointer swaps, in-place entry
 * disarm, and zero-edit phantom mode (notify mask + Ob rundown refs). The
 * watched notify arrays and PsLoadedModuleList links are never written.
 */
#ifndef KPP_HIDE_H
#define KPP_HIDE_H

#include <ntddk.h>
#include "kpp_ioctl.h"

NTSTATUS KppHideInitialize(VOID);

NTSTATUS KppHideNotify(const KPP_HIDE_REQUEST *Request, KPP_HIDE_RESPONSE *Response);
NTSTATUS KppHideOb(const KPP_HIDE_REQUEST *Request, KPP_HIDE_RESPONSE *Response);
NTSTATUS KppHideStatus(KPP_PATCH_RESPONSE *Response);
NTSTATUS KppHideRestoreAll(KPP_HIDE_RESPONSE *Response);
NTSTATUS KppHideRestoreOne(const KPP_RESTORE_ONE_REQUEST *Request, KPP_HIDE_RESPONSE *Response);

/* Fills the notify-mask / watchdog fields of a runtime status response. */
VOID KppHideFillRuntimeStatus(KPP_RUNTIME_RESPONSE *Response);

/* Unconditional restore; called from DriverUnload. */
VOID KppHideTeardown(VOID);

#endif /* KPP_HIDE_H */
