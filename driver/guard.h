/*
 * KPP-Phantom - guard.h
 *
 * Own-callback and IRP self-shield. KPP-Phantom registers no callbacks in any
 * enumerable kernel callback registry; its own callback surface is the IRP
 * dispatch table and the control device, which this module restores if
 * tampered with. No DKOM: the device stays normally linked and visible, and
 * no module/loader/list structure is modified.
 */
#ifndef KPP_GUARD_H
#define KPP_GUARD_H

#include <ntddk.h>
#include "kpp_ioctl.h"

NTSTATUS KppGuardInstall(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT DeviceObject);
VOID     KppGuardTeardown(VOID);

VOID     KppGuardFillStatus(KPP_GUARD_RESPONSE *Response);
NTSTATUS KppGuardVerify(KPP_GUARD_RESPONSE *Response);

#endif /* KPP_GUARD_H */
