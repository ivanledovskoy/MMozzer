/** @file
  MmSceHiiCopy - EFI port of a userspace /dev/mm_smi client that exercises the
  two SceHiiInterfaceMm handlers:
    1. CopyFromNs  GUID 6FE9225E-67F2-4EFB-BCE0-F1530681B8F8
    2. CopyToNs    GUID 2A7ADC98-820E-4775-A17D-2F741D55B626

  The original tool opened /dev/mm_smi and issued ioctl(fd, 0, req). Here the
  same EFI_MM_COMMUNICATE_HEADER + payload is sent directly through
  EFI_MM_COMMUNICATION2_PROTOCOL.Communicate() (same SMC MM_COMMUNICATE).

  Flow: push 256 bytes of 'B' into the secure buffer (CopyFromNs), then read the
  secure buffer back (CopyToNs) and hexdump it. Routing proof in
  logs/uart2_stmm.log: "STAND MmiManage: HandlerType=<guid> -> dispatch".

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Protocol/MmCommunication2.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#define MM_HDR_SIZE  (OFFSET_OF (EFI_MM_COMMUNICATE_HEADER, Data))
#define BUFFER_SIZE  0x10000

#pragma pack(1)
typedef struct {
  UINT64    BufferSize;
  UINT8     Data[];
} COMM_COPY_FROM_NS;

typedef struct {
  UINT64    NsBufferSize;
  UINT64    SecureBufferOffset;
  UINT64    Status;
  UINT8     Data[];
} COMM_COPY_TO_NS;
#pragma pack()

STATIC EFI_GUID  mCopyFromNsGuid = {
  0x6fe9225e, 0x67f2, 0x4efb, { 0xbc, 0xe0, 0xf1, 0x53, 0x06, 0x81, 0xb8, 0xf8 }
};
STATIC EFI_GUID  mCopyToNsGuid = {
  0x2a7adc98, 0x820e, 0x4775, { 0xa1, 0x7d, 0x2f, 0x74, 0x1d, 0x55, 0xb6, 0x26 }
};

STATIC EFI_MM_COMMUNICATION2_PROTOCOL  *mMmComm;

STATIC
VOID
HexDump (
  IN UINT8  *Bytes,
  IN UINTN  Size
  )
{
  UINTN  i;
  UINTN  j;

  for (i = 0; i < Size; i += 16) {
    Print (L"%08x: ", i);
    for (j = 0; j < 16; j++) {
      if (i + j < Size) {
        Print (L"%02x ", Bytes[i + j]);
      } else {
        Print (L"   ");
      }
    }
    Print (L" |");
    for (j = 0; j < 16 && (i + j) < Size; j++) {
      UINT8  c = Bytes[i + j];
      Print (L"%c", ((c >= 32) && (c <= 126)) ? c : '.');
    }
    Print (L"|\n");
  }
}

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                 Status;
  EFI_MM_COMMUNICATE_HEADER  *Hdr;
  COMM_COPY_FROM_NS          *FromNs;
  COMM_COPY_TO_NS            *ToNs;
  UINTN                      PayloadSize;
  UINTN                      CommSize;
  UINT8                      *Buf;

  Print (L"MMSH: === SceHiiInterfaceMm CopyFromNs + CopyToNs ===\n");

  Status = gBS->LocateProtocol (&gEfiMmCommunication2ProtocolGuid, NULL, (VOID **)&mMmComm);
  if (EFI_ERROR (Status)) {
    Print (L"MMSH: [FAIL] MmCommunication2 not found: %r\n", Status);
    return Status;
  }

  //
  // 1. CopyFromNs: push 256 bytes of 'B' into the secure buffer.
  //
  PayloadSize = sizeof (COMM_COPY_FROM_NS) + 256;          // 8 + 256 = 264
  Buf         = AllocateZeroPool (MM_HDR_SIZE + PayloadSize);
  if (Buf == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Hdr = (EFI_MM_COMMUNICATE_HEADER *)Buf;
  CopyGuid (&Hdr->HeaderGuid, &mCopyFromNsGuid);
  Hdr->MessageLength = PayloadSize;
  FromNs             = (COMM_COPY_FROM_NS *)Hdr->Data;
  FromNs->BufferSize = BUFFER_SIZE;
  SetMem (FromNs->Data, 256, 'B');

  Print (L"MMSH: triggering CopyFromNs %g\n", &mCopyFromNsGuid);
  CommSize = MM_HDR_SIZE + PayloadSize;
  Status   = mMmComm->Communicate (mMmComm, Buf, Buf, &CommSize);
  Print (L"MMSH:   CopyFromNs Communicate = %r\n", Status);
  FreePool (Buf);

  //
  // 2. CopyToNs: read the secure buffer back.
  //
  PayloadSize = sizeof (COMM_COPY_TO_NS) + BUFFER_SIZE;    // 24 + 256 = 280
  Buf         = AllocateZeroPool (MM_HDR_SIZE + PayloadSize);
  if (Buf == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Hdr = (EFI_MM_COMMUNICATE_HEADER *)Buf;
  CopyGuid (&Hdr->HeaderGuid, &mCopyToNsGuid);
  Hdr->MessageLength      = PayloadSize;
  ToNs                    = (COMM_COPY_TO_NS *)Hdr->Data;
  ToNs->SecureBufferOffset = 0;
  ToNs->NsBufferSize       = BUFFER_SIZE;
  SetMem (ToNs->Data, BUFFER_SIZE, 'B');

  Print (L"MMSH: triggering CopyToNs %g\n", &mCopyToNsGuid);
  CommSize = MM_HDR_SIZE + PayloadSize;
  Status   = mMmComm->Communicate (mMmComm, Buf, Buf, &CommSize);
  Print (L"MMSH:   CopyToNs Communicate = %r\n", Status);
  Print (L"MMSH:   status = 0x%lx (%r)\n", ToNs->Status, (EFI_STATUS)ToNs->Status);
  HexDump (ToNs->Data, BUFFER_SIZE);

  FreePool (Buf);
  return EFI_SUCCESS;
}
