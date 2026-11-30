/** @file
  MmPoke - send ONE MM_COMMUNICATE (SMC) carrying a hardcoded buffer:
  POKE_SIZE bytes all set to POKE_FILL, to POKE_GUID. Edit the three defines
  below to change it. Currently: 0x200 bytes of 0xAB to the vendor
  RuntimeFlash2ThruMm handler (needs CLOSED_MM=TRUE firmware).

  No padding: MessageLength == POKE_SIZE, so the handler sees
  CommBufferSize == POKE_SIZE (same convention as MmSend / the fuzzer).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Protocol/MmCommunication2.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#define MM_HDR_SIZE  (OFFSET_OF (EFI_MM_COMMUNICATE_HEADER, Data))

// ---- hardcoded request (edit here) ----
#define POKE_SIZE    0x200    // message size in bytes
#define POKE_FILL    0xAB     // byte value the whole buffer is filled with
// Target handler GUID: vendor RuntimeFlash2ThruMm (CLOSED_MM=TRUE firmware).
STATIC CONST EFI_GUID  mTargetGuid = {
  0x32B8B022, 0x2C86, 0x4326, { 0x93, 0x96, 0x5D, 0x8B, 0x4B, 0x9E, 0x7B, 0xFE }
};

STATIC
VOID
HexDump (
  IN CONST UINT8  *P,
  IN UINTN        Len
  )
{
  UINTN  i;

  for (i = 0; i < Len; i++) {
    Print (L"%02x ", P[i]);
    if ((i & 0xF) == 0xF) {
      Print (L"\n");
    }
  }

  if ((Len & 0xF) != 0) {
    Print (L"\n");
  }
}

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                      Status;
  EFI_MM_COMMUNICATION2_PROTOCOL  *MmComm;
  EFI_MM_COMMUNICATE_HEADER       *Hdr;
  UINT8                           *Buf;
  UINT8                           *Data;
  UINTN                           CommSize;

  Status = gBS->LocateProtocol (&gEfiMmCommunication2ProtocolGuid, NULL, (VOID **)&MmComm);
  if (EFI_ERROR (Status)) {
    Print (L"MMPOKE: [FAIL] MmCommunication2 not found: %r\n", Status);
    return Status;
  }

  Buf = AllocateZeroPool (MM_HDR_SIZE + POKE_SIZE);
  if (Buf == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Hdr = (EFI_MM_COMMUNICATE_HEADER *)Buf;
  CopyGuid (&Hdr->HeaderGuid, &mTargetGuid);
  Hdr->MessageLength = POKE_SIZE;             // no padding -> CommBufferSize == POKE_SIZE
  Data               = Buf + MM_HDR_SIZE;
  SetMem (Data, POKE_SIZE, POKE_FILL);
  CommSize = MM_HDR_SIZE + POKE_SIZE;

  Print (L"MMPOKE: -> %g  size=0x%x fill=0x%02x\n", &mTargetGuid, (UINT32)POKE_SIZE, (UINT32)POKE_FILL);

  Status = MmComm->Communicate (MmComm, Buf, Buf, &CommSize);

  Print (L"MMPOKE: Communicate = %r\n", Status);
  Print (L"MMPOKE: response Data[0..64]:\n");
  HexDump (Data, (POKE_SIZE < 64) ? POKE_SIZE : 64);

  FreePool (Buf);
  return Status;
}
