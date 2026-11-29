/** @file
  MmPoke - send ONE MM_COMMUNICATE (SMC) to the vendor RuntimeFlash2ThruMm
  handler (32B8B022-2C86-4326-9396-5D8B4B9E7BFE) with a VALID, constant
  COMM_BUFFER_FLASH, so execution passes all of ChildSwSmiHandler's checks and
  reaches gFunctionsTable[Index](Data, CommBuffer).

  Handler contract (from reversing ChildSwSmiHandler), CommBuffer = payload:
    off 0  OutputDataSize : must == CommBufferSize - 32
    off 8  Command        : must be <= 2
    off 16 Status         : must == 0xFFFFFFFFFFFFFFFF
    off 24 Index          : must be <= 17  -> selects gFunctionsTable[Index]
    off 32 Data[]         : passed to the sub-handler

  Default Index = 10. Override on the command line:  MmPoke.efi 13

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Protocol/MmCommunication2.h>
#include <Protocol/ShellParameters.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#define MM_HDR_SIZE       (OFFSET_OF (EFI_MM_COMMUNICATE_HEADER, Data))
#define FLASH_DATA_SIZE   0x20                              // Data[] bytes
#define FLASH_DATA_PAT    0xAB                              // constant Data fill
#define POKE_PAYLOAD      (32 + FLASH_DATA_SIZE)            // = MessageLength
#define POKE_BUF          (MM_HDR_SIZE + POKE_PAYLOAD)
#define DEFAULT_INDEX     0

// Vendor RuntimeFlash2ThruMm handler GUID (needs CLOSED_MM=TRUE firmware).
STATIC EFI_GUID  mTargetGuid = {
  0x32B8B022, 0x2C86, 0x4326, { 0x93, 0x96, 0x5D, 0x8B, 0x4B, 0x9E, 0x7B, 0xFE }
};

#pragma pack(1)
typedef struct {
  UINT64    OutputDataSize;            // off 0
  UINT64    Command;                   // off 8
  UINT64    Status;                    // off 16
  UINT64    Index;                     // off 24
  UINT8     Data[FLASH_DATA_SIZE];     // off 32
} COMM_BUFFER_FLASH;
#pragma pack()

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
  COMM_BUFFER_FLASH               *Fb;
  EFI_SHELL_PARAMETERS_PROTOCOL   *Sp;
  UINT8                           *Buf;
  UINTN                           CommSize;
  UINT64                          Index;

  Index = DEFAULT_INDEX;
  if (!EFI_ERROR (gBS->HandleProtocol (ImageHandle, &gEfiShellParametersProtocolGuid, (VOID **)&Sp)) &&
      (Sp->Argc >= 2))
  {
    Index = (UINT64)StrDecimalToUintn (Sp->Argv[1]);
  }

  Status = gBS->LocateProtocol (&gEfiMmCommunication2ProtocolGuid, NULL, (VOID **)&MmComm);
  if (EFI_ERROR (Status)) {
    Print (L"MMPOKE: [FAIL] MmCommunication2 not found: %r\n", Status);
    return Status;
  }

  Buf = AllocateZeroPool (POKE_BUF);
  if (Buf == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  // MM routing header.
  Hdr = (EFI_MM_COMMUNICATE_HEADER *)Buf;
  CopyGuid (&Hdr->HeaderGuid, &mTargetGuid);
  Hdr->MessageLength = POKE_PAYLOAD;              // = CommBufferSize at the handler

  // Valid COMM_BUFFER_FLASH that passes ChildSwSmiHandler's 4 checks.
  Fb                 = (COMM_BUFFER_FLASH *)(Buf + MM_HDR_SIZE);
  Fb->OutputDataSize = POKE_PAYLOAD - 32;        // == CommBufferSize - 32
  Fb->Command        = 0;                         // <= 2
  Fb->Status         = 0xFFFFFFFFFFFFFFFFULL;     // required sentinel
  Fb->Index          = Index;                     // <= 17 -> gFunctionsTable[Index]
  SetMem (Fb->Data, FLASH_DATA_SIZE, FLASH_DATA_PAT);

  CommSize = POKE_BUF;

  Print (
    L"MMPOKE: -> %g  Command=0 Index=%lu OutputDataSize=0x%x Data=0x%02x*%u\n",
    &mTargetGuid,
    Index,
    (UINT32)(POKE_PAYLOAD - 32),
    (UINT32)FLASH_DATA_PAT,
    (UINT32)FLASH_DATA_SIZE
    );
  Print (L"MMPOKE: CommBuffer=0x%lx MessageLength=0x%x\n", (UINT64)(UINTN)Buf, (UINT32)POKE_PAYLOAD);

  Status = MmComm->Communicate (MmComm, Buf, Buf, &CommSize);

  Print (L"MMPOKE: Communicate = %r  (Status field now = 0x%lx)\n", Status, Fb->Status);
  return Status;
}
