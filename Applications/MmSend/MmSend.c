/** @file
  MmSend - send an arbitrary MM_COMMUNICATE (SMC) request from the NS world.

  Built to mirror the fuzz harness (MmFuzzHarnessLq) EXACTLY, so a crash/corpus
  input produced by the fuzzer can be replayed by hand, byte-for-byte:
    - same handler GUID (BackdoorMm by default);
    - MessageLength fixed to COMM_PAYLOAD_SIZE (the harness' FUZZ_PAYLOAD);
    - the payload bytes placed at Data[0..], zero-padded to COMM_PAYLOAD_SIZE.
  A fuzzer input file IS exactly those Data[] bytes.

  Usage (from the UEFI Shell):
    MmSend.efi [GUID] [file]
      GUID  - handler GUID, canonical form xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
      file  - file whose contents become the message payload (Data[])
    Both are optional and order-independent (each arg is auto-detected as a
    GUID or a file path). If GUID is omitted -> mDefaultGuid. If file is
    omitted -> mDefaultFile; if that is absent too -> mDefaultPayload.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Protocol/MmCommunication2.h>
#include <Protocol/Shell.h>
#include <Protocol/ShellParameters.h>
#include <Protocol/SimpleFileSystem.h>   // EFI_FILE_MODE_READ
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

//
// Keep in sync with MmFuzzHarnessLq.c (FUZZ_PAYLOAD). The handler always sees a
// 0x1000-byte CommBuffer; the payload file fills the front, the rest is zero.
//
#define COMM_PAYLOAD_SIZE  0x1000
#define MM_HDR_SIZE        (OFFSET_OF (EFI_MM_COMMUNICATE_HEADER, Data))

// Defaults used when an argument is omitted.
STATIC CONST EFI_GUID  mDefaultGuid = {
  0xA5E7B1C4, 0x9D3F, 0x4E8A, { 0xB6, 0xC2, 0x1F, 0x0D, 0x7A, 0x2E, 0x5C, 0x83 }
};
STATIC CONST CHAR16  *mDefaultFile = L"fs0:\\payload.bin";
// Last-resort payload if neither a file arg nor the default file is present.
STATIC CONST UINT8  mDefaultPayload[] = { 0x01, 0x02, 0x03, 0x04 };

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

// Read an entire file via the Shell protocol into an allocated buffer.
STATIC
EFI_STATUS
ReadWholeFile (
  IN  EFI_SHELL_PROTOCOL  *Shell,
  IN  CONST CHAR16        *Name,
  OUT UINT8               **Out,
  OUT UINTN               *OutLen
  )
{
  EFI_STATUS         Status;
  SHELL_FILE_HANDLE  Fh;
  UINT64             Size64;
  UINTN              Size;
  UINT8              *Buf;

  Status = Shell->OpenFileByName ((CHAR16 *)Name, &Fh, EFI_FILE_MODE_READ);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = Shell->GetFileSize (Fh, &Size64);
  if (EFI_ERROR (Status)) {
    Shell->CloseFile (Fh);
    return Status;
  }

  Size = (UINTN)Size64;
  Buf  = AllocatePool (Size != 0 ? Size : 1);
  if (Buf == NULL) {
    Shell->CloseFile (Fh);
    return EFI_OUT_OF_RESOURCES;
  }

  if (Size != 0) {
    UINTN  ReadLen = Size;
    Status = Shell->ReadFile (Fh, &ReadLen, Buf);
    Size   = ReadLen;
  }

  Shell->CloseFile (Fh);
  if (EFI_ERROR (Status)) {
    FreePool (Buf);
    return Status;
  }

  *Out    = Buf;
  *OutLen = Size;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                      Status;
  EFI_SHELL_PARAMETERS_PROTOCOL   *Params = NULL;
  EFI_SHELL_PROTOCOL              *Shell  = NULL;
  EFI_MM_COMMUNICATION2_PROTOCOL  *MmComm;
  EFI_GUID                        Guid;
  CONST CHAR16                    *FileArg     = NULL;
  BOOLEAN                         HaveGuid     = FALSE;
  UINT8                           *Payload     = NULL;
  UINTN                           PayloadLen   = 0;
  BOOLEAN                         FreePayload  = FALSE;
  UINT8                           *Buf;
  EFI_MM_COMMUNICATE_HEADER       *Hdr;
  UINT8                           *Data;
  UINTN                           CommSize;
  UINTN                           CopyLen;

  CopyGuid (&Guid, &mDefaultGuid);

  //
  // Parse args: each one is auto-detected as a GUID (parses) or a file path.
  //
  gBS->HandleProtocol (ImageHandle, &gEfiShellParametersProtocolGuid, (VOID **)&Params);
  gBS->LocateProtocol (&gEfiShellProtocolGuid, NULL, (VOID **)&Shell);

  if (Params != NULL) {
    UINTN  i;
    for (i = 1; i < Params->Argc; i++) {
      EFI_GUID  Tmp;
      if (!EFI_ERROR (StrToGuid (Params->Argv[i], &Tmp))) {
        CopyGuid (&Guid, &Tmp);
        HaveGuid = TRUE;
      } else {
        FileArg = Params->Argv[i];
      }
    }
  }

  //
  // Resolve the payload: file arg -> default file -> built-in bytes.
  //
  if (Shell != NULL) {
    if (FileArg != NULL) {
      Status = ReadWholeFile (Shell, FileArg, &Payload, &PayloadLen);
      if (EFI_ERROR (Status)) {
        Print (L"MmSend: cannot read '%s' - %r\n", FileArg, Status);
        return Status;
      }
      FreePayload = TRUE;
      Print (L"MmSend: payload from file '%s' (%u bytes)\n", FileArg, (UINT32)PayloadLen);
    } else {
      Status = ReadWholeFile (Shell, mDefaultFile, &Payload, &PayloadLen);
      if (!EFI_ERROR (Status)) {
        FreePayload = TRUE;
        Print (L"MmSend: payload from default file '%s' (%u bytes)\n", mDefaultFile, (UINT32)PayloadLen);
      }
    }
  }

  if (Payload == NULL) {
    Payload    = (UINT8 *)mDefaultPayload;
    PayloadLen = sizeof (mDefaultPayload);
    Print (L"MmSend: payload = built-in default (%u bytes)\n", (UINT32)PayloadLen);
  }

  Status = gBS->LocateProtocol (&gEfiMmCommunication2ProtocolGuid, NULL, (VOID **)&MmComm);
  if (EFI_ERROR (Status)) {
    Print (L"MmSend: no MmCommunication2 protocol - %r\n", Status);
    goto Done;
  }

  //
  // Build the comm buffer in the harness format: header + 0x1000 zero-padded
  // Data, MessageLength fixed to 0x1000, payload copied into the front.
  //
  Buf = AllocateZeroPool (MM_HDR_SIZE + COMM_PAYLOAD_SIZE);
  if (Buf == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Done;
  }

  Hdr = (EFI_MM_COMMUNICATE_HEADER *)Buf;
  CopyGuid (&Hdr->HeaderGuid, &Guid);
  Hdr->MessageLength = COMM_PAYLOAD_SIZE;
  Data               = Buf + MM_HDR_SIZE;
  CopyLen            = (PayloadLen < COMM_PAYLOAD_SIZE) ? PayloadLen : COMM_PAYLOAD_SIZE;
  CopyMem (Data, Payload, CopyLen);
  CommSize = MM_HDR_SIZE + COMM_PAYLOAD_SIZE;

  Print (
    L"MmSend: GUID=%g%s  MsgLen=0x%x  copied=0x%x\n",
    &Guid,
    HaveGuid ? L"" : L" (default)",
    (UINT32)COMM_PAYLOAD_SIZE,
    (UINT32)CopyLen
    );
  Print (L"MmSend: request Data[0..%u]: ", (UINT32)(CopyLen < 16 ? CopyLen : 16));
  HexDump (Data, CopyLen < 16 ? CopyLen : 16);

  Status = MmComm->Communicate (MmComm, Buf, Buf, &CommSize);
  Print (L"MmSend: Communicate -> %r\n", Status);
  Print (L"MmSend: response Data[0..32]:\n");
  HexDump (Data, 32);

  FreePool (Buf);

Done:
  if (FreePayload && (Payload != NULL)) {
    FreePool (Payload);
  }

  return Status;
}
