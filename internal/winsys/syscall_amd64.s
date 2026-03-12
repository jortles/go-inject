// Direct NT syscall stub — Plan9 assembly for GOOS=windows GOARCH=amd64.
//
// Windows x64 calling convention for syscalls:
//   AX = SSN (system service number)
//   R10 = arg1 (note: rcx is clobbered by the SYSCALL instruction, so NT uses r10)
//   DX = arg2, R8 = arg3, R9 = arg4
//   args 5-11 → stack at 40(SP), 48(SP), ..., 88(SP) (above the 32-byte shadow space)
//
// Go calling convention passes all args in registers / stack sequentially;
// we manually map them to the Windows NT layout here.
//
// Frame: 96 bytes of local stack space ($96) for the 11 outgoing stack args.
// Total arg size: 12 × 8 = 96 bytes (-96-104 means 96 bytes local + 104 bytes args).

#include "textflag.h"

TEXT ·DoSyscall(SB),NOSPLIT,$96-104
    // Load incoming Go arguments (all on stack in Plan9 ABI)
    MOVQ ssn+0(FP),  AX
    MOVQ a1+8(FP),   R10   // NT syscall arg1 → r10 (not rcx)
    MOVQ a2+16(FP),  DX
    MOVQ a3+24(FP),  R8
    MOVQ a4+32(FP),  R9
    // args 5-11 must be on the stack above the 32-byte shadow space (at SP+40..SP+88)
    MOVQ a5+40(FP),  R11
    MOVQ R11, 40(SP)
    MOVQ a6+48(FP),  R11
    MOVQ R11, 48(SP)
    MOVQ a7+56(FP),  R11
    MOVQ R11, 56(SP)
    MOVQ a8+64(FP),  R11
    MOVQ R11, 64(SP)
    MOVQ a9+72(FP),  R11
    MOVQ R11, 72(SP)
    MOVQ a10+80(FP), R11
    MOVQ R11, 80(SP)
    MOVQ a11+88(FP), R11
    MOVQ R11, 88(SP)
    SYSCALL
    MOVQ AX, ret+96(FP)
    RET
