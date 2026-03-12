//go:build windows

package winsys

// SSN (System Service Number) vars resolved at runtime via Hell's/Halo's Gate.
// Grouped by subsystem to make it easy to verify completeness.

// Core memory & process
var (
	SSNNtAllocateVirtualMemory uintptr
	SSNNtWriteVirtualMemory    uintptr
	SSNNtProtectVirtualMemory  uintptr
	SSNNtFreeVirtualMemory     uintptr
)

// Thread management
var (
	SSNNtCreateThreadEx          uintptr
	SSNNtWaitForSingleObject     uintptr
	SSNNtResumeThread            uintptr
	SSNNtSuspendThread           uintptr
	SSNNtGetContextThread        uintptr
	SSNNtSetContextThread        uintptr
	SSNNtQueueApcThread          uintptr
	SSNNtClose                   uintptr
)

// Process & object management
var (
	SSNNtOpenProcess             uintptr
	SSNNtQueryInformationProcess uintptr
)

// Section (shared memory)
var (
	SSNNtCreateSection    uintptr
	SSNNtMapViewOfSection uintptr
	SSNNtUnmapViewOfSection uintptr
	SSNNtOpenSection      uintptr
)

// InitSSNs resolves all SSNs. Must be called before any DoSyscall invocation.
// Uses Hell's Gate for clean stubs, Halo's Gate for hooked stubs.
func InitSSNs() {
	SSNNtAllocateVirtualMemory   = ResolveSSN("NtAllocateVirtualMemory")
	SSNNtWriteVirtualMemory      = ResolveSSN("NtWriteVirtualMemory")
	SSNNtProtectVirtualMemory    = ResolveSSN("NtProtectVirtualMemory")
	SSNNtFreeVirtualMemory       = ResolveSSN("NtFreeVirtualMemory")
	SSNNtCreateThreadEx          = ResolveSSN("NtCreateThreadEx")
	SSNNtWaitForSingleObject     = ResolveSSN("NtWaitForSingleObject")
	SSNNtResumeThread            = ResolveSSN("NtResumeThread")
	SSNNtSuspendThread           = ResolveSSN("NtSuspendThread")
	SSNNtGetContextThread        = ResolveSSN("NtGetContextThread")
	SSNNtSetContextThread        = ResolveSSN("NtSetContextThread")
	SSNNtQueueApcThread          = ResolveSSN("NtQueueApcThread")
	SSNNtClose                   = ResolveSSN("NtClose")
	SSNNtOpenProcess             = ResolveSSN("NtOpenProcess")
	SSNNtQueryInformationProcess = ResolveSSN("NtQueryInformationProcess")
	SSNNtCreateSection           = ResolveSSN("NtCreateSection")
	SSNNtMapViewOfSection        = ResolveSSN("NtMapViewOfSection")
	SSNNtUnmapViewOfSection      = ResolveSSN("NtUnmapViewOfSection")
	SSNNtOpenSection             = ResolveSSN("NtOpenSection")
}

// DoSyscall issues a direct NT syscall with SSN ssn and up to 11 arguments.
// Implemented in syscall_amd64.s — bypasses all userland hooks entirely.
func DoSyscall(ssn, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 uintptr) uintptr
