package pool

import (
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const (
	createNoWindow               = 0x08000000
	jobInfoClassExtendedLimit    = 9
	jobObjectLimitKillOnJobClose = 0x2000
	processSetQuota              = 0x0100
	processTerminate             = 0x0001
)

var (
	modkernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = modkernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modkernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modkernel32.NewProc("AssignProcessToJobObject")

	jobOnce   sync.Once
	jobHandle syscall.Handle
)

// jobObjectBasicLimitInformation and jobObjectExtendedLimitInformation
// mirror JOBOBJECT_BASIC_LIMIT_INFORMATION and
// JOBOBJECT_EXTENDED_LIMIT_INFORMATION; Go's natural alignment
// matches the C layout on both amd64 and arm64.
type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount, WriteOperationCount, OtherOperationCount uint64
	ReadTransferCount, WriteTransferCount, OtherTransferCount    uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// sshSysProcAttr keeps ssh.exe from opening a console window when
// sshvpn itself runs without one (started at logon).
func sshSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// signalChildGroup stops the ssh child. Windows has no SIGTERM for a
// console program started this way, so every signal is a kill; an
// `ssh -N -D` holds no state that a graceful stop would save.
func signalChildGroup(cmd *exec.Cmd, _ syscall.Signal) {
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

// killOnCloseJob returns sshvpn's job object, created once with
// KILL_ON_JOB_CLOSE. Its handle is never closed, so Windows closes
// it when sshvpn exits for any reason (crash included) and kills
// every ssh child still in it: the Pdeathsig equivalent. Zero means
// the job could not be created; children then run unadopted.
func killOnCloseJob() syscall.Handle {
	jobOnce.Do(func() {
		h, _, _ := procCreateJobObjectW.Call(0, 0)
		if h == 0 {
			return
		}
		var info jobObjectExtendedLimitInformation
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
		r, _, _ := procSetInformationJobObject.Call(h, jobInfoClassExtendedLimit,
			uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
		if r == 0 {
			syscall.CloseHandle(syscall.Handle(h))
			return
		}
		jobHandle = syscall.Handle(h)
	})
	return jobHandle
}

// adoptChild puts a started ssh child into the kill-on-close job.
// Best effort: if it fails, Stop still kills the child normally and
// only a crash of sshvpn could leave it running.
func adoptChild(cmd *exec.Cmd) {
	job := killOnCloseJob()
	if job == 0 || cmd.Process == nil {
		return
	}
	h, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(job), uintptr(h))
}
