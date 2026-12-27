//go:build windows

package main

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The process handle retained by os.Process protects its identity. Start
// suspended; assign its job before resuming the sole initial thread.
var getThreadOwner = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread")

func resumeOwnedThread(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ThreadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var tid uint32
	for err = windows.Thread32First(snap, &entry); err == nil; err = windows.Thread32Next(snap, &entry) {
		if entry.OwnerProcessID == pid {
			if tid != 0 {
				return errors.New("multiple initial threads")
			}
			tid = entry.ThreadID
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) || tid == 0 {
		return errors.New("initial thread not identified")
	}
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, tid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(th)
	owner, _, _ := getThreadOwner.Call(uintptr(th))
	if owner != uintptr(pid) {
		return errors.New("initial thread ownership mismatch")
	}
	count, err := windows.ResumeThread(th)
	if err != nil || count != 1 {
		return errors.New("initial thread resume failed")
	}
	return nil
}

// JOBOBJECT_BASIC_ACCOUNTING_INFORMATION (Win32 documented layout).
type jobAccounting struct {
	TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
	TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
}

func activeJobProcesses(job windows.Handle) (uint32, error) {
	var a jobAccounting
	err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&a)), uint32(unsafe.Sizeof(a)), nil)
	return a.ActiveProcesses, err
}
func runOwnedCommand(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if err = cmd.Start(); err != nil {
		return err
	}
	var setupErr, cause error
	var assigned bool
	handleErr := cmd.Process.WithHandle(func(h uintptr) {
		ph := windows.Handle(h)
		setupErr = windows.AssignProcessToJobObject(job, ph)
		if setupErr != nil {
			return
		}
		assigned = true
		if ctx.Err() != nil {
			cause = ctx.Err()
			return
		}
		setupErr = resumeOwnedThread(uint32(cmd.Process.Pid))
		if setupErr != nil {
			return
		}
		for {
			if ctx.Err() != nil {
				cause = ctx.Err()
				return
			}
			result, e := windows.WaitForSingleObject(ph, 25)
			if e != nil {
				setupErr = e
				return
			}
			if result == windows.WAIT_OBJECT_0 {
				return
			}
			if result != uint32(windows.WAIT_TIMEOUT) {
				setupErr = errors.New("unexpected process wait result")
				return
			}
		}
	})
	if handleErr != nil && setupErr == nil {
		setupErr = handleErr
	}
	if !assigned {
		// The thread was never resumed. Terminate only our process handle.
		_ = cmd.Process.Kill()
	} else {
		n, e := activeJobProcesses(job)
		if e != nil || n != 0 {
			if e = windows.TerminateJobObject(job, 1); e != nil {
				go cmd.Wait()
				return errOwnedCleanup
			}
		}
		deadline := time.Now().Add(ownedCleanupBudget)
		for {
			n, e = activeJobProcesses(job)
			if e == nil && n == 0 {
				break
			}
			if !time.Now().Before(deadline) {
				go cmd.Wait()
				return errOwnedCleanup
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	// The job is empty or the never-resumed process was terminated. Confirm
	// the original process is signalled before reaping it.
	signalled := false
	e := cmd.Process.WithHandle(func(h uintptr) {
		result, waitErr := windows.WaitForSingleObject(windows.Handle(h), uint32(ownedCleanupBudget/time.Millisecond))
		signalled = waitErr == nil && result == windows.WAIT_OBJECT_0
	})
	if e != nil || !signalled {
		go cmd.Wait()
		return errOwnedCleanup
	}
	waitErr := cmd.Wait()
	if setupErr != nil {
		return setupErr
	}
	if cause != nil {
		return cause
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return waitErr
}
