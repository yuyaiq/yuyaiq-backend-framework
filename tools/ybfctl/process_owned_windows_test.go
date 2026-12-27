//go:build windows

package main

import "golang.org/x/sys/windows"

func ownedTestProbe(pid int) (func() bool, func(), error) {
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if e != nil {
		return nil, nil, e
	}
	return func() bool {
		result, e := windows.WaitForSingleObject(h, 0)
		return e == nil && result == uint32(windows.WAIT_TIMEOUT)
	}, func() { _ = windows.CloseHandle(h) }, nil
}
