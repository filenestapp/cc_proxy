package main

import (
	"sync"
	"syscall"
	"unsafe"
)

var (
	timeZoneICU = systemLibrary("icu.dll")
	timeZoneMu  sync.Mutex
)

func systemTimeZone() string {
	if timeZoneICU == nil {
		return ""
	}
	getHostTimeZone := timeZoneICU.NewProc("ucal_getHostTimeZone")
	if getHostTimeZone.Find() != nil {
		return ""
	}
	var zone [128]uint16
	var status int32
	// ICU's host lookup reads the current OS configuration and is not thread-safe.
	timeZoneMu.Lock()
	length, _, _ := getHostTimeZone.Call(
		uintptr(unsafe.Pointer(&zone[0])), uintptr(len(zone)), uintptr(unsafe.Pointer(&status)))
	timeZoneMu.Unlock()
	size := int32(length)
	if status > 0 || size <= 0 || int(size) >= len(zone) {
		return ""
	}
	name := syscall.UTF16ToString(zone[:size])
	if name == "Etc/Unknown" {
		return ""
	}
	return name
}
