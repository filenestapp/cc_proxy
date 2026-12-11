package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

var ipHelper = systemLibrary("iphlpapi.dll")

func systemLibrary(name string) *syscall.LazyDLL {
	var directory [syscall.MAX_PATH]uint16
	length, _, _ := kernel32.NewProc("GetSystemDirectoryW").Call(
		uintptr(unsafe.Pointer(&directory[0])), uintptr(len(directory)))
	if length == 0 || length >= uintptr(len(directory)) {
		return nil
	}
	return syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(directory[:length]), name))
}

func pingIPv4(ctx context.Context, source, destination netip.Addr) []float64 {
	if ipHelper == nil {
		return nil
	}
	icmpCreateFile := ipHelper.NewProc("IcmpCreateFile")
	icmpCloseFile := ipHelper.NewProc("IcmpCloseHandle")
	icmpSendEcho := ipHelper.NewProc("IcmpSendEcho2Ex")
	if icmpCreateFile.Find() != nil || icmpSendEcho.Find() != nil || icmpCloseFile.Find() != nil {
		return nil
	}
	handle, _, _ := icmpCreateFile.Call()
	if handle == uintptr(syscall.InvalidHandle) {
		return nil
	}
	defer icmpCloseFile.Call(handle)

	sourceBytes, destinationBytes := source.As4(), destination.As4()
	sourceAddress := binary.NativeEndian.Uint32(sourceBytes[:])
	destinationAddress := binary.NativeEndian.Uint32(destinationBytes[:])
	samples := make([]float64, 0, servicePingCount)
	payload := byte(1)
	for sample := 0; sample < servicePingCount && ctx.Err() == nil; sample++ {
		// The first fields of ICMP_ECHO_REPLY are the IPv4 address, status, and RTT.
		var reply [64]uint64
		count, _, _ := icmpSendEcho.Call(handle, 0, 0, 0,
			uintptr(sourceAddress), uintptr(destinationAddress),
			uintptr(unsafe.Pointer(&payload)), 1, 0,
			uintptr(unsafe.Pointer(&reply[0])), unsafe.Sizeof(reply), 1000)
		fields := (*[3]uint32)(unsafe.Pointer(&reply[0]))
		if count > 0 && fields[0] == destinationAddress && fields[1] == 0 {
			samples = append(samples, max(float64(fields[2]), 0.001))
		}
		if sample < servicePingCount-1 {
			select {
			case <-ctx.Done():
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	return samples
}
