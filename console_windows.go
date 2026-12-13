package main

import (
	"syscall"
	"unsafe"
)

// getConsoleProcessList is kernel32's GetConsoleProcessList, which counts the
// processes attached to the console.
var getConsoleProcessList = syscall.NewLazyDLL("kernel32.dll").NewProc("GetConsoleProcessList")

// ownConsole reports whether no other process shares this process's console,
// as when Explorer starts idpify.exe in a new window. Without a console, or
// when the call fails, it reports false.
func ownConsole() bool {
	if getConsoleProcessList.Find() != nil {
		return false
	}
	var ids [2]uint32
	n, _, _ := getConsoleProcessList.Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	return n == 1
}
