//go:build !windows

package main

// ownConsole reports false: only Windows closes a program's own console
// window when it ends.
func ownConsole() bool { return false }
