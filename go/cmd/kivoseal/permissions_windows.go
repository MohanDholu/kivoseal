//go:build windows

package main

import "os"

// Windows ACLs are not represented by Unix permission bits.
func privatePermissions(info os.FileInfo) bool { return true }
