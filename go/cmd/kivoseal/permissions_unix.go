//go:build !windows

package main

import "os"

func privatePermissions(info os.FileInfo) bool { return info.Mode().Perm()&0077 == 0 }
