//go:build !windows && !darwin

package main

import (
	"fmt"
	"os"
)

// showAlreadyRunning 在非发布平台上只打到标准错误。
func showAlreadyRunning(title, msg string) {
	fmt.Fprintln(os.Stderr, title+": "+msg)
}
