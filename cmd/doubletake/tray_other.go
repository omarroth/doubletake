//go:build !windows || !cgo

package main

import (
	"fmt"
	"os"
)

const supportsTray = false

func runTray(_ []string) int {
	fmt.Fprintln(os.Stderr, "doubletake tray is available in Windows builds")
	return 2
}
