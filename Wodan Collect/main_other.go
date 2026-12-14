//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("Wodan Collect runs on Windows only.")
	os.Exit(1)
}
