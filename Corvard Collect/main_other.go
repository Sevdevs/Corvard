//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("Corvard Collect runs on Windows only.")
	os.Exit(1)
}
