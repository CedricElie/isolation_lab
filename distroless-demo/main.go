package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	data, _ := os.ReadFile("/proc/version")
	fmt.Printf("Started! Kernel: %s\n", string(data))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Triggers openat (257), read (0), fstat (5), and close (3) every 2s
			_, _ = os.ReadFile("/etc/hostname")
		case <-sig:
			return
		}
	}
}
