package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	// Linux x86_64 syscall numbers not defined in Go's frozen syscall package
	sysBPF          = 321
	sysIoUringSetup = 425
)

func main() {
	report := buildStartupReport()
	fmt.Print(report)

	// Start in-process HTTP (:8080) and UDP echo (:8081) servers so networking
	// cases work deterministically both in Kubernetes and in offline/air-gapped demos.
	startDemoServers(report)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	interval := 3 * time.Second
	if v := os.Getenv("DEMO_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 500*time.Millisecond {
			interval = d
		}
	}

	fmt.Printf("\n=== Starting Periodic Syscall & Networking Showcase (every %s) ===\n", interval)
	fmt.Println("Attach host bpftrace to compare direct host syscalls (runc) vs microVM isolation (Kata).")

	// Run one cycle immediately so logs show results right away
	runSyscallCycle(1)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	cycle := 2
	for {
		select {
		case <-ticker.C:
			runSyscallCycle(cycle)
			cycle++
		case <-sig:
			fmt.Println("Shutting down cleanly.")
			return
		}
	}
}

// buildStartupReport prints side-by-side comparable isolation facts visible
// from inside the container without needing any shell or OS utilities.
func buildStartupReport() string {
	var b strings.Builder

	hostname, _ := os.Hostname()
	containerOS := readOSPrettyName()
	kernel := readTrimmed("/proc/version")
	cmdline := readTrimmed("/proc/cmdline")
	uptime := readFirstField("/proc/uptime")
	memTotal := readKeyValue("/proc/meminfo", "MemTotal:")
	cpuModel := readKeyValue("/proc/cpuinfo", "model name")
	moduleCount, sampleModules := inspectKernelModules()
	devCount := countDirEntries("/dev")
	dmiProduct := readTrimmed("/sys/class/dmi/id/product_name")
	if dmiProduct == "" {
		dmiProduct = "(not exposed / unreadable)"
	}

	b.WriteString("========================================================================\n")
	b.WriteString("  KUBERNETES ISOLATION DEMO: DISTROLESS (runc) vs KATA CONTAINERS\n")
	b.WriteString("========================================================================\n")
	fmt.Fprintf(&b, "Pod Hostname       : %s\n", hostname)
	fmt.Fprintf(&b, "Process UID / PID  : uid=%d gid=%d pid=%d\n", os.Getuid(), os.Getgid(), os.Getpid())

	b.WriteString("\n--- 1. Container Userland vs. Kernel Boundary ---\n")
	fmt.Fprintf(&b, "Container OS       : %s\n", containerOS)
	fmt.Fprintf(&b, "Kernel (/proc/ver) : %s\n", kernel)
	fmt.Fprintf(&b, "Boot /proc/cmdline : %s\n", truncate(cmdline, 110))
	fmt.Fprintf(&b, "Kernel Uptime      : %s seconds  (host days vs fresh microVM seconds)\n", uptime)

	b.WriteString("\n--- 2. Hardware & Host Surface Exposure ---\n")
	fmt.Fprintf(&b, "Visible CPUs       : %d (%s)\n", runtime.NumCPU(), cpuModel)
	fmt.Fprintf(&b, "Visible Memory     : %s\n", memTotal)
	fmt.Fprintf(&b, "DMI Product Name   : %s\n", dmiProduct)
	fmt.Fprintf(&b, "/dev Entries       : %d\n", devCount)
	fmt.Fprintf(&b, "Loaded KModules    : %d", moduleCount)
	if sampleModules != "" {
		fmt.Fprintf(&b, " (e.g. %s)", sampleModules)
	}
	b.WriteString("\n")

	b.WriteString("\n--- 3. Network Stack & Interface Boundary ---\n")
	b.WriteString(inspectNetworkStack())

	b.WriteString("\n--- 4. Hardened UBI-Micro (Distroless) Userland Check ---\n")
	for _, bin := range []string{"/bin/sh", "/usr/bin/bash", "/usr/bin/dnf", "/usr/bin/rpm", "/usr/bin/curl"} {
		status := "NOT FOUND (distroless)"
		if _, err := os.Stat(bin); err == nil {
			status = "PRESENT"
		}
		fmt.Fprintf(&b, "  %-16s : %s\n", bin, status)
	}
	b.WriteString("========================================================================\n")

	return b.String()
}

// inspectNetworkStack highlights veth (shared host TCP/IP stack in runc) vs
// virtual PCI virtio_net NIC (dedicated guest TCP/IP stack in Kata).
func inspectNetworkStack() string {
	var b strings.Builder

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			var ips []string
			for _, a := range addrs {
				ips = append(ips, a.String())
			}
			driver := detectNetDriver(iface.Name)
			fmt.Fprintf(&b, "Interface %-8s : ip=%s mac=%s mtu=%d driver=%s\n",
				iface.Name, strings.Join(ips, ","), iface.HardwareAddr, iface.MTU, driver)
		}
	}

	cc := readTrimmed("/proc/sys/net/ipv4/tcp_congestion_control")
	if cc == "" {
		cc = "unknown"
	}
	somaxconn := readTrimmed("/proc/sys/net/core/somaxconn")
	if somaxconn == "" {
		somaxconn = "unknown"
	}
	dnsServers := readDNSServers()
	fmt.Fprintf(&b, "Kernel TCP Stack   : congestion=%s somaxconn=%s\n", cc, somaxconn)
	fmt.Fprintf(&b, "DNS Resolvers      : %s\n", dnsServers)

	return b.String()
}

func detectNetDriver(ifname string) string {
	uevent := readTrimmed(filepath.Join("/sys/class/net", ifname, "device", "uevent"))
	if uevent != "" {
		for _, line := range strings.Split(uevent, "\n") {
			if strings.HasPrefix(line, "DRIVER=") {
				return strings.TrimPrefix(line, "DRIVER=") + " (virtual PCI NIC)"
			}
		}
	}
	return "veth (host-shared netns)"
}

func readDNSServers() string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "unknown"
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}
	if len(servers) == 0 {
		return "none"
	}
	return strings.Join(servers, ", ")
}

// runSyscallCycle triggers 5 distinct syscall categories (including deep network
// probes) that highlight runc vs Kata differences under host-level eBPF.
func runSyscallCycle(cycle int) {
	// Case 1: File Read & Procfs Inspection (openat, read, fstat, close)
	_, errHost := os.ReadFile("/etc/hostname")
	_, errProc := os.ReadFile("/proc/self/status")

	// Case 2: Ephemeral File Write & Delete (openat O_CREAT, write, unlinkat)
	// /tmp stays inside guest kernel in Kata; /data (emptyDir) crosses virtiofsd.
	tmpStatus := probeFileWrite("/tmp", cycle)
	volStatus := "not mounted"
	if info, err := os.Stat("/data"); err == nil && info.IsDir() {
		volStatus = probeFileWrite("/data", cycle)
	}

	// Case 3: Multi-Layer Networking Syscalls
	// 3a) Loopback TCP/HTTP (127.0.0.1:8080) — never leaves microVM in Kata
	loopHTTP := probeLoopbackHTTP()
	// 3b) Loopback UDP (127.0.0.1:8081) — socket(SOCK_DGRAM), sendto, recvfrom
	loopUDP := probeLoopbackUDP()
	// 3c) DNS lookup via UDP/53 (CoreDNS in k8s)
	dnsStatus := probeDNS()
	// 3d) Cluster API TCP + TLS handshake (port 443)
	k8sTLS := probeClusterTLS()
	// 3e) Cross-pod Service HTTP call (runc <-> kata via PEER_URL)
	peerHTTP := probePeerHTTP()
	// 3f) Raw packet-sniffer socket probe (AF_PACKET / SOCK_RAW)
	rawSockErr := probeRawPacketSocket()

	// Case 4: Memory Management Syscalls (mmap, mprotect, munmap)
	memStatus := probeMemorySyscalls()

	// Case 5: Direct Privileged Kernel Syscall Probing WITHOUT a Shell
	//   - In runc: hits the SHARED HOST kernel's bpf() & io_uring_setup() entrypoints.
	//   - In Kata: trapped inside the disposable GUEST kernel (0 host kernel hits).
	_, _, bpfErr := syscall.Syscall(sysBPF, 0, 0, 0)
	_, _, uringErr := syscall.Syscall(sysIoUringSetup, 0, 0, 0)

	// Log summary on first cycle and every 10th cycle to keep live logs crisp
	if cycle == 1 || cycle%10 == 0 {
		fmt.Printf("[cycle=%d] fs(host=%v,proc=%v,/tmp=%s,/data=%s) | mem(%s) | raw_sys(bpf=%v,uring=%v)\n",
			cycle,
			errOK(errHost), errOK(errProc), tmpStatus, volStatus,
			memStatus, bpfErr, uringErr,
		)
		fmt.Printf("          net(loopHTTP=%s, loopUDP=%s, dns=%s, k8sTLS=%s, peer=%s, af_packet=%v)\n",
			loopHTTP, loopUDP, dnsStatus, k8sTLS, peerHTTP, rawSockErr,
		)
	}
}

func probeFileWrite(dir string, cycle int) string {
	path := filepath.Join(dir, fmt.Sprintf("demo-probe-%d.tmp", cycle%4))
	payload := fmt.Sprintf("cycle=%d ts=%d\n", cycle, time.Now().UnixNano())
	if err := os.WriteFile(path, []byte(payload), 0600); err != nil {
		return "err:" + err.Error()
	}
	_, _ = os.ReadFile(path)
	_ = os.Remove(path)
	return "ok"
}

func startDemoServers(report string) {
	// HTTP server (:8080) with / (report), /healthz, and /net-bench (live RTT test)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, report)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/net-bench", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, runLiveNetBench())
	})

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("HTTP server warning: %v\n", err)
		}
	}()

	// UDP echo server (127.0.0.1:8081) for deterministic SOCK_DGRAM syscall tracing
	go func() {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:8081")
		if err != nil {
			fmt.Printf("UDP server warning: %v\n", err)
			return
		}
		defer pc.Close()
		buf := make([]byte, 256)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	time.Sleep(100 * time.Millisecond)
}

func runLiveNetBench() string {
	var b strings.Builder
	hostname, _ := os.Hostname()
	fmt.Fprintf(&b, "=== Live Network Micro-Benchmark from %s ===\n", hostname)

	const runs = 25
	start := time.Now()
	ok := 0
	client := &http.Client{Timeout: 500 * time.Millisecond}
	for i := 0; i < runs; i++ {
		resp, err := client.Get("http://127.0.0.1:8080/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			ok++
		}
	}
	fmt.Fprintf(&b, "Loopback HTTP (%d/%d): total=%s avg=%s\n", ok, runs, time.Since(start).Round(time.Microsecond), (time.Since(start) / runs).Round(time.Microsecond))

	if peer := os.Getenv("PEER_URL"); peer != "" {
		start = time.Now()
		ok = 0
		for i := 0; i < runs; i++ {
			resp, err := client.Get(peer)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				ok++
			}
		}
		fmt.Fprintf(&b, "Peer HTTP %s (%d/%d): total=%s avg=%s\n", peer, ok, runs, time.Since(start).Round(time.Microsecond), (time.Since(start) / runs).Round(time.Microsecond))
	}
	return b.String()
}

func probeLoopbackHTTP() string {
	start := time.Now()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:8080/healthz")
	if err != nil {
		return "err"
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return fmt.Sprintf("%d(%s)", resp.StatusCode, time.Since(start).Round(time.Microsecond))
}

func probeLoopbackUDP() string {
	start := time.Now()
	conn, err := net.DialTimeout("udp4", "127.0.0.1:8081", 300*time.Millisecond)
	if err != nil {
		return "dial-err"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return "write-err"
	}
	buf := make([]byte, 32)
	if _, err := conn.Read(buf); err != nil {
		return "read-err"
	}
	return fmt.Sprintf("ok(%s)", time.Since(start).Round(time.Microsecond))
}

func probeDNS() string {
	target := "kubernetes.default.svc.cluster.local"
	if os.Getenv("KUBERNETES_SERVICE_HOST") == "" {
		target = "localhost"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, target)
	if err != nil || len(addrs) == 0 {
		return "err"
	}
	return fmt.Sprintf("%s(%s)", addrs[0], time.Since(start).Round(time.Microsecond))
}

func probeClusterTLS() string {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return "skipped(no-k8s)"
	}
	start := time.Now()
	dialer := &net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
		InsecureSkipVerify: true, // Demo probe against in-cluster API server TLS
	})
	if err != nil {
		return "err"
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	return fmt.Sprintf("tls1.%d(%s)", state.Version-tls.VersionTLS10, time.Since(start).Round(time.Microsecond))
}

func probePeerHTTP() string {
	peer := os.Getenv("PEER_URL")
	if peer == "" {
		return "not-set"
	}
	start := time.Now()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := client.Get(peer)
	if err != nil {
		return "err"
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return fmt.Sprintf("%d(%s)", resp.StatusCode, time.Since(start).Round(time.Microsecond))
}

// probeRawPacketSocket attempts AF_PACKET / SOCK_RAW (packet sniffer syscall).
// Fails with EPERM as non-root, but in runc the socket(AF_PACKET) syscall hits
// the shared host kernel directly; in Kata it stays inside the guest kernel.
func probeRawPacketSocket() error {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0x0300) // ETH_P_ALL
	if err == nil {
		_ = syscall.Close(fd)
	}
	return err
}

func probeMemorySyscalls() string {
	pageSize := os.Getpagesize()
	buf, err := syscall.Mmap(-1, 0, pageSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return "mmap-err"
	}
	buf[0] = 0x42
	if err := syscall.Mprotect(buf, syscall.PROT_READ); err != nil {
		_ = syscall.Munmap(buf)
		return "mprotect-err"
	}
	_ = syscall.Munmap(buf)
	return "mmap+mprotect-ok"
}

func inspectKernelModules() (int, string) {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return 0, ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return 0, ""
	}
	var names []string
	for i, line := range lines {
		if i >= 5 {
			break
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			names = append(names, fields[0])
		}
	}
	return len(lines), strings.Join(names, ", ")
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	return "unknown"
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readFirstField(path string) string {
	fields := strings.Fields(readTrimmed(path))
	if len(fields) == 0 {
		return "unknown"
	}
	return fields[0]
}

func readKeyValue(path, prefix string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return "unknown"
}

func countDirEntries(path string) int {
	entries, err := os.ReadDir(path)
	if err != nil {
		return 0
	}
	return len(entries)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func errOK(err error) string {
	if err != nil {
		return "err"
	}
	return "ok"
}
