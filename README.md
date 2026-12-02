# Kubernetes Workload Isolation Lab: Distroless (RHEL UBI Micro) vs. Kata Containers (MicroVMs)

A practical, reproducible Kubernetes lab demonstrating the architectural security boundary between **hardened Distroless containers** (minimal Red Hat UBI 9 Micro userland on a shared Ubuntu host kernel) and **Kata Containers** (hardware-virtualized microVMs with a dedicated guest kernel via Cloud Hypervisor).

---

## Table of Contents
1. [Quick Start: One-Command Bootstrap](#1-quick-start-one-command-bootstrap)
2. [Architecture & Threat Model](#2-architecture--threat-model)
3. [Lab Prerequisites & VM Setup](#3-lab-prerequisites--vm-setup)
4. [Manual Cluster Setup: k3s + Kata Containers](#4-manual-cluster-setup-k3s--kata-containers)
5. [Building the Hardened UBI-Micro Distroless Workload](#5-building-the-hardened-ubi-micro-distroless-workload)
6. [Deploying Side-by-Side Comparison Pods & Peer Services](#6-deploying-side-by-side-comparison-pods--peer-services)
7. [Verification & Security Tests](#7-verification--security-tests)
   - [Test 1: Startup Isolation Report (RHEL Userland vs. Host/Guest Kernel)](#test-1-startup-isolation-report-rhel-userland-vs-hostguest-kernel)
   - [Test 2: Host Process & Hypervisor Boundary](#test-2-host-process--hypervisor-boundary)
   - [Test 3: Kernel Ring Buffer & Hardware Visibility](#test-3-kernel-ring-buffer--hardware-visibility)
   - [Test 4: Privileged Container Blast Radius](#test-4-privileged-container-blast-radius)
   - [Test 5: Live Network Stack & Latency Benchmark](#test-5-live-network-stack--latency-benchmark)
   - [Test 6: Host-Level eBPF Syscall Tracing (`bpftrace -e`)](#test-6-host-level-ebpf-syscall-tracing-bpftrace--e)
   - [Test 7: Resource Overhead Benchmark](#test-7-resource-overhead-benchmark)
8. [Summary Comparison Matrix](#8-summary-comparison-matrix)
9. [Cleanup](#9-cleanup)

---

## 1. Quick Start: One-Command Bootstrap

To reproduce the entire lab on the fly on a fresh **Ubuntu 24.04 LTS (`amd64`)** VM with KVM/nested virtualization enabled, run [`./bootstrap.sh`](./bootstrap.sh):

```bash
git clone https://github.com/CedricElie/isolation_lab.git
cd isolation_lab
./bootstrap.sh
```

**What `./bootstrap.sh` automates (idempotently):**
1. Verifies hardware/nested KVM support (`/dev/kvm` + `vmx`/`svm`).
2. Installs `podman`, `bpftrace`, `curl`, `git`, and `jq`.
3. Installs single-node `k3s` and configures `~/.kube/config`.
4. Installs `helm` v3 and deploys **Kata Containers** (`kata-deploy` OCI chart for `k3s`, verifying `kata-clh-runtime-rs`).
5. Builds `localhost/distroless-demo:v3` (**Red Hat UBI 9 Micro** hardened distroless image) and imports it into `k3s` `containerd`.
6. Deploys `app-distroless-runc`, `app-distroless-kata`, and their peer Services from `isolation.yaml`, then prints live Pod IPs, host PIDs, and demo commands.

**Useful Bootstrap Flags:**
```bash
./bootstrap.sh --redeploy-only   # Rebuild v3 image and redeploy pods after code edits
./bootstrap.sh --skip-deploy     # Install k3s, Kata, podman, and bpftrace only
./bootstrap.sh --help            # Show all options
```

> Prefer to understand or run each step manually? Follow Sections 3–6 below.

---

## 2. Architecture & Threat Model

A common misconception in container security is that **Distroless images** and **MicroVMs** solve the same problem:

* **Hardened Distroless (`runc`):** Removes shells (`/bin/sh`, `/usr/bin/bash`), package managers (`dnf`, `rpm`), and OS utilities to minimize the *container filesystem*. However, the application still makes syscalls directly against the **shared host Linux kernel** and shares the host's TCP/IP stack via a `veth` pair.
* **Kata Containers (`kata-clh-runtime-rs` / `kata-clh`):** Wraps the exact same OCI image inside a lightweight KVM-backed microVM (using **Cloud Hypervisor**) with its own dedicated guest Linux kernel and virtual PCI `virtio_net` NIC.

> **Why Red Hat UBI 9 Micro on an Ubuntu 24.04 Host?**
> Using a hardened **Red Hat Enterprise Linux 9.9 (UBI Micro)** container image on an **Ubuntu 24.04** host eliminates any ambiguity during live demos: `runc` unmistakably displays RHEL 9.9 userland running on an Ubuntu 6.8 host kernel, whereas Kata displays RHEL 9.9 userland running on a dedicated Kata 6.18 guest kernel.

```text
+-----------------------------------+     +-----------------------------------+
|      Pod: app-distroless-runc     |     |      Pod: app-distroless-kata     |
|  +-----------------------------+  |     |  +-----------------------------+  |
|  | RHEL 9.9 UBI Micro (/demo)  |  |     |  | RHEL 9.9 UBI Micro (/demo)  |  |
|  +-----------------------------+  |     |  +-----------------------------+  |
|                 |                 |     |                 |                 |
|         (Direct Syscalls)         |     |     +-----------------------+     |
|         (veth -> host net)        |     |     |  Guest Linux Kernel   |     |
|                 |                 |     |     |  (6.18 + virtio_net)  |     |
|                 v                 |     |     +-----------------------+     |
+-----------------|-----------------+     |     |   Cloud Hypervisor    |     |
                  |                       |     +-----------------------+     |
                  |                       +-----------------|-----------------+
                  |                                         | (KVM ioctls)
                  v                                         v
+-----------------------------------------------------------------------------+
|                     Host Ubuntu 24.04 Linux Kernel (6.8)                    |
+-----------------------------------------------------------------------------+
```

---

## 3. Lab Prerequisites & VM Setup

### Hardware / Hypervisor Requirements

* **Host Machine:** Bare-metal Linux `x86_64` or macOS (`x86_64` Intel / Apple Silicon M3+ on macOS 15+) running VMware Fusion / Workstation.
* **Nested Virtualization:** Must be enabled in your hypervisor so `/dev/kvm` is exposed inside the guest VM.
  * *VMware Fusion:* Power off VM → **Settings** → **Processors & Memory** → **Advanced options** → Check **Enable hypervisor applications in this virtual machine**.
* **VM Sizing:**
  * **OS:** Ubuntu 24.04 LTS Server (`amd64`)
  * **vCPUs:** 4
  * **RAM:** 8 GB
  * **Disk:** 20 GB+

### Verify KVM Support on the Ubuntu Host

```bash
egrep -c '(vmx|svm)' /proc/cpuinfo   # Must return > 0
ls -l /dev/kvm                       # Must exist (crw-rw----)
```

---

## 4. Manual Cluster Setup: k3s + Kata Containers

> **Tip:** Run `./bootstrap.sh` to execute Sections 4–6 automatically.

> **Note:** Avoid `kind` or `minikube` for Kata labs; running Kubernetes nodes inside Docker containers introduces double-nested virtualization and cgroup/storage conflicts. Single-node `k3s` provides native `containerd` integration.

### 4.1 Install k3s

```bash
curl -sfL https://get.k3s.io | sh -

# Configure user kubeconfig access
mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
sudo chown $(id -u):$(id -g) ~/.kube/config
chmod 600 ~/.kube/config

export KUBECONFIG=~/.kube/config
echo 'export KUBECONFIG=~/.kube/config' >> ~/.bashrc

kubectl get nodes
```

### 4.2 Install Helm & Deploy Kata Containers

Kata Containers is deployed via its official OCI Helm chart, configuring `k8sDistribution=k3s` to automatically wire up k3s's embedded `containerd`:

```bash
# Install Helm v3
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# Deploy Kata Containers DaemonSet & RuntimeClasses
helm install kata-deploy \
  oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy \
  --namespace kube-system \
  --set k8sDistribution=k3s \
  --set runtimeClasses.createDefault=true \
  --wait --timeout 10m
```

### 4.3 Verify Registered RuntimeClasses

```bash
kubectl get runtimeclass
```

Expected output includes `kata`, `kata-clh`, `kata-clh-runtime-rs` (Rust shim + Cloud Hypervisor), and `kata-qemu`.

---

## 5. Building the Hardened UBI-Micro Distroless Workload

This repository includes the full Go demo binary and multi-stage Dockerfile under `./distroless-demo/`:

* **`distroless-demo/Dockerfile`:** Compiles a static `CGO_ENABLED=0` Go binary, places it into `registry.access.redhat.com/ubi9/ubi-micro:latest`, strips `/bin/sh` and `/usr/bin/bash` for a true distroless-style minimal RHEL userland, and runs as non-root `USER 65532:65532`.
* **`distroless-demo/main.go`:**
  * Prints a structured **Startup Isolation Report** (Container OS, kernel version, `/proc/cmdline`, kernel uptime, CPUs/RAM, DMI hardware, loaded kernel modules, network driver `veth` vs. `virtio_net`, and distroless binary check).
  * Exposes HTTP endpoints on `:8080` (`/` report, `/healthz`, `/net-bench` micro-benchmark) and a loopback UDP echo server on `:8081`.
  * Runs a periodic multi-category syscall & networking showcase every 3 seconds (`DEMO_INTERVAL`): file/procfs reads, `/tmp` vs. `/data` (`emptyDir`) writes, loopback HTTP/UDP, CoreDNS lookup, Kubernetes API TLS handshake, cross-pod peer HTTP, `AF_PACKET` raw socket probe, `mmap`/`mprotect`, and direct raw `bpf()` / `io_uring_setup()` syscalls without a shell.

### 5.1 Install Podman & `bpftrace`

```bash
sudo apt-get update && sudo apt-get install -y podman bpftrace
```

### 5.2 Build and Import Image (`v3`) into k3s `containerd`

```bash
cd ~/isolation_lab/distroless-demo
podman build -t localhost/distroless-demo:v3 .
podman save localhost/distroless-demo:v3 | sudo k3s ctr images import -

# Verify image availability in k3s
sudo k3s ctr images ls | grep distroless-demo
```

---

## 6. Deploying Side-by-Side Comparison Pods & Peer Services

Deploy `./isolation.yaml`, which creates:
* `app-distroless-runc` (default `runc` runtime) and `app-distroless-kata` (`runtimeClassName: kata-clh-runtime-rs`) running the identical `localhost/distroless-demo:v3` image with an `emptyDir` mounted at `/data`.
* `svc-distroless-runc` and `svc-distroless-kata` ClusterIP Services so each pod continuously probes its peer via `PEER_URL`.

```bash
cd ~/isolation_lab
kubectl apply -f isolation.yaml
kubectl wait --for=condition=Ready pod/app-distroless-runc pod/app-distroless-kata --timeout=60s
kubectl get pods,svc -o wide
```

---

## 7. Verification & Security Tests

### Test 1: Startup Isolation Report (RHEL Userland vs. Host/Guest Kernel)

Compare the startup report printed by both pods:

```bash
uname -r
kubectl logs app-distroless-runc
kubectl logs app-distroless-kata
```

**Observed Differences:**

| Signal Reported Inside Pod | `app-distroless-runc` | `app-distroless-kata` |
| --- | --- | --- |
| **Container OS (`/etc/os-release`)** | `Red Hat Enterprise Linux 9.9 (Plow)` | `Red Hat Enterprise Linux 9.9 (Plow)` |
| **Kernel (`/proc/version`)** | `6.8.0-151-generic` *(Ubuntu host kernel)* | `6.18.62` *(Dedicated Kata guest kernel)* |
| **Boot `/proc/cmdline`** | Host GRUB + LVM root (`/dev/mapper/ubuntu--vg-...`) | MicroVM virtual root (`root=/dev/vda1 ... erofs`) |
| **Kernel Uptime** | Host node uptime (hours/days) | Fresh microVM uptime (seconds) |
| **Visible CPUs / RAM** | Full host node (4 vCPUs, 8 GB RAM) | MicroVM allocation only |
| **DMI Product Name** | `VMware Virtual Platform` *(host hardware leak)* | Virtualized / hidden |
| **Loaded Kernel Modules (`/proc/modules`)** | ~149 host modules exposed | `0` (minimal monolithic guest kernel) |
| **NIC Driver (`eth0`)** | `veth (host-shared netns)` | `virtio_net (virtual PCI NIC)` |
| **Shells & Pkg Managers** | All `NOT FOUND` (`uid=65532`) | All `NOT FOUND` (`uid=65532`) |

---

### Test 2: Host Process & Hypervisor Boundary

Inspect the process table and threads on the Ubuntu host VM:

```bash
ps -ef | grep -E 'demo-app|cloud-hypervisor|virtiofsd' | grep -v grep
ps -L -o pid,tid,comm,args -p $(pgrep -x demo-app | head -n1),$(pgrep -x cloud-hyperviso | head -n1),$(pgrep -x virtiofsd | tail -n1)
```

**Observed Results:**

* `app-distroless-runc` appears directly in the host process table under UID `65532` (`/demo-app`), scheduled directly by the host kernel.
* `app-distroless-kata`'s `/demo-app` process is completely hidden from the host; the host only sees `cloud-hypervisor` (with threads `vcpu0`, `_fs2`, `_disk0_q0`, `_net1_qp0`, `_vsock3`) and `virtiofsd` (`vring_worker`) for shared volumes.

---

### Test 3: Kernel Ring Buffer & Hardware Visibility

Attach ephemeral debug containers (`busybox`) to inspect `/proc/cmdline`, `dmesg`, and `/dev`:

```bash
# Inspect runc pod
kubectl debug app-distroless-runc --image=docker.io/library/busybox:1.36 --attach=true -- \
  sh -c "cat /proc/cmdline; echo '---'; dmesg 2>&1 | head -n 2"

# Inspect Kata pod
kubectl debug app-distroless-kata --image=docker.io/library/busybox:1.36 --attach=true -- \
  sh -c "dmesg | head -n 5; echo '---'; ls /dev | head -n 15"
```

---

### Test 4: Privileged Container Blast Radius

Test what happens if a manifest is misconfigured with `privileged: true` (or if an attacker achieves `CAP_SYS_ADMIN` via a runtime/kernel exploit):

```bash
cat << 'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: priv-test-runc
spec:
  containers:
  - name: shell
    image: docker.io/library/busybox:1.36
    command: ["sleep", "3600"]
    securityContext:
      privileged: true
---
apiVersion: v1
kind: Pod
metadata:
  name: priv-test-kata
spec:
  runtimeClassName: kata-clh-runtime-rs
  containers:
  - name: shell
    image: docker.io/library/busybox:1.36
    command: ["sleep", "3600"]
    securityContext:
      privileged: true
EOF

kubectl wait --for=condition=Ready pod/priv-test-runc pod/priv-test-kata --timeout=60s

# Compare visible block devices inside both privileged pods
kubectl exec priv-test-runc -- fdisk -l
kubectl exec priv-test-kata -- fdisk -l
```

**Observed Results:**

* **`priv-test-runc`:** Exposes the host VM's physical disk (`/dev/sda`, 20 GB) and LVM root volume (`/dev/dm-0`, 10 GB), allowing full host filesystem mount and node takeover.
* **`priv-test-kata`:** Returns empty output; host disks are invisible to the microVM's virtual bus, containing even `privileged: true` root inside an ephemeral sandbox.

---

### Test 5: Live Network Stack & Latency Benchmark

Hit each pod's built-in `:8080/net-bench` endpoint directly to compare loopback and cross-pod Service HTTP latency (`veth` vs. `virtio_net`):

```bash
RUNC_IP=$(kubectl get pod app-distroless-runc -o jsonpath='{.status.podIP}')
KATA_IP=$(kubectl get pod app-distroless-kata -o jsonpath='{.status.podIP}')

curl -s http://$RUNC_IP:8080/net-bench
curl -s http://$KATA_IP:8080/net-bench
```

---

### Test 6: Host-Level eBPF Syscall Tracing (`bpftrace -e`)

Watch a non-root, shell-less distroless container hit the **shared host kernel's** `bpf()` (`321`), `io_uring_setup()` (`425`), and `AF_PACKET` raw socket syscalls directly — while the identical Kata pod produces **zero** host kernel hits:

```bash
RUNC_PID=$(pgrep -x demo-app | head -n1)
CLH_PID=$(pgrep -x cloud-hyperviso | head -n1)

sudo bpftrace -e "
tracepoint:raw_syscalls:sys_enter /(pid == $RUNC_PID || pid == $CLH_PID) && (args.id == 321 || args.id == 425)/ {
  printf(\"HOST KERNEL HIT! pid=%-6d comm=%-15s syscall_id=%d\\n\", pid, comm, args.id);
}
tracepoint:syscalls:sys_enter_socket /(pid == $RUNC_PID || pid == $CLH_PID) && args.family == 17/ {
  printf(\"HOST AF_PACKET!  pid=%-6d comm=%-15s family=AF_PACKET type=%d\\n\", pid, comm, args.type);
}"
```

See [**ebpf_testing.md**](./ebpf_testing.md) for the complete 6-case `bpftrace -e` test suite covering TGID thread mapping, file I/O & `virtiofsd` boundaries, TCP/UDP/DNS socket tracing, memory syscalls (`mmap`/`mprotect`), and `kvm:kvm_exit` latency profiling.

---

### Test 7: Resource Overhead Benchmark

Measure memory footprint (`RSS`) and pod startup timestamps:

```bash
# Memory footprint (RSS in KB)
ps -o pid,rss,vsz,comm -C demo-app
ps -o pid,rss,vsz,comm -C cloud-hypervisor

# Startup event timestamps
kubectl describe pod app-distroless-runc | grep -E "Scheduled|Pulled|Started"
kubectl describe pod app-distroless-kata | grep -E "Scheduled|Pulled|Started"
```

**Observed Results:**

* **`runc` (`/demo-app`):** ~`2 MB` RSS.
* **`kata-clh` (`cloud-hypervisor`):** ~`173 MB` RSS (includes VMM + dedicated guest kernel + guest agent).

---

## 8. Summary Comparison Matrix

| Dimension | Hardened Distroless (`runc`) | Rootless Containers (`UserNS`) | Kata Containers (`kata-clh-runtime-rs`) |
| --- | --- | --- | --- |
| **Primary Isolation** | Minimal userland filesystem | UID/GID namespace remapping | Hardware virtualization (KVM microVM) |
| **Kernel Boundary** | Shared host kernel | Shared host kernel | **Dedicated guest kernel per pod** |
| **Network Stack** | Host kernel TCP/IP (`veth`) | Host kernel TCP/IP (`veth`) | **Dedicated guest TCP/IP (`virtio_net`)** |
| **Host Process View** | Visible (`PID` on host) | Visible (unprivileged host UID) | Hidden inside `cloud-hypervisor` VMM |
| **Host eBPF Visibility** | Full app syscall visibility | Full app syscall visibility | Blind to guest syscalls (sees VMM/KVM only) |
| **`privileged: true` Impact** | Full host disk & kernel access | Scoped to user namespace | Trapped inside ephemeral microVM |
| **Memory Overhead** | ~2 MB RSS | ~2 MB RSS | ~173 MB RSS (VMM + guest kernel) |
| **Best Use Cases** | Trusted internal microservices | CI runners, multi-tenant trusted apps | Untrusted code, AI sandboxes, hostile multi-tenancy |

---

## 9. Cleanup

```bash
kubectl delete -f ~/isolation_lab/isolation.yaml --ignore-not-found
kubectl delete pod priv-test-runc priv-test-kata --ignore-not-found
```
