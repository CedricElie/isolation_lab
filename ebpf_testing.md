# Technical Note: Host-Level eBPF Syscall & Networking Observability (`runc` vs. Kata Containers)

## Overview
This guide provides a hands-on **`bpftrace -e`** test suite for comparing **hardened Distroless containers (`runc` running Red Hat UBI 9 Micro)** against **Kata Containers (`kata-clh-runtime-rs` / Cloud Hypervisor microVMs)** on an Ubuntu 24.04 Kubernetes (`k3s`) host (`6.8.0-151-generic`).

By attaching eBPF tracepoints to the **host Linux kernel**, we directly observe:
1. Which application syscalls (file I/O, networking, memory, and privileged kernel probes) hit the shared host kernel under `runc`.
2. How Kata Containers collapse application syscalls behind a dedicated guest Linux kernel (`6.18.62`), exposing only KVM `ioctl` calls and virtio I/O (`cloud-hypervisor` + `virtiofsd`) to the host.
3. The practical **security vs. observability trade-off** for host-based eBPF agents (Cilium Tetragon, Falco, Tracee, Inspektor Gadget).

---

## 1. Architectural Mechanism & The Thread (`comm`) vs. Process (`pid`) Pitfall

* **Hardened Distroless (`runc`):** Although stripped of `/bin/sh`, `/usr/bin/bash`, `dnf`, and `rpm` and running as non-root `uid=65532`, the compiled binary executes natively as a host process. Every file access, socket call, memory mapping, and raw syscall invokes the **shared host Linux kernel** directly.
* **Kata Container (`kata-clh-runtime-rs`):** The exact same binary executes inside a Cloud Hypervisor microVM running its own dedicated **guest Linux kernel** (`6.18.62`) and **virtual PCI `virtio_net` NIC**. Application syscalls are serviced inside the guest kernel; the host kernel only interacts with the `cloud-hypervisor` VMM threads (KVM `ioctl` / TAP I/O) and `virtiofsd` (shared mounted volumes).

```text
  [Host eBPF Probes: raw_syscalls / syscalls / kvm:kvm_exit]
             │                                  │
             ▼ (Sees all app syscalls)          ✕ (Blind to guest app syscalls)
  +---------------------+            +---------------------+
  |  demo-app (runc)    |            |  demo-app (Kata)    |
  |  openat, socket,    |            |  openat, socket,    |
  |  connect, bpf, etc. |            |  connect, bpf, etc. |
  +---------------------+            +----------│----------+
             │                                  ▼
             │                       +---------------------+
             │                       | Guest Kernel 6.18   |
             │                       | (TCP/IP + tmpfs)    |
             │                       +----------│----------+
             │                                  ▼ (KVM ioctl / virtio-net / virtio-fs)
             │                       +---------------------+
             │                       | cloud-hypervisor    |
             │                       | (vcpu0, _net1_qp0)  |
             │                       | + virtiofsd         |
             ▼                       +----------│----------+
  ==============================================▼=============
                  Host Ubuntu Kernel (6.8.0)
```

### Critical eBPF Caveat: Filter by `pid` (TGID), Not Just `comm`
The Linux kernel truncates `comm` to 15 characters (`TASK_COMM_LEN - 1`) **per thread**. Inspecting live processes with `ps -L` reveals why filtering only by `comm == "cloud-hyperviso"` yields `0` syscalls:

* **`demo-app` (`runc`):** All Go threads share `comm == "demo-app"`.
* **`cloud-hypervisor` (`kata-clh-runtime-rs`):** The main control thread (`comm == "cloud-hyperviso"`) sits idle, while active work runs on worker threads with **different `comm` names**:
  * `vcpu0` — executes guest vCPU via KVM `ioctl(KVM_RUN)`
  * `_net1_qp0` / `_net1_ctrl` — virtio-net TAP queue for off-pod traffic
  * `_fs2` — virtio-fs queue for shared mounts
  * `_disk0_q0` / `_vsock3` / `vmm`
* **`virtiofsd` (`kata-clh-runtime-rs`):** Worker thread `vring_worker` handles host filesystem I/O for mounted volumes (such as Kubernetes `emptyDir` at `/data`).

In `bpftrace`, **`pid` is the process TGID** (capturing all threads of a process), while `tid` is the individual thread ID. All test cases below filter by **`pid`** for an accurate, apples-to-apples comparison.

---

## 2. Workload Setup (`v3` — Hardened Red Hat UBI 9 Micro)

The instrumented demo workload lives in `./distroless-demo/main.go` and `./distroless-demo/Dockerfile` (hardened `registry.access.redhat.com/ubi9/ubi-micro:latest`, shells removed, `USER 65532:65532`). Every 3 seconds (`DEMO_INTERVAL`), it executes:

1. **File & Procfs Reads:** `/etc/hostname`, `/proc/self/status` (`openat`, `read`, `fstat`, `close`).
2. **Local vs. Mounted Volume Writes:** Creates/reads/deletes temp files in `/tmp` (container rootfs/tmpfs) and `/data` (`emptyDir` volume).
3. **Multi-Layer Networking:**
   * Loopback HTTP (`127.0.0.1:8080/healthz`) and Loopback UDP echo (`127.0.0.1:8081`)
   * Cluster DNS lookup (`kubernetes.default.svc.cluster.local` via CoreDNS UDP/53)
   * Cluster API TCP + TLS handshake (`$KUBERNETES_SERVICE_HOST:443`)
   * Cross-pod Service HTTP (`runc` ↔ `kata` via `PEER_URL`)
   * Raw packet-sniffer socket probe (`socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)`)
4. **Memory Manipulation:** `mmap`, `mprotect`, `munmap`.
5. **Direct Privileged Kernel Probes (No Shell):** Raw `syscall.Syscall` to `bpf()` (`321`) and `io_uring_setup()` (`425`).

### Build, Import & Deploy

```bash
cd ~/isolation_lab/distroless-demo
podman build -t localhost/distroless-demo:v3 .
podman save localhost/distroless-demo:v3 | sudo k3s ctr images import -

cd ~/isolation_lab
kubectl delete -f isolation.yaml --ignore-not-found
kubectl apply -f isolation.yaml
kubectl wait --for=condition=Ready pod/app-distroless-runc pod/app-distroless-kata --timeout=60s
```

---

## 3. Prerequisites & PID Discovery Helper

Install `bpftrace` on the Ubuntu worker node:

```bash
sudo apt-get update && sudo apt-get install -y bpftrace
```

Export the live TGIDs once in your terminal before running any test case below:

```bash
export RUNC_PID=$(pgrep -x demo-app | head -n1)
export CLH_PID=$(pgrep -x cloud-hyperviso | head -n1)
export VFS_PID=$(pgrep -x virtiofsd | tail -n1)

echo "runc demo-app=$RUNC_PID | kata cloud-hypervisor=$CLH_PID | kata virtiofsd=$VFS_PID"
```

---

## 4. `bpftrace -e` Testing Cases

### Case 1: Full Process-Tree (TGID) Syscall Surface & Thread Map
Count **all** syscalls entering the host kernel across `demo-app` (`runc`), all threads of `cloud-hypervisor` (`kata`), and `virtiofsd` (`kata`) over a 6-second window:

```bash
sudo bpftrace -e "
tracepoint:raw_syscalls:sys_enter /pid == $RUNC_PID || pid == $CLH_PID || pid == $VFS_PID/ {
  @[pid, comm, args.id] = count();
}
interval:s:6 { exit(); }"
```

**What to Look For (`x86_64` syscall IDs):**
* **`demo-app` (`runc`):** Exposes dozens of distinct application & Go runtime syscalls directly to the host kernel:
  * File I/O: `257` (`openat`), `0` (`read`), `1` (`write`), `3` (`close`), `263` (`unlinkat`)
  * Networking: `41` (`socket`), `42` (`connect`), `44` (`sendto`), `45` (`recvfrom`)
  * Memory: `9` (`mmap`), `10` (`mprotect`), `11` (`munmap`)
  * Kernel attack-surface probes: `321` (`bpf`), `425` (`io_uring_setup`)
  * Runtime: `35` (`nanosleep`), `202` (`futex`), `281` (`epoll_pwait`)
* **`cloud-hypervisor` (`kata`):** Zero application syscalls. Activity appears on worker threads like `vcpu0` (dominated by `16` = `ioctl` for `KVM_RUN`), `_net1_qp0` (`read`/`write` on TAP fd), and `_fs2` / `vring_worker` (`virtiofsd`).

---

### Case 2: File I/O & `virtiofsd` Shared-Volume Boundary
Stream live file-open and file-delete syscalls on the host kernel to distinguish container-local `/tmp` from mounted `emptyDir` (`/data`):

```bash
sudo bpftrace -e "
tracepoint:syscalls:sys_enter_openat /pid == $RUNC_PID || pid == $CLH_PID || pid == $VFS_PID/ {
  printf(\"OPENAT   pid=%-6d comm=%-15s file=%s\\n\", pid, comm, str(args.filename));
}
tracepoint:syscalls:sys_enter_unlinkat /pid == $RUNC_PID || pid == $CLH_PID || pid == $VFS_PID/ {
  printf(\"UNLINKAT pid=%-6d comm=%-15s file=%s\\n\", pid, comm, str(args.pathname));
}"
```

**Expected Behavior:**
* **`app-distroless-runc` (`demo-app`):** Every read (`/etc/hostname`, `/proc/self/status`) and every temp file write/delete in both `/tmp/demo-probe-*.tmp` and `/data/demo-probe-*.tmp` streams directly on the host kernel.
* **`app-distroless-kata`:**
  * `/etc/hostname`, `/proc/self/status`, and `/tmp/demo-probe-*.tmp` produce **zero** host `openat`/`unlinkat` events (resolved inside the microVM's guest kernel).
  * Writes to the Kubernetes `emptyDir` mount (`/data/demo-probe-*.tmp`) cross into `virtiofsd` (`vring_worker`), clearly illustrating where the host shared-storage boundary sits.

---

### Case 3: Network Socket, Connect & Raw Packet-Sniffer (`AF_PACKET`) Tracing
Compare how TCP, UDP, DNS, loopback, peer HTTP, and raw packet-sniffer sockets appear on the host kernel:

```bash
sudo bpftrace -e "
tracepoint:syscalls:sys_enter_socket /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"SOCKET  pid=%-6d comm=%-15s family=%-2d type=%d proto=%d\\n\",
         pid, comm, args.family, args.type, args.protocol);
}
tracepoint:syscalls:sys_enter_connect /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"CONNECT pid=%-6d comm=%-15s fd=%d\\n\", pid, comm, args.fd);
}
tracepoint:syscalls:sys_enter_sendto /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"SENDTO  pid=%-6d comm=%-15s fd=%d len=%d\\n\", pid, comm, args.fd, args.len);
}"
```

**Expected Behavior:**
* **`app-distroless-runc` (`demo-app`):** Streams continuous `SOCKET`, `CONNECT`, and `SENDTO` calls for loopback HTTP (`127.0.0.1:8080`), loopback UDP (`127.0.0.1:8081`), CoreDNS UDP/53, k8s API TLS (`:443`), peer Service HTTP, and **`family=17` (`AF_PACKET`) `type=3` (`SOCK_RAW`)**.
* **`app-distroless-kata`:** **Zero** `socket`/`connect`/`sendto` syscalls from the application on the host kernel.

#### Case 3b: Observing Kata Off-Pod Traffic at the Host NIC Layer (`net:net_dev_xmit`)
While host eBPF cannot see Kata's app-level socket syscalls (or loopback traffic), outbound packets from the microVM still traverse the host CNI/TAP interface:

```bash
RUNC_IP=$(kubectl get pod app-distroless-runc -o jsonpath='{.status.podIP}')
KATA_IP=$(kubectl get pod app-distroless-kata -o jsonpath='{.status.podIP}')

sudo bpftrace -e "
tracepoint:net:net_dev_xmit /pid == $RUNC_PID || pid == $CLH_PID/ {
  @[comm, str(args.name)] = count();
}
interval:s:6 { exit(); }"
```

*(Combine this with `curl -s http://$RUNC_IP:8080/net-bench` and `curl -s http://$KATA_IP:8080/net-bench` to generate burst traffic during the 6-second capture.)*

---

### Case 4: Direct Kernel Attack-Surface Probe (`bpf()` & `io_uring_setup()` Without a Shell)
Demonstrate that removing `/bin/sh` (distroless) does **not** prevent a compromised binary from reaching sensitive host kernel syscalls:

```bash
sudo bpftrace -e "
tracepoint:raw_syscalls:sys_enter /(pid == $RUNC_PID || pid == $CLH_PID) && (args.id == 321 || args.id == 425)/ {
  printf(\"HOST KERNEL HIT! pid=%-6d comm=%-15s syscall_id=%d (321=bpf, 425=io_uring_setup)\\n\",
         pid, comm, args.id);
}
tracepoint:syscalls:sys_enter_socket /(pid == $RUNC_PID || pid == $CLH_PID) && args.family == 17/ {
  printf(\"HOST AF_PACKET!  pid=%-6d comm=%-15s family=17(AF_PACKET) type=%d\\n\",
         pid, comm, args.type);
}"
```

**Expected Behavior:**
* **`app-distroless-runc`:** Fires every 3 seconds with live `HOST KERNEL HIT!` (`321`, `425`) and `HOST AF_PACKET!` alerts — proving a non-root, shell-less distroless workload still invokes the shared host kernel's syscall dispatcher directly.
* **`app-distroless-kata`:** Complete silence (**0** hits on the host kernel). Every probe is trapped inside the disposable Kata guest kernel.

---

### Case 5: Memory Manipulation Syscalls (`mmap` & `mprotect`)
Trace dynamic memory allocations and page-permission changes (commonly monitored by runtime security engines for exploit/shellcode activity):

```bash
sudo bpftrace -e "
tracepoint:syscalls:sys_enter_mmap /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"MMAP     pid=%-6d comm=%-15s len=%-8d prot=0x%x\\n\", pid, comm, args.len, args.prot);
}
tracepoint:syscalls:sys_enter_mprotect /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"MPROTECT pid=%-6d comm=%-15s len=%-8d prot=0x%x\\n\", pid, comm, args.len, args.prot);
}"
```

**Expected Behavior:**
* **`app-distroless-runc`:** Host kernel logs every `MMAP` (`len=4096`, `prot=0x3` RW) and `MPROTECT` (`len=4096`, `prot=0x1` RO) from `demo-app`.
* **`app-distroless-kata`:** Zero `mmap`/`mprotect` events visible on the host from the workload.

---

### Case 6: KVM VM-Exit Count & Host Syscall Latency Profile
Quantify the hypervisor boundary (`kvm:kvm_exit` events) and compare host syscall duration distributions (`ns`) over a 6-second window:

```bash
sudo bpftrace -e "
tracepoint:kvm:kvm_exit /pid == $RUNC_PID || pid == $CLH_PID/ {
  @kvm_exits[comm, args.exit_reason] = count();
}
tracepoint:raw_syscalls:sys_enter /pid == $RUNC_PID || pid == $CLH_PID/ {
  @start[tid] = nsecs;
}
tracepoint:raw_syscalls:sys_exit /@start[tid]/ {
  @syscall_latency_ns[comm] = hist(nsecs - @start[tid]);
  delete(@start[tid]);
}
interval:s:6 { exit(); }"
```

**Expected Behavior:**
* **`@kvm_exits`:** `runc` produces **0** KVM exits (native host execution); Kata's `vcpu0` thread records hardware VM exits (timers, HLT, virtio MMIO/PIO notifications).
* **`@syscall_latency_ns`:** Contrasts sub-microsecond/microsecond host syscalls in `demo-app` (`runc`) against longer blocking `ioctl(KVM_RUN)` intervals on Kata's `vcpu0` thread (which stay inside guest mode until a VM exit occurs).

---

## 5. Key Engineering Takeaways

1. **Attack Surface Reduction:** In a hardened distroless (`runc`) container, removing `/bin/sh` stops naive post-exploitation shell commands, but an attacker with code execution can still invoke any of the ~350+ host Linux syscalls (`bpf`, `io_uring`, `AF_PACKET`, `netfilter`, filesystem bugs) directly against the shared host kernel. Under Kata Containers, those syscalls hit an ephemeral guest kernel; the host kernel only exposes the narrow KVM `ioctl` + virtio interface to the VMM.
2. **Storage & Network Boundaries Still Matter:** Even under Kata, shared volumes (`emptyDir` / `hostPath`) cross `virtiofsd` (`vring_worker`) and off-pod packets traverse the host CNI/TAP interface (`_net1_qp0`). Defense-in-depth still requires Kubernetes `NetworkPolicy` and least-privilege volume mounts.
3. **The Runtime Observability Trade-Off:** Host-based eBPF security and observability agents (Cilium Tetragon, Falco eBPF, Tracee, Inspektor Gadget) effortlessly inspect every syscall made by `runc` containers from the host node, **but are completely blind to application syscalls inside Kata microVMs**. Observing and securing Kata workloads requires shifting telemetry to CNI L3–L7 network policies, VMM/hypervisor-level auditing, or in-guest agents.
