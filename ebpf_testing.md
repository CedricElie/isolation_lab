# Host-Level eBPF Syscall and Networking Observability (runc vs Kata Containers)

These notes walk through a set of `bpftrace -e` experiments comparing a hardened distroless container (`runc` running Red Hat UBI 9 Micro) against a Kata Container (`kata-clh-runtime-rs` with Cloud Hypervisor) on an Ubuntu 24.04 `k3s` host (`6.8.0-151-generic`).

By attaching eBPF tracepoints directly to the host kernel, we can see:

- Which application syscalls (file I/O, networking, memory mappings, and privileged kernel probes) hit the shared host kernel under `runc`.
- How Kata hides application syscalls behind its dedicated guest kernel (`6.18.62`), leaving only KVM `ioctl` calls and virtio I/O (`cloud-hypervisor` and `virtiofsd`) visible on the host.
- What this means in practice for host-based eBPF security and observability agents like Cilium Tetragon, Falco, Tracee, and Inspektor Gadget.

## How the boundary works (and the `comm` vs `pid` trap)

Even when a distroless container has no `/bin/sh`, `/usr/bin/bash`, `dnf`, or `rpm` and runs as non-root `uid=65532`, the Go binary still runs as a regular host process under `runc`. Every file open, socket call, memory mapping, and raw syscall goes straight into the shared host Linux kernel.

Inside Kata (`kata-clh-runtime-rs`), the exact same binary runs inside a Cloud Hypervisor microVM with its own guest Linux kernel (`6.18.62`) and virtual PCI `virtio_net` NIC. Application syscalls stay inside the guest kernel; the host only sees the `cloud-hypervisor` VMM threads doing KVM `ioctl` or TAP I/O, plus `virtiofsd` handling mounted volumes.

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

One important catch when writing `bpftrace` filters: Linux truncates `comm` to 15 characters (`TASK_COMM_LEN - 1`) per thread. If you only filter on `comm == "cloud-hyperviso"`, you will almost always get zero events because the main `cloud-hyperviso` thread just sits idle. Running `ps -L` shows why:

- `demo-app` (`runc`): all Go threads share `comm == "demo-app"`.
- `cloud-hypervisor` (`kata-clh-runtime-rs`): the active worker threads each have their own `comm` name (`vcpu0` running `ioctl(KVM_RUN)`, `_net1_qp0` and `_net1_ctrl` for virtio-net TAP traffic, `_fs2` for virtio-fs, `_disk0_q0`, `_vsock3`, and `vmm`).
- `virtiofsd` (`kata-clh-runtime-rs`): the `vring_worker` thread performs the actual host filesystem I/O for mounted volumes like Kubernetes `emptyDir` (`/data`).

In `bpftrace`, `pid` matches the process TGID (every thread in the process), while `tid` is the individual thread ID. Filtering by `pid` instead of `comm` captures the entire process tree cleanly.

## Workload setup (v3 hardened Red Hat UBI 9 Micro)

The workload lives in `./distroless-demo/main.go` and `./distroless-demo/Dockerfile`. Every 3 seconds (configurable via `DEMO_INTERVAL`), it runs:

- File and procfs reads on `/etc/hostname` and `/proc/self/status` (`openat`, `read`, `fstat`, `close`).
- Temp file create, read, and delete in both `/tmp` (container rootfs/tmpfs) and `/data` (mounted `emptyDir` volume).
- Multi-layer network calls: loopback HTTP (`127.0.0.1:8080/healthz`), loopback UDP echo (`127.0.0.1:8081`), CoreDNS lookup (`kubernetes.default.svc.cluster.local`), Kubernetes API TCP and TLS handshake (`:443`), cross-pod Service HTTP (`runc` to `kata` and back via `PEER_URL`), and a raw packet-sniffer socket probe (`socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)`).
- Memory management calls (`mmap`, `mprotect`, `munmap`).
- Direct privileged kernel probes without a shell: raw `syscall.Syscall` calls to `bpf()` (`321`) and `io_uring_setup()` (`425`).

If you have not deployed `v3` yet (or just ran `./bootstrap.sh`, you can skip this):

```bash
cd ~/isolation_lab/distroless-demo
podman build -t localhost/distroless-demo:v3 .
podman save localhost/distroless-demo:v3 | sudo k3s ctr images import -

cd ~/isolation_lab
kubectl delete -f isolation.yaml --ignore-not-found
kubectl apply -f isolation.yaml
kubectl wait --for=condition=Ready pod/app-distroless-runc pod/app-distroless-kata --timeout=60s
```

## Prerequisites and grabbing the live PIDs

Make sure `bpftrace` is installed on the Ubuntu host:

```bash
sudo apt-get update && sudo apt-get install -y bpftrace
```

Export the live TGIDs once in your shell so all the `bpftrace -e` commands below can reuse them:

```bash
export RUNC_PID=$(pgrep -x demo-app | head -n1)
export CLH_PID=$(pgrep -x cloud-hyperviso | head -n1)
export VFS_PID=$(pgrep -x virtiofsd | tail -n1)

echo "runc demo-app=$RUNC_PID | kata cloud-hypervisor=$CLH_PID | kata virtiofsd=$VFS_PID"
```

## Testing cases with `bpftrace -e`

### Full process-tree (TGID) syscall surface and thread map

Count every syscall entering the host kernel from `demo-app` (`runc`), all threads of `cloud-hypervisor` (`kata`), and `virtiofsd` (`kata`) over 6 seconds:

```bash
sudo bpftrace -e "
tracepoint:raw_syscalls:sys_enter /pid == $RUNC_PID || pid == $CLH_PID || pid == $VFS_PID/ {
  @[pid, comm, args.id] = count();
}
interval:s:6 { exit(); }"
```

What stands out in the `x86_64` syscall IDs:

- `demo-app` (`runc`) hits the host kernel with a wide mix of application and Go runtime syscalls: `257` (`openat`), `0` (`read`), `1` (`write`), `3` (`close`), `263` (`unlinkat`), `41` (`socket`), `42` (`connect`), `44` (`sendto`), `45` (`recvfrom`), `9` (`mmap`), `10` (`mprotect`), `11` (`munmap`), `321` (`bpf`), `425` (`io_uring_setup`), `35` (`nanosleep`), `202` (`futex`), and `281` (`epoll_pwait`).
- `cloud-hypervisor` (`kata`) shows zero application syscalls. Instead you see `vcpu0` dominated by `16` (`ioctl` for `KVM_RUN`), `_net1_qp0` doing TAP `read`/`write`, and `_fs2` / `vring_worker` handling shared mounts.

### File I/O and the `virtiofsd` shared-volume boundary

Stream file open and delete syscalls on the host kernel to compare container-local `/tmp` against the mounted `emptyDir` at `/data`:

```bash
sudo bpftrace -e "
tracepoint:syscalls:sys_enter_openat /pid == $RUNC_PID || pid == $CLH_PID || pid == $VFS_PID/ {
  printf(\"OPENAT   pid=%-6d comm=%-15s file=%s\\n\", pid, comm, str(args.filename));
}
tracepoint:syscalls:sys_enter_unlinkat /pid == $RUNC_PID || pid == $CLH_PID || pid == $VFS_PID/ {
  printf(\"UNLINKAT pid=%-6d comm=%-15s file=%s\\n\", pid, comm, str(args.pathname));
}"
```

In `app-distroless-runc`, every read (`/etc/hostname`, `/proc/self/status`) and every temp file write/delete in both `/tmp` and `/data` shows up directly on the host. In `app-distroless-kata`, `/etc/hostname`, `/proc/self/status`, and `/tmp/demo-probe-*.tmp` stay completely inside the guest kernel (zero host events), while writes to `/data/demo-probe-*.tmp` show up through `virtiofsd` (`vring_worker`), clearly marking where the shared-storage boundary sits.

### Network socket, connect, and raw packet-sniffer (`AF_PACKET`) tracing

Trace TCP, UDP, DNS, loopback, peer HTTP, and raw packet-sniffer sockets hitting the host kernel:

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

`demo-app` (`runc`) streams continuous `SOCKET`, `CONNECT`, and `SENDTO` calls for loopback HTTP, loopback UDP, CoreDNS UDP/53, Kubernetes API TLS, peer Service HTTP, and `family=17` (`AF_PACKET`, `type=3` `SOCK_RAW`). Kata produces zero application socket syscalls on the host.

### Observing Kata off-pod traffic at the host NIC layer (`net:net_dev_xmit`)

Even though host eBPF cannot see Kata's app-level socket syscalls or loopback traffic, outbound packets leaving the microVM still pass through the host CNI/TAP interface:

```bash
RUNC_IP=$(kubectl get pod app-distroless-runc -o jsonpath='{.status.podIP}')
KATA_IP=$(kubectl get pod app-distroless-kata -o jsonpath='{.status.podIP}')

sudo bpftrace -e "
tracepoint:net:net_dev_xmit /pid == $RUNC_PID || pid == $CLH_PID/ {
  @[comm, str(args.name)] = count();
}
interval:s:6 { exit(); }"
```

While that 6-second capture runs, you can trigger a quick burst from another terminal with `curl -s http://$RUNC_IP:8080/net-bench` and `curl -s http://$KATA_IP:8080/net-bench`.

### Direct kernel attack-surface probe (`bpf()` and `io_uring_setup()` without a shell)

This is usually the clearest demo for showing why removing `/bin/sh` does not protect the host kernel from a compromised binary:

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

Every 3 seconds, `app-distroless-runc` fires live `HOST KERNEL HIT!` (`321`, `425`) and `HOST AF_PACKET!` events even though it runs as `uid=65532` with no shell. `app-distroless-kata` stays completely silent on the host because every probe is trapped inside the disposable guest kernel.

### Memory manipulation syscalls (`mmap` and `mprotect`)

Trace anonymous memory mappings and page-permission flips (the kind of pattern runtime security tools monitor for shellcode or JIT abuse):

```bash
sudo bpftrace -e "
tracepoint:syscalls:sys_enter_mmap /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"MMAP     pid=%-6d comm=%-15s len=%-8d prot=0x%x\\n\", pid, comm, args.len, args.prot);
}
tracepoint:syscalls:sys_enter_mprotect /pid == $RUNC_PID || pid == $CLH_PID/ {
  printf(\"MPROTECT pid=%-6d comm=%-15s len=%-8d prot=0x%x\\n\", pid, comm, args.len, args.prot);
}"
```

Under `runc`, the host sees every `MMAP` (`len=4096`, `prot=0x3`) and `MPROTECT` (`len=4096`, `prot=0x1`) from `demo-app`. Under Kata, nothing from the app shows up on the host.

### KVM VM exits and host syscall latency profile

Compare hardware VM exits (`kvm:kvm_exit`) and host syscall duration histograms over 6 seconds:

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

`runc` records zero KVM exits since it runs directly on the host kernel, with fast microsecond syscalls in `@syscall_latency_ns`. Kata's `vcpu0` thread records hardware VM exits (timers, HLT, virtio notifications) and shows longer `ioctl(KVM_RUN)` durations while the thread spends time executing inside guest mode.

## Main takeaways

- Stripping `/bin/sh` with a distroless image stops basic post-exploitation shell commands, but an attacker with code execution can still reach the host Linux kernel's ~350+ syscalls (`bpf`, `io_uring`, `AF_PACKET`, `netfilter`, filesystem bugs) directly. With Kata, those calls hit an ephemeral guest kernel and the host only exposes a narrow KVM `ioctl` and virtio surface to the VMM.
- Shared volumes (`emptyDir` or `hostPath`) still cross `virtiofsd`, and off-pod traffic still crosses the host CNI/TAP interface, so Kubernetes `NetworkPolicy` and least-privilege mounts still matter even with Kata.
- There is a real observability trade-off: host-level eBPF agents (Tetragon, Falco, Tracee, Inspektor Gadget) see every syscall made by `runc` pods, but are blind to application syscalls inside Kata microVMs. For Kata workloads, you need to rely on CNI L3 to L7 telemetry and network policies, VMM auditing, or in-guest agents instead.
