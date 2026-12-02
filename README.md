# Kubernetes Isolation Lab: Distroless (RHEL UBI Micro) vs Kata Containers

This lab compares running a hardened distroless container (Red Hat UBI 9 Micro on `runc`) against running the exact same image inside a Kata Container microVM (Cloud Hypervisor). The goal is to show where container filesystem hardening stops and where hardware-level kernel isolation takes over.

## Quick start with the bootstrap script

If you have a fresh Ubuntu 24.04 (`amd64`) VM with KVM or nested virtualization enabled, you can set up the whole lab with [`./bootstrap.sh`](./bootstrap.sh):

```bash
git clone https://github.com/CedricElie/isolation_lab.git
cd isolation_lab
./bootstrap.sh
```

The script checks for `/dev/kvm`, installs `podman`, `bpftrace`, `k3s`, `helm`, and Kata Containers (`kata-deploy`), builds `localhost/distroless-demo:v3`, imports it into k3s, and deploys both pods along with their peer services. At the end it prints the pod IPs, host PIDs, and the demo commands.

Handy flags if you are iterating on the workload or already have k3s installed:

```bash
./bootstrap.sh --redeploy-only   # rebuild v3 and redeploy pods after code changes
./bootstrap.sh --skip-deploy     # install k3s, Kata, podman, and bpftrace only
./bootstrap.sh --cleanup         # remove lab pods, services, and demo images (keep k3s and Kata)
./bootstrap.sh --cleanup-all     # full teardown (workloads, Kata Containers, and k3s)
./bootstrap.sh --help
```

If you prefer running everything by hand, the manual steps are below.

### No-KVM alternative with gVisor (`runsc`)

If you are on a VM without `/dev/kvm` or nested virtualization (such as a standard cloud VM or an M1/M2 Mac), use [`./bootstrap-gvisor.sh`](./bootstrap-gvisor.sh) instead. It installs gVisor (`runsc` using `systrap`, no KVM needed), wires `runsc` into `k3s` containerd, and deploys `app-distroless-runc` alongside `app-distroless-gvisor` from [`isolation-gvisor.yaml`](./isolation-gvisor.yaml):

```bash
./bootstrap-gvisor.sh                 # full install and deploy without KVM
./bootstrap-gvisor.sh --redeploy-only # rebuild v3 and redeploy pods
./bootstrap-gvisor.sh --cleanup       # remove lab pods, services, RuntimeClass, and images
./bootstrap-gvisor.sh --cleanup-all   # full teardown including k3s
```

gVisor runs a user-space Linux kernel (Sentry) rather than a hardware microVM, so it still isolates `/proc/version`, hides host kernel modules, runs a user-space TCP/IP stack (`netstack`), and blocks direct host `bpf()`, `io_uring_setup()`, and `AF_PACKET` syscalls on host `bpftrace`.

## Architecture and threat model

A lot of people mix up what distroless images and microVMs actually isolate:

- Hardened distroless (`runc`) strips out shells (`/bin/sh`, `/usr/bin/bash`), package managers (`dnf`, `rpm`), and OS tools to shrink the container filesystem. Even so, the process still makes syscalls directly against the shared host Linux kernel and uses the host TCP/IP stack over a `veth` pair.
- Kata Containers (`kata-clh-runtime-rs` or `kata-clh`) runs that same OCI image inside a lightweight KVM microVM managed by Cloud Hypervisor, with its own guest Linux kernel and virtual PCI `virtio_net` interface.

We deliberately use a hardened Red Hat Enterprise Linux 9.9 (UBI Micro) base image on top of an Ubuntu 24.04 host. That way, when you run the demo live, there is zero confusion between the container userland and the host kernel: `runc` clearly shows RHEL 9.9 userland running on an Ubuntu 6.8 host kernel, while Kata shows RHEL 9.9 userland running on a dedicated Kata 6.18 guest kernel.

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

### Are Kata Containers microVMs?

Yes, with one important technical distinction: Kata Containers itself is an OCI-compatible container runtime, not a hypervisor. When Kubernetes schedules a Pod with a Kata `RuntimeClass`, `containerd-shim-kata-v2` spins up a lightweight VM (microVM) using a pluggable Virtual Machine Monitor (VMM) on top of KVM, then talks to a small `kata-agent` process running inside the guest over `virtio-vsock` to start the containers.

Kata supports several VMM backends depending on the use case:

- Cloud Hypervisor (`kata-clh` and `kata-clh-runtime-rs`): a modern Rust VMM built specifically for cloud microVMs, which is what this lab runs.
- Firecracker (`kata-fc`): AWS's minimalist microVM VMM designed for high density and fast cold starts.
- Dragonball (`kata-dragonball`): a Rust VMM built directly into Kata's `runtime-rs` shim so the shim and VMM run in the same process.
- QEMU (`kata-qemu`): a stripped-down lightweight QEMU VM. Slightly heavier than Cloud Hypervisor or Firecracker, but supports broader device and GPU passthrough as well as confidential computing (Intel TDX and AMD SEV-SNP).

What makes these microVMs instead of traditional VMs is how much legacy baggage gets thrown away. There is no BIOS, no GRUB bootloader, and no emulated legacy hardware like VGA, sound, USB, or floppy controllers. The VMM boots a minimal monolithic guest Linux kernel directly with only paravirtualized `virtio` devices (`virtio-net`, `virtio-fs`, `virtio-blk`, `virtio-vsock`), reaching ready state in hundreds of milliseconds while still using standard OCI container images and normal `kubectl` manifests.

One detail that often comes up in Kubernetes architecture reviews: the microVM boundary is per Pod, not per container. If a Kata Pod has a main container and a sidecar, both share that Pod's guest kernel and microVM, while staying hardware-isolated from the host node and every other Pod.

### Technological differences: runc vs Kata Containers

Both runtimes plug into Kubernetes through the exact same CRI (`containerd`) and OCI interfaces, so your Pod YAML barely changes (just adding `runtimeClassName`). Under the hood, though, the execution path and isolation stack are completely different:

- `runc` execution path: `kubelet` -> `containerd` -> `containerd-shim-runc-v2` -> `runc` sets up Linux namespaces and cgroups, forks the container process directly on the host kernel, and exits. Once running, the container is just a regular Linux process scheduled by the host kernel.
- Kata execution path: `kubelet` -> `containerd` -> `containerd-shim-kata-v2` -> VMM (`cloud-hypervisor`) boots a KVM guest kernel -> `kata-agent` (PID 1 inside the guest, reached over `virtio-vsock`) creates namespaces and cgroups inside the guest and starts the container process there.

Because of that split, every major subsystem behaves differently:

- Isolation primitives: `runc` relies purely on software constructs inside one shared kernel (namespaces for visibility, cgroups for resource limits, Linux capabilities, and seccomp/AppArmor/SELinux to filter syscalls). Kata adds hardware-enforced CPU and memory isolation via Intel VT-x or AMD-V and Extended Page Tables (EPT/NPT) through KVM, giving every Pod its own kernel memory space.
- Syscall attack surface: In `runc`, an application binary (even a non-root distroless one with no shell) calls directly into the host kernel's ~350+ syscalls. A kernel bug in `io_uring`, `netfilter`, or a filesystem driver affects the whole node. In Kata, those syscalls terminate inside a disposable guest kernel; the host kernel only sees KVM `ioctl` calls and narrow virtio device queues from the VMM.
- Networking stack: `runc` attaches a `veth` pair into the Pod's network namespace, so packets are processed by the shared host kernel TCP/IP and netfilter stack. Kata exposes a virtual PCI `virtio-net` NIC into the microVM, so the Pod runs its own isolated TCP/IP stack inside the guest kernel before frames cross a TAP device onto the host CNI network.
- Storage path: `runc` mounts the container rootfs (`overlayfs`) and volumes directly on the host kernel. Kata mounts the container filesystem and shared volumes (like Kubernetes `emptyDir`) into the guest over `virtio-fs` (served by `virtiofsd` on the host) or as a virtual block device (`virtio-blk`).
- Density and observability trade-off: `runc` has almost zero memory overhead (~2 MB) and sub-50 ms startup, and host eBPF agents like Cilium Tetragon or Falco can inspect every single container syscall natively. Kata trades extra RAM (~130 to 180 MB per Pod) and slightly slower startup (hundreds of milliseconds) for hardware isolation, and host eBPF agents become blind to syscalls happening inside the guest kernel.

### Container vs microVM architecture at a glance

| Layer | Standard Container (`runc`) | MicroVM Container (Kata + Cloud Hypervisor) |
| --- | --- | --- |
| Isolation mechanism | Linux namespaces, cgroups, capabilities, seccomp | Hardware virtualization (VT-x / AMD-V, KVM, EPT/NPT) |
| Runtime chain | `containerd` -> `shim-runc-v2` -> `runc` -> host process | `containerd` -> `shim-kata-v2` -> `cloud-hypervisor` -> guest kernel -> `kata-agent` |
| Kernel | Single shared host Linux kernel | Dedicated guest Linux kernel per Pod |
| Syscall execution | Direct against host kernel | Handled by guest kernel; host only sees KVM `ioctl` and virtio I/O |
| Memory boundary | Virtual address space in shared kernel | Hardware-isolated guest physical memory (EPT/NPT) |
| Network stack | `veth` pair using shared host TCP/IP stack | Virtual PCI `virtio-net` using dedicated guest TCP/IP stack |
| Filesystem and volumes | Host `overlayfs` and bind mounts | `virtio-fs` (`virtiofsd`) or `virtio-blk` |
| Typical startup time | Tens of milliseconds | Hundreds of milliseconds |
| Per-pod memory overhead | ~2 MB | ~130 to 180 MB (VMM, guest kernel, agent) |
| Host eBPF visibility | Full application syscall visibility | Sees VMM, `virtiofsd`, and host CNI packets only |

## Prerequisites and VM setup

You need a bare-metal Linux `x86_64` host or a VM with nested virtualization turned on so `/dev/kvm` is available inside the guest.

In VMware Fusion, power off the VM, go to Settings, Processors and Memory, Advanced options, and enable hypervisor applications in this virtual machine.

Recommended VM sizing:

- OS: Ubuntu 24.04 LTS Server (`amd64`)
- vCPUs: 4
- RAM: 8 GB
- Disk: 20 GB or more

Verify KVM support inside the Ubuntu VM before starting:

```bash
egrep -c '(vmx|svm)' /proc/cpuinfo   # should be greater than 0
ls -l /dev/kvm                       # should exist (crw-rw----)
```

## Manual cluster setup (k3s and Kata Containers)

Avoid `kind` or `minikube` here because running Kubernetes nodes inside Docker introduces double-nested virtualization and cgroup issues. Single-node `k3s` gives you native `containerd` integration out of the box.

### Install k3s

```bash
curl -sfL https://get.k3s.io | sh -

mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
sudo chown $(id -u):$(id -g) ~/.kube/config
chmod 600 ~/.kube/config

export KUBECONFIG=~/.kube/config
echo 'export KUBECONFIG=~/.kube/config' >> ~/.bashrc

kubectl get nodes
```

### Install Helm and deploy Kata Containers

Kata ships an official OCI Helm chart that wires directly into k3s's embedded `containerd` when `k8sDistribution=k3s` is set:

```bash
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

helm install kata-deploy \
  oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy \
  --namespace kube-system \
  --set k8sDistribution=k3s \
  --set runtimeClasses.createDefault=true \
  --wait --timeout 10m
```

Check that the Kata RuntimeClasses are registered:

```bash
kubectl get runtimeclass
```

You should see `kata`, `kata-clh`, `kata-clh-runtime-rs` (the Rust shim with Cloud Hypervisor), and `kata-qemu`.

## Building the hardened UBI Micro workload

The test app and Dockerfile live in `./distroless-demo/`:

- `distroless-demo/Dockerfile` builds a static `CGO_ENABLED=0` Go binary, copies it into `registry.access.redhat.com/ubi9/ubi-micro:latest`, removes `/bin/sh` and `/usr/bin/bash` so there is no shell, and sets `USER 65532:65532`.
- `distroless-demo/main.go` prints a startup isolation report (container OS, kernel version, `/proc/cmdline`, kernel uptime, visible CPUs and RAM, DMI product name, loaded kernel modules, network driver, and missing shell/package manager checks). It also serves HTTP on `:8080` (`/` for the report, `/healthz`, `/net-bench` for latency testing), runs a loopback UDP echo listener on `:8081`, and loops every 3 seconds running file reads, `/tmp` vs `/data` writes, loopback HTTP/UDP, CoreDNS lookups, Kubernetes API TLS handshakes, cross-pod peer HTTP calls, `AF_PACKET` raw socket probes, `mmap`/`mprotect`, and raw `bpf()` and `io_uring_setup()` syscalls.

Install Podman and `bpftrace`, then build and import the image into k3s:

```bash
sudo apt-get update && sudo apt-get install -y podman bpftrace

cd ~/isolation_lab/distroless-demo
podman build -t localhost/distroless-demo:v3 .
podman save localhost/distroless-demo:v3 | sudo k3s ctr images import -

sudo k3s ctr images ls | grep distroless-demo
```

## Deploying the comparison pods and services

`./isolation.yaml` deploys `app-distroless-runc` on the default `runc` runtime and `app-distroless-kata` on `kata-clh-runtime-rs`. Both use `localhost/distroless-demo:v3`, mount an `emptyDir` at `/data`, and talk to each other over two ClusterIP services (`svc-distroless-runc` and `svc-distroless-kata`).

```bash
cd ~/isolation_lab
kubectl apply -f isolation.yaml
kubectl wait --for=condition=Ready pod/app-distroless-runc pod/app-distroless-kata --timeout=60s
kubectl get pods,svc -o wide
```

## Verification and security tests

### Startup isolation report (RHEL userland vs host and guest kernels)

Check the host kernel and compare the startup logs of both pods:

```bash
uname -r
kubectl logs app-distroless-runc
kubectl logs app-distroless-kata
```

What you should see:

| Signal reported inside pod | `app-distroless-runc` | `app-distroless-kata` |
| --- | --- | --- |
| Container OS (`/etc/os-release`) | `Red Hat Enterprise Linux 9.9 (Plow)` | `Red Hat Enterprise Linux 9.9 (Plow)` |
| Kernel (`/proc/version`) | `6.8.0-151-generic` (Ubuntu host kernel) | `6.18.62` (Kata guest kernel) |
| Boot `/proc/cmdline` | Host GRUB and LVM root (`/dev/mapper/ubuntu--vg-...`) | MicroVM virtual root (`root=/dev/vda1 ... erofs`) |
| Kernel uptime | Host node uptime (hours or days) | Fresh microVM uptime (seconds) |
| Visible CPUs and RAM | Full host node (4 vCPUs, 8 GB RAM) | MicroVM allocation only |
| DMI product name | `VMware Virtual Platform` (host hardware leak) | Virtualized or hidden |
| Loaded kernel modules (`/proc/modules`) | ~149 host modules exposed | `0` (minimal monolithic guest kernel) |
| NIC driver (`eth0`) | `veth (host-shared netns)` | `virtio_net (virtual PCI NIC)` |
| Shells and package managers | All `NOT FOUND` (`uid=65532`) | All `NOT FOUND` (`uid=65532`) |

### Host process and hypervisor boundary

Inspect the host process table and threads:

```bash
ps -ef | grep -E 'demo-app|cloud-hypervisor|virtiofsd' | grep -v grep
ps -L -o pid,tid,comm,args -p $(pgrep -x demo-app | head -n1),$(pgrep -x cloud-hyperviso | head -n1),$(pgrep -x virtiofsd | tail -n1)
```

`app-distroless-runc` shows up directly on the host as `/demo-app` under UID `65532`. The Kata pod's `/demo-app` process is completely hidden from the host; you only see `cloud-hypervisor` (with threads like `vcpu0`, `_fs2`, `_disk0_q0`, `_net1_qp0`, `_vsock3`) and `virtiofsd` (`vring_worker`) serving shared mounts.

### Kernel ring buffer and hardware visibility

Attach ephemeral `busybox` debug containers to inspect `/proc/cmdline`, `dmesg`, and `/dev`:

```bash
kubectl debug app-distroless-runc --image=docker.io/library/busybox:1.36 --attach=true -- \
  sh -c "cat /proc/cmdline; echo '---'; dmesg 2>&1 | head -n 2"

kubectl debug app-distroless-kata --image=docker.io/library/busybox:1.36 --attach=true -- \
  sh -c "dmesg | head -n 5; echo '---'; ls /dev | head -n 15"
```

### Privileged container blast radius

Test what happens when a pod is accidentally deployed with `privileged: true` (or an attacker gains `CAP_SYS_ADMIN`):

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

kubectl exec priv-test-runc -- fdisk -l
kubectl exec priv-test-kata -- fdisk -l
```

In `priv-test-runc`, `fdisk -l` exposes the host disk (`/dev/sda`) and root LVM volume (`/dev/dm-0`), making full node takeover trivial. In `priv-test-kata`, `fdisk -l` comes back empty because host disks are never exposed to the microVM's virtual bus.

### Live network stack and latency benchmark

Hit each pod's `/net-bench` endpoint directly to compare loopback and cross-pod Service HTTP latency between `veth` and `virtio_net`:

```bash
RUNC_IP=$(kubectl get pod app-distroless-runc -o jsonpath='{.status.podIP}')
KATA_IP=$(kubectl get pod app-distroless-kata -o jsonpath='{.status.podIP}')

curl -s http://$RUNC_IP:8080/net-bench
curl -s http://$KATA_IP:8080/net-bench
```

### Host-level eBPF syscall tracing

Watch the non-root, shell-less distroless pod hit the shared host kernel's `bpf()` (`321`), `io_uring_setup()` (`425`), and `AF_PACKET` raw socket syscalls directly, while the exact same Kata pod produces zero hits on the host:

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

Check out [ebpf_testing.md](./ebpf_testing.md) for the full `bpftrace -e` testing suite covering TGID thread maps, `/tmp` vs `/data` (`virtiofsd`) file I/O, TCP/UDP/DNS socket tracing, `mmap`/`mprotect`, and `kvm:kvm_exit` latency profiling.

### Resource overhead benchmark

Compare resident memory (`RSS`) and startup timestamps:

```bash
ps -o pid,rss,vsz,comm -C demo-app
ps -o pid,rss,vsz,comm -C cloud-hypervisor

kubectl describe pod app-distroless-runc | grep -E "Scheduled|Pulled|Started"
kubectl describe pod app-distroless-kata | grep -E "Scheduled|Pulled|Started"
```

On this setup, `runc` (`/demo-app`) sits around 2 MB RSS while `cloud-hypervisor` sits around 173 MB RSS (VMM, dedicated guest kernel, and guest agent combined).

## Summary comparison

| Dimension | Hardened Distroless (`runc`) | Rootless Containers (`UserNS`) | Kata Containers (`kata-clh-runtime-rs`) |
| --- | --- | --- | --- |
| Primary isolation | Minimal userland filesystem | UID/GID namespace remapping | Hardware virtualization (KVM microVM) |
| Kernel boundary | Shared host kernel | Shared host kernel | Dedicated guest kernel per pod |
| Network stack | Host kernel TCP/IP (`veth`) | Host kernel TCP/IP (`veth`) | Dedicated guest TCP/IP (`virtio_net`) |
| Host process view | Visible (`PID` on host) | Visible (unprivileged host UID) | Hidden inside `cloud-hypervisor` VMM |
| Host eBPF visibility | Full app syscall visibility | Full app syscall visibility | Blind to guest syscalls (sees VMM and KVM only) |
| `privileged: true` impact | Full host disk and kernel access | Scoped to user namespace | Trapped inside ephemeral microVM |
| Memory overhead | ~2 MB RSS | ~2 MB RSS | ~173 MB RSS (VMM and guest kernel) |
| Best use cases | Trusted internal microservices | CI runners, trusted multi-tenant apps | Untrusted code, AI sandboxes, hostile multi-tenancy |

## Cleanup

Remove only the demo pods, services, privileged test pods, and local demo images (keeping `k3s` and Kata ready for another run):

```bash
./bootstrap.sh --cleanup
```

Or tear down everything installed by the script (including Kata Containers and `k3s`):

```bash
./bootstrap.sh --cleanup-all
```

Manual Kubernetes resource cleanup:

```bash
kubectl delete -f ~/isolation_lab/isolation.yaml --ignore-not-found
kubectl delete pod priv-test-runc priv-test-kata --ignore-not-found
```
