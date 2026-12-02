#!/usr/bin/env bash
# ==============================================================================
# Kubernetes Isolation Lab Bootstrap Script
# Reproduces the full Distroless (RHEL UBI 9 Micro / runc) vs. Kata Containers
# (kata-clh-runtime-rs) + eBPF (bpftrace) lab on a fresh Ubuntu 24.04 VM.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="${IMAGE_TAG:-localhost/distroless-demo:v3}"
KUBECONFIG_PATH="${HOME}/.kube/config"

REDEPLOY_ONLY=false
SKIP_DEPLOY=false
SKIP_KVM_CHECK=false
CLEANUP=false
CLEANUP_ALL=false

# --- Formatting helpers -------------------------------------------------------
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${CYAN}[bootstrap]${NC} $*"; }
ok()   { echo -e "${GREEN}[   ok    ]${NC} $*"; }
warn() { echo -e "${YELLOW}[  warn   ]${NC} $*"; }
err()  { echo -e "${RED}[  error  ]${NC} $*" >&2; }

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Bootstraps a fresh Ubuntu 24.04 host with podman, bpftrace, k3s, Helm,
Kata Containers (kata-deploy), builds the hardened RHEL UBI 9 Micro workload,
and deploys the side-by-side runc vs. Kata comparison pods.

Options:
  --redeploy-only   Skip OS/k3s/Helm/Kata installation; rebuild & redeploy pods only
  --skip-deploy     Install prerequisites (k3s, Kata, bpftrace, podman) without deploying pods
  --skip-kvm-check  Continue even if /dev/kvm is not detected (Kata pods will fail without KVM)
  --cleanup         Remove lab pods, services, privileged test pods, and demo images (keep k3s/Kata)
  --cleanup-all     Full teardown: remove lab resources, uninstall Kata Containers and k3s
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --redeploy-only)  REDEPLOY_ONLY=true; shift ;;
    --skip-deploy)    SKIP_DEPLOY=true; shift ;;
    --skip-kvm-check) SKIP_KVM_CHECK=true; shift ;;
    --cleanup)        CLEANUP=true; shift ;;
    --cleanup-all)    CLEANUP_ALL=true; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                err "Unknown option: $1"; usage; exit 1 ;;
  esac
done

# --- Pre-flight checks --------------------------------------------------------
if [[ "${EUID}" -eq 0 ]]; then
  err "Please run this script as a regular user with sudo privileges (not directly as root)."
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  err "This script targets Ubuntu/Debian (apt-get not found)."
  exit 1
fi

log "Validating sudo access..."
sudo -v

check_kvm() {
  if [[ "$SKIP_KVM_CHECK" == "true" ]]; then
    warn "Skipping KVM check (--skip-kvm-check)."
    return
  fi

  local vmx_count
  vmx_count="$(grep -Ec '(vmx|svm)' /proc/cpuinfo || true)"
  if [[ "$vmx_count" -eq 0 ]] || [[ ! -e /dev/kvm ]]; then
    err "KVM hardware/nested virtualization not detected (/dev/kvm missing or CPU lacks vmx/svm)."
    err "Enable nested virtualization in your hypervisor (e.g. VMware -> Processors -> Enable hypervisor applications) and retry."
    exit 1
  fi
  ok "KVM virtualization verified (/dev/kvm present, ${vmx_count} vCPUs with vmx/svm)."
}

# --- Step 1: System packages --------------------------------------------------
install_packages() {
  log "Installing system packages (curl, git, jq, podman, bpftrace)..."
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    ca-certificates \
    curl \
    git \
    jq \
    podman \
    bpftrace
  ok "Installed podman ($(podman --version | awk '{print $3}')) and bpftrace ($(bpftrace --version))."
}

# --- Step 2: Install k3s ------------------------------------------------------
install_k3s() {
  if command -v k3s >/dev/null 2>&1 && systemctl is-active --quiet k3s; then
    ok "k3s is already installed and active."
  else
    log "Installing k3s..."
    curl -sfL https://get.k3s.io | sh -
    ok "k3s installed."
  fi

  log "Configuring kubeconfig at ${KUBECONFIG_PATH}..."
  mkdir -p "${HOME}/.kube"
  sudo cp /etc/rancher/k3s/k3s.yaml "${KUBECONFIG_PATH}"
  sudo chown "$(id -u):$(id -g)" "${KUBECONFIG_PATH}"
  chmod 600 "${KUBECONFIG_PATH}"
  export KUBECONFIG="${KUBECONFIG_PATH}"

  if ! grep -q 'export KUBECONFIG=~/.kube/config' "${HOME}/.bashrc" 2>/dev/null; then
    echo 'export KUBECONFIG=~/.kube/config' >> "${HOME}/.bashrc"
  fi

  log "Waiting for k3s node to become Ready..."
  until kubectl get nodes 2>/dev/null | grep -q ' Ready '; do
    sleep 2
  done
  ok "k3s node is Ready."
}

# --- Step 3: Install Helm v3 --------------------------------------------------
install_helm() {
  if command -v helm >/dev/null 2>&1; then
    ok "Helm is already installed ($(helm version --short))."
  else
    log "Installing Helm v3..."
    curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
    ok "Helm installed ($(helm version --short))."
  fi
}

# --- Step 4: Deploy Kata Containers -------------------------------------------
install_kata() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  if helm status kata-deploy -n kube-system >/dev/null 2>&1; then
    ok "kata-deploy Helm release is already present in kube-system."
  else
    log "Deploying Kata Containers (kata-deploy OCI chart for k3s)..."
    helm upgrade --install kata-deploy \
      oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy \
      --namespace kube-system \
      --set k8sDistribution=k3s \
      --set runtimeClasses.createDefault=true \
      --wait --timeout 10m
  fi

  log "Waiting for Kata RuntimeClass (kata-clh-runtime-rs) to register..."
  for _ in $(seq 1 60); do
    if kubectl get runtimeclass kata-clh-runtime-rs >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done

  if ! kubectl get runtimeclass kata-clh-runtime-rs >/dev/null 2>&1; then
    err "RuntimeClass kata-clh-runtime-rs was not registered. Check: kubectl -n kube-system logs -l name=kata-deploy"
    exit 1
  fi
  ok "Kata Containers ready (kata-clh-runtime-rs registered)."
}

# --- Step 5: Build & Import Distroless UBI-Micro Workload ---------------------
build_and_import_image() {
  if [[ ! -f "${SCRIPT_DIR}/distroless-demo/Dockerfile" ]]; then
    err "Missing ${SCRIPT_DIR}/distroless-demo/Dockerfile"
    exit 1
  fi

  log "Building hardened RHEL UBI 9 Micro workload (${IMAGE_TAG})..."
  podman build -t "${IMAGE_TAG}" "${SCRIPT_DIR}/distroless-demo"

  log "Importing ${IMAGE_TAG} into k3s containerd..."
  podman save "${IMAGE_TAG}" | sudo k3s ctr images import -
  ok "Image ${IMAGE_TAG} imported into k3s containerd."
}

# --- Step 6: Deploy Side-by-Side Pods & Services ------------------------------
deploy_workloads() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  if [[ ! -f "${SCRIPT_DIR}/isolation.yaml" ]]; then
    err "Missing ${SCRIPT_DIR}/isolation.yaml"
    exit 1
  fi

  log "Deploying app-distroless-runc, app-distroless-kata, and peer Services..."
  kubectl delete -f "${SCRIPT_DIR}/isolation.yaml" --ignore-not-found
  kubectl apply -f "${SCRIPT_DIR}/isolation.yaml"

  log "Waiting for both pods to become Ready..."
  kubectl wait --for=condition=Ready pod/app-distroless-runc pod/app-distroless-kata --timeout=120s
  ok "Both comparison pods are Running and Ready!"
}

# --- Step 7: Print Live Demo Cheat Sheet --------------------------------------
print_summary() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  local runc_ip kata_ip runc_pid clh_pid vfs_pid
  runc_ip="$(kubectl get pod app-distroless-runc -o jsonpath='{.status.podIP}' 2>/dev/null || echo 'N/A')"
  kata_ip="$(kubectl get pod app-distroless-kata -o jsonpath='{.status.podIP}' 2>/dev/null || echo 'N/A')"
  runc_pid="$(pgrep -x demo-app | head -n1 || echo 'N/A')"
  clh_pid="$(pgrep -x cloud-hyperviso | head -n1 || echo 'N/A')"
  vfs_pid="$(pgrep -x virtiofsd | tail -n1 || echo 'N/A')"

  echo ""
  echo "========================================================================"
  echo "  ISOLATION LAB READY!"
  echo "========================================================================"
  kubectl get pods,svc -o wide
  echo ""
  echo "Live Targets:"
  echo "  runc pod IP : ${runc_ip}  (host demo-app PID=${runc_pid})"
  echo "  kata pod IP : ${kata_ip}  (cloud-hypervisor PID=${clh_pid}, virtiofsd PID=${vfs_pid})"
  echo ""
  echo "Quick Demo Commands:"
  echo "  1) Compare Startup Reports (RHEL 9.9 userland vs Ubuntu/Kata kernel):"
  echo "     kubectl logs app-distroless-runc"
  echo "     kubectl logs app-distroless-kata"
  echo ""
  echo "  2) Live Network Latency Micro-Benchmark:"
  echo "     curl -s http://${runc_ip}:8080/net-bench"
  echo "     curl -s http://${kata_ip}:8080/net-bench"
  echo ""
  echo "  3) Export PIDs & Run eBPF Tests (see ebpf_testing.md):"
  echo "     export RUNC_PID=\$(pgrep -x demo-app | head -n1)"
  echo "     export CLH_PID=\$(pgrep -x cloud-hyperviso | head -n1)"
  echo "     export VFS_PID=\$(pgrep -x virtiofsd | tail -n1)"
  echo "========================================================================"
}

# --- Cleanup functions --------------------------------------------------------
cleanup_workloads() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  if command -v kubectl >/dev/null 2>&1 && [[ -f "${KUBECONFIG_PATH}" ]]; then
    log "Deleting lab pods and services..."
    if [[ -f "${SCRIPT_DIR}/isolation.yaml" ]]; then
      kubectl delete -f "${SCRIPT_DIR}/isolation.yaml" --ignore-not-found || true
    else
      kubectl delete pod app-distroless-runc app-distroless-kata --ignore-not-found || true
      kubectl delete svc svc-distroless-runc svc-distroless-kata --ignore-not-found || true
    fi
    kubectl delete pod priv-test-runc priv-test-kata --ignore-not-found || true
    ok "Kubernetes lab workloads removed."
  else
    warn "kubectl or ${KUBECONFIG_PATH} not found; skipping Kubernetes resource deletion."
  fi

  if command -v k3s >/dev/null 2>&1 && systemctl is-active --quiet k3s; then
    log "Removing ${IMAGE_TAG} from k3s containerd..."
    sudo k3s ctr images rm "${IMAGE_TAG}" >/dev/null 2>&1 || true
    ok "Cleaned up k3s containerd demo image."
  fi

  if command -v podman >/dev/null 2>&1; then
    log "Removing ${IMAGE_TAG} from local podman storage..."
    podman rmi -f "${IMAGE_TAG}" >/dev/null 2>&1 || true
    ok "Cleaned up local podman demo image."
  fi
}

cleanup_all() {
  cleanup_workloads

  export KUBECONFIG="${KUBECONFIG_PATH}"
  if command -v helm >/dev/null 2>&1 && [[ -f "${KUBECONFIG_PATH}" ]]; then
    if helm status kata-deploy -n kube-system >/dev/null 2>&1; then
      log "Uninstalling kata-deploy Helm release..."
      helm uninstall kata-deploy -n kube-system --wait --timeout 5m || true
      ok "Kata Containers uninstalled."
    fi
  fi

  if [[ -x /usr/local/bin/k3s-uninstall.sh ]]; then
    log "Uninstalling k3s..."
    sudo /usr/local/bin/k3s-uninstall.sh
    ok "k3s uninstalled."
  else
    warn "/usr/local/bin/k3s-uninstall.sh not found; k3s may already be uninstalled."
  fi

  if [[ -f "${KUBECONFIG_PATH}" ]]; then
    log "Removing ${KUBECONFIG_PATH}..."
    rm -f "${KUBECONFIG_PATH}"
    ok "Removed kubeconfig."
  fi

  echo ""
  ok "Full lab teardown complete."
  warn "System packages (podman, bpftrace, helm, jq, git, curl) were kept. To remove podman and bpftrace:"
  echo "  sudo apt-get remove -y podman bpftrace && sudo apt-get autoremove -y"
}

# --- Main ---------------------------------------------------------------------
if [[ "$CLEANUP_ALL" == "true" ]]; then
  cleanup_all
  exit 0
fi

if [[ "$CLEANUP" == "true" ]]; then
  cleanup_workloads
  ok "Lab workloads cleaned up (k3s and Kata remain installed). Run ./bootstrap.sh --redeploy-only to redeploy."
  exit 0
fi

if [[ "$REDEPLOY_ONLY" == "false" ]]; then
  check_kvm
  install_packages
  install_k3s
  install_helm
  install_kata
fi

if [[ "$SKIP_DEPLOY" == "false" ]]; then
  build_and_import_image
  deploy_workloads
  print_summary
else
  ok "Prerequisites installed (--skip-deploy set). Run ./bootstrap.sh --redeploy-only when ready to deploy pods."
fi
