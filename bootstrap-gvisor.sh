#!/usr/bin/env bash
# ==============================================================================
# Kubernetes Isolation Lab Bootstrap Script (gVisor / runsc - No KVM Required)
# Reproduces the Distroless (RHEL UBI 9 Micro / runc) vs. gVisor (runsc) +
# eBPF (bpftrace) lab on any Ubuntu 24.04 VM without requiring /dev/kvm.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="${IMAGE_TAG:-localhost/distroless-demo:v3}"
KUBECONFIG_PATH="${HOME}/.kube/config"
MANIFEST_PATH="${SCRIPT_DIR}/isolation-gvisor.yaml"
REGISTRIES_FILE="/etc/rancher/k3s/registries.yaml"
CONTAINERD_DIR="/var/lib/rancher/k3s/agent/etc/containerd"

REDEPLOY_ONLY=false
SKIP_DEPLOY=false
CLEANUP=false
CLEANUP_ALL=false

# --- Formatting helpers -------------------------------------------------------
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${CYAN}[bootstrap-gvisor]${NC} $*"; }
ok()   { echo -e "${GREEN}[       ok       ]${NC} $*"; }
warn() { echo -e "${YELLOW}[      warn      ]${NC} $*"; }
err()  { echo -e "${RED}[      error     ]${NC} $*" >&2; }

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Bootstraps a fresh Ubuntu 24.04 host (no KVM required) with podman, bpftrace,
k3s, and gVisor (runsc), builds the hardened RHEL UBI 9 Micro workload, and
deploys app-distroless-runc alongside app-distroless-gvisor.

Options:
  --redeploy-only   Skip OS/k3s/gVisor installation; rebuild and redeploy pods only
  --skip-deploy     Install prerequisites (k3s, gVisor, bpftrace, podman) without deploying pods
  --cleanup         Remove lab pods, services, RuntimeClass, and demo images (keep k3s/gVisor)
  --cleanup-all     Full teardown: remove lab resources, containerd runsc config, and k3s
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --redeploy-only) REDEPLOY_ONLY=true; shift ;;
    --skip-deploy)   SKIP_DEPLOY=true; shift ;;
    --cleanup)       CLEANUP=true; shift ;;
    --cleanup-all)   CLEANUP_ALL=true; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               err "Unknown option: $1"; usage; exit 1 ;;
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

APT_OPTS=(-o Acquire::https::Verify-Peer=false -o Acquire::https::Verify-Host=false)

# --- Step 1: System packages --------------------------------------------------
install_packages() {
  log "Installing system packages (curl, gnupg, git, jq, podman, bpftrace)..."
  sudo apt-get "${APT_OPTS[@]}" update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" install -y -qq \
    apt-transport-https \
    ca-certificates \
    curl \
    gnupg \
    git \
    jq \
    podman \
    bpftrace
  ok "Installed podman ($(podman --version | awk '{print $3}')) and bpftrace ($(bpftrace --version))."
}

# --- Step 2: Install gVisor (runsc + containerd-shim-runsc-v1) ----------------
install_gvisor() {
  if command -v runsc >/dev/null 2>&1 && command -v containerd-shim-runsc-v1 >/dev/null 2>&1; then
    ok "gVisor is already installed ($(runsc --version | head -n1))."
    return
  fi

  log "Installing gVisor (runsc and containerd-shim-runsc-v1) via official APT repo..."
  curl -kfsSL https://gvisor.dev/archive.key | sudo gpg --dearmor --yes -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    | sudo tee /etc/apt/sources.list.d/gvisor.list >/dev/null
  sudo apt-get "${APT_OPTS[@]}" update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" install -y -qq runsc
  ok "Installed gVisor ($(runsc --version | head -n1))."
}

# --- Step 3: Configure k3s registries (disable TLS verify for pulls) ----------
configure_k3s_registries() {
  sudo mkdir -p /etc/rancher/k3s

  if sudo test -f "${REGISTRIES_FILE}" && sudo grep -q 'insecure_skip_verify: true' "${REGISTRIES_FILE}" 2>/dev/null; then
    ok "k3s registries.yaml already configured with insecure_skip_verify: true."
    return
  fi

  log "Writing ${REGISTRIES_FILE} (insecure_skip_verify: true for all registries)..."
  cat <<'EOF' | sudo tee "${REGISTRIES_FILE}" >/dev/null
configs:
  "*":
    tls:
      insecure_skip_verify: true
EOF

  if command -v k3s >/dev/null 2>&1 && systemctl is-active --quiet k3s; then
    log "Restarting k3s to apply ${REGISTRIES_FILE}..."
    sudo systemctl restart k3s
  fi
  ok "Configured k3s containerd to skip TLS verification on image pulls."
}

# --- Step 4: Install k3s ------------------------------------------------------
install_k3s() {
  if command -v k3s >/dev/null 2>&1 && systemctl is-active --quiet k3s; then
    ok "k3s is already installed and active."
  else
    log "Installing k3s..."
    curl -ksfL https://get.k3s.io | sed 's/curl -/curl -k -/g' | sh -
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

# --- Step 4: Configure runsc in k3s containerd --------------------------------
configure_k3s_runsc() {
  local tmpl_file plugin_block
  sudo mkdir -p "${CONTAINERD_DIR}"

  # Detect containerd config version (k3s v1.32+ uses containerd v2 / config version 3)
  if sudo grep -q '^version = 3' "${CONTAINERD_DIR}/config.toml" 2>/dev/null || sudo test -f "${CONTAINERD_DIR}/config-v3.toml"; then
    tmpl_file="${CONTAINERD_DIR}/config-v3.toml.tmpl"
    plugin_block=$(cat <<'EOF'
# --- gvisor-runsc-begin ---
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"
# --- gvisor-runsc-end ---
EOF
)
  else
    tmpl_file="${CONTAINERD_DIR}/config.toml.tmpl"
    plugin_block=$(cat <<'EOF'
# --- gvisor-runsc-begin ---
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"
# --- gvisor-runsc-end ---
EOF
)
  fi

  if sudo grep -q 'runtimes\.runsc' "${tmpl_file}" 2>/dev/null; then
    ok "runsc runtime is already configured in ${tmpl_file}."
    return
  fi

  log "Registering runsc runtime in ${tmpl_file}..."
  if ! sudo test -f "${tmpl_file}"; then
    printf '{{ template "base" . }}\n\n%s\n' "${plugin_block}" | sudo tee "${tmpl_file}" >/dev/null
  else
    printf '\n%s\n' "${plugin_block}" | sudo tee -a "${tmpl_file}" >/dev/null
  fi

  log "Restarting k3s to load containerd runsc configuration..."
  sudo systemctl restart k3s

  export KUBECONFIG="${KUBECONFIG_PATH}"
  until kubectl get nodes 2>/dev/null | grep -q ' Ready '; do
    sleep 2
  done

  if ! sudo grep -q 'runtimes\.runsc' "${CONTAINERD_DIR}/config.toml" 2>/dev/null; then
    err "runsc block did not appear in ${CONTAINERD_DIR}/config.toml after k3s restart."
    exit 1
  fi
  ok "k3s containerd configured with runsc (gVisor systrap, no KVM needed)."
}

# --- Step 5: Build & Import Distroless UBI-Micro Workload ---------------------
build_and_import_image() {
  if [[ ! -f "${SCRIPT_DIR}/distroless-demo/Dockerfile" ]]; then
    err "Missing ${SCRIPT_DIR}/distroless-demo/Dockerfile"
    exit 1
  fi

  log "Building hardened RHEL UBI 9 Micro workload (${IMAGE_TAG})..."
  podman build --tls-verify=false -t "${IMAGE_TAG}" "${SCRIPT_DIR}/distroless-demo"

  log "Importing ${IMAGE_TAG} into k3s containerd..."
  podman save "${IMAGE_TAG}" | sudo k3s ctr images import -
  ok "Image ${IMAGE_TAG} imported into k3s containerd."
}

# --- Step 6: Deploy Side-by-Side Pods & Services ------------------------------
deploy_workloads() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  if [[ ! -f "${MANIFEST_PATH}" ]]; then
    err "Missing ${MANIFEST_PATH}"
    exit 1
  fi

  log "Deploying RuntimeClass/gvisor, app-distroless-runc, app-distroless-gvisor, and peer Services..."
  kubectl delete pod app-distroless-runc app-distroless-gvisor --ignore-not-found
  kubectl apply -f "${MANIFEST_PATH}"

  log "Waiting for both pods to become Ready..."
  kubectl wait --for=condition=Ready pod/app-distroless-runc pod/app-distroless-gvisor --timeout=120s
  ok "Both comparison pods (runc and gVisor) are Running and Ready!"
}

# --- Step 7: Print Live Demo Cheat Sheet --------------------------------------
print_summary() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  local runc_ip gvisor_ip runc_pid gvisor_pid gofer_pid
  runc_ip="$(kubectl get pod app-distroless-runc -o jsonpath='{.status.podIP}' 2>/dev/null || echo 'N/A')"
  gvisor_ip="$(kubectl get pod app-distroless-gvisor -o jsonpath='{.status.podIP}' 2>/dev/null || echo 'N/A')"
  runc_pid="$(pgrep -x demo-app | head -n1 || echo 'N/A')"
  gvisor_pid="$(pgrep -f 'runsc-sandbox' | head -n1 || echo 'N/A')"
  gofer_pid="$(pgrep -f 'runsc-gofer' | head -n1 || echo 'N/A')"

  echo ""
  echo "========================================================================"
  echo "  GVISOR ISOLATION LAB READY! (No KVM Required)"
  echo "========================================================================"
  kubectl get pods,svc -o wide
  echo ""
  echo "Live Targets:"
  echo "  runc pod IP   : ${runc_ip}  (host demo-app PID=${runc_pid})"
  echo "  gvisor pod IP : ${gvisor_ip}  (runsc-sandbox PID=${gvisor_pid}, runsc-gofer PID=${gofer_pid})"
  echo ""
  echo "Quick Demo Commands:"
  echo "  1) Compare Startup Reports (Ubuntu host kernel vs gVisor user-space kernel):"
  echo "     kubectl logs app-distroless-runc"
  echo "     kubectl logs app-distroless-gvisor"
  echo ""
  echo "  2) Live Network Latency Micro-Benchmark:"
  echo "     curl -s http://${runc_ip}:8080/net-bench"
  echo "     curl -s http://${gvisor_ip}:8080/net-bench"
  echo ""
  echo "  3) Host eBPF Attack-Surface Probe (runc hits host bpf/io_uring/AF_PACKET; gVisor = 0 hits):"
  echo "     export RUNC_PID=\$(pgrep -x demo-app | head -n1)"
  echo "     export GVISOR_PID=\$(pgrep -f 'runsc-sandbox' | head -n1)"
  echo "     sudo bpftrace -e \"tracepoint:raw_syscalls:sys_enter /(pid == \$RUNC_PID || pid == \$GVISOR_PID) && (args.id == 321 || args.id == 425)/ { printf(\\\"HOST HIT pid=%-6d comm=%-15s id=%d\\\\n\\\", pid, comm, args.id); }\""
  echo "========================================================================"
}

# --- Cleanup functions --------------------------------------------------------
cleanup_workloads() {
  export KUBECONFIG="${KUBECONFIG_PATH}"

  if command -v kubectl >/dev/null 2>&1 && [[ -f "${KUBECONFIG_PATH}" ]]; then
    log "Deleting gVisor lab pods, services, and RuntimeClass..."
    if [[ -f "${MANIFEST_PATH}" ]]; then
      kubectl delete -f "${MANIFEST_PATH}" --ignore-not-found || true
    else
      kubectl delete pod app-distroless-runc app-distroless-gvisor --ignore-not-found || true
      kubectl delete svc svc-distroless-runc svc-distroless-gvisor --ignore-not-found || true
      kubectl delete runtimeclass gvisor --ignore-not-found || true
    fi
    kubectl delete pod priv-test-runc priv-test-gvisor --ignore-not-found || true
    ok "Kubernetes gVisor lab resources removed."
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

  for tmpl in "${CONTAINERD_DIR}/config-v3.toml.tmpl" "${CONTAINERD_DIR}/config.toml.tmpl"; do
    if sudo test -f "${tmpl}" && sudo grep -q 'gvisor-runsc-begin' "${tmpl}"; then
      log "Removing runsc block from ${tmpl}..."
      sudo sed -i '/# --- gvisor-runsc-begin ---/,/# --- gvisor-runsc-end ---/d' "${tmpl}"
    fi
  done

  if [[ -x /usr/local/bin/k3s-uninstall.sh ]]; then
    log "Uninstalling k3s..."
    sudo /usr/local/bin/k3s-uninstall.sh
    ok "k3s uninstalled."
  else
    warn "/usr/local/bin/k3s-uninstall.sh not found; k3s may already be uninstalled."
  fi

  if sudo test -f "${REGISTRIES_FILE}"; then
    log "Removing ${REGISTRIES_FILE}..."
    sudo rm -f "${REGISTRIES_FILE}"
    ok "Removed ${REGISTRIES_FILE}."
  fi

  if [[ -f "${KUBECONFIG_PATH}" ]]; then
    log "Removing ${KUBECONFIG_PATH}..."
    rm -f "${KUBECONFIG_PATH}"
    ok "Removed kubeconfig."
  fi

  echo ""
  ok "Full gVisor lab teardown complete."
  warn "System packages (runsc, podman, bpftrace, jq, git, curl) were kept. To remove them:"
  echo "  sudo apt-get remove -y runsc podman bpftrace && sudo apt-get autoremove -y"
}

# --- Main ---------------------------------------------------------------------
if [[ "$CLEANUP_ALL" == "true" ]]; then
  cleanup_all
  exit 0
fi

if [[ "$CLEANUP" == "true" ]]; then
  cleanup_workloads
  ok "gVisor lab workloads cleaned up (k3s and runsc remain installed). Run ./bootstrap-gvisor.sh --redeploy-only to redeploy."
  exit 0
fi

if [[ "$REDEPLOY_ONLY" == "false" ]]; then
  install_packages
  install_gvisor
  configure_k3s_registries
  install_k3s
  configure_k3s_runsc
fi

if [[ "$SKIP_DEPLOY" == "false" ]]; then
  build_and_import_image
  deploy_workloads
  print_summary
else
  ok "Prerequisites installed (--skip-deploy set). Run ./bootstrap-gvisor.sh --redeploy-only when ready to deploy pods."
fi
