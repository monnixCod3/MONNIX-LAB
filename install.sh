#!/usr/bin/env bash
# MONNIX LAB v9 - Security Lab Setup (portable: Termux, Debian/Ubuntu/Kali, Fedora, Arch, Alpine, macOS)
# Use only against targets you own or are explicitly authorized to test
# (bug bounty program scope or your own machines).
#
# Usage:  ./install.sh              base lab (Python + nmap + recon tools)
#         ./install.sh --go-tools   also install Go and the ProjectDiscovery/ffuf toolchain (slow)
#         ./install.sh --help

set -u
WITH_GO=0
case "${1:-}" in
  --go-tools) WITH_GO=1 ;;
  -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  "") ;;
  *) echo "Unknown option: $1 (try --help)"; exit 1 ;;
esac

# Resolve the real script directory, following symlinks
SRC="$0"
while [ -h "$SRC" ]; do
  D="$(cd -P "$(dirname "$SRC")" && pwd)"; SRC="$(readlink "$SRC")"
  case "$SRC" in /*) ;; *) SRC="$D/$SRC" ;; esac
done
HERE="$(cd -P "$(dirname "$SRC")" && pwd)"
HOME="${HOME:-$(cd ~ && pwd)}"

# ---------- detect environment ----------
OS="$(uname -s)"
PM=""; SUDO=""; IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux/files/usr ] || case "${PREFIX:-}" in *com.termux*) true;; *) false;; esac; then
  IS_TERMUX=1; PM="pkg"
elif [ "$OS" = "Darwin" ]; then
  PM="brew"
elif command -v apt-get >/dev/null 2>&1; then PM="apt"
elif command -v dnf     >/dev/null 2>&1; then PM="dnf"
elif command -v pacman  >/dev/null 2>&1; then PM="pacman"
elif command -v apk     >/dev/null 2>&1; then PM="apk"
elif command -v zypper  >/dev/null 2>&1; then PM="zypper"
fi
if [ "$IS_TERMUX" = 0 ] && [ "$PM" != "brew" ] && [ "$(id -u)" != 0 ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"
  else echo "Not root and sudo not found. Re-run as root or install sudo."; exit 1; fi
fi
echo "Detected: OS=$OS  package-manager=${PM:-none}  termux=$IS_TERMUX"
[ -z "$PM" ] && { echo "No supported package manager found. Install python3, nmap, git, curl manually, then run: python3 server.py"; exit 1; }

# Per-manager package lists (names differ between distros; missing ones are skipped, not fatal)
pm_update() {
  case "$PM" in
    pkg)    pkg update -y && pkg upgrade -y ;;
    apt)    $SUDO apt-get update -y ;;
    dnf)    $SUDO dnf -y makecache ;;
    pacman) $SUDO pacman -Sy --noconfirm ;;
    apk)    $SUDO apk update ;;
    zypper) $SUDO zypper --non-interactive refresh ;;
    brew)   brew update ;;
  esac
}
pm_install_one() {
  case "$PM" in
    pkg)    pkg install -y "$@" ;;
    apt)    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf)    $SUDO dnf install -y "$@" ;;
    pacman) $SUDO pacman -S --noconfirm --needed "$@" ;;
    apk)    $SUDO apk add "$@" ;;
    zypper) $SUDO zypper --non-interactive install "$@" ;;
    brew)   brew install "$@" ;;
  esac
}
# Install packages one at a time so one unavailable package does not abort the rest
pm_install() { for p in "$@"; do pm_install_one "$p" >/dev/null 2>&1 && echo "  ok   $p" || echo "  skip $p (not available here)"; done; }

case "$PM" in
  pkg)    BASE="git python nodejs nmap curl wget openssh jq dnsutils whois ruby php mariadb proot-distro termux-api net-tools iproute2 traceroute"; GO_PKG="golang" ;;
  apt)    BASE="git python3 python3-pip python3-venv nodejs nmap curl wget openssh-client jq dnsutils whois net-tools iproute2 traceroute ca-certificates"; GO_PKG="golang-go" ;;
  dnf)    BASE="git python3 python3-pip nodejs nmap curl wget openssh-clients jq bind-utils whois net-tools iproute traceroute"; GO_PKG="golang" ;;
  pacman) BASE="git python python-pip nodejs nmap curl wget openssh jq bind whois net-tools iproute2 traceroute"; GO_PKG="go" ;;
  apk)    BASE="git python3 py3-pip nodejs nmap curl wget openssh-client jq bind-tools whois net-tools iproute2 traceroute bash ca-certificates"; GO_PKG="go" ;;
  zypper) BASE="git python3 python3-pip nodejs nmap curl wget openssh jq bind-utils whois net-tools iproute2 traceroute"; GO_PKG="go" ;;
  brew)   BASE="git python nodejs nmap curl wget jq bind whois"; GO_PKG="go" ;;
esac

echo "[1/6] Updating package index"
pm_update || echo "  (update failed; continuing)"
[ "$IS_TERMUX" = 1 ] && { pkg upgrade -y || true; }

echo "[2/6] Installing base packages"
pm_install $BASE
[ "$WITH_GO" = 1 ] && pm_install $GO_PKG
[ "$IS_TERMUX" = 1 ] && command -v termux-setup-storage >/dev/null 2>&1 && termux-setup-storage

command -v python3 >/dev/null 2>&1 || { echo "python3 is required but was not installed. Aborting."; exit 1; }

# Pick the shell rc file to update
case "$(basename "${SHELL:-bash}")" in
  zsh) RC="$HOME/.zshrc" ;;
  *)   RC="$HOME/.bashrc" ;;
esac
touch "$RC" 2>/dev/null || true
add_rc() { grep -qF "$1" "$RC" 2>/dev/null || echo "$1" >> "$RC"; }

if [ "$WITH_GO" = 1 ]; then
  echo "[3/6] Configuring Go PATH"
  mkdir -p "$HOME/go/bin"
  add_rc 'export GOPATH=$HOME/go'
  add_rc 'export PATH=$PATH:$HOME/go/bin'
  export GOPATH="$HOME/go"; export PATH="$PATH:$HOME/go/bin"

  if command -v go >/dev/null 2>&1; then
    echo "[4/6] Installing Go tools (slow - keep the device powered)"
    for t in \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
      github.com/projectdiscovery/httpx/cmd/httpx@latest \
      github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
      github.com/projectdiscovery/katana/cmd/katana@latest \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
      github.com/ffuf/ffuf/v2@latest \
      github.com/tomnomnom/waybackurls@latest \
      github.com/tomnomnom/anew@latest \
      github.com/lc/gau/v2/cmd/gau@latest; do
      go install "$t" || echo "  failed: $t"
    done
  else
    echo "[4/6] Go is not available on this system; skipping Go tools"
  fi
else
  echo "[3/6] Skipping Go PATH (Go not required)"
  echo "[4/6] Skipping Go tools (run with --go-tools to install them)"
fi

mkdir -p "$HOME/bin"
export PATH="$HOME/bin:$PATH"

echo "[5/6] Installing Python tools"
PYTOOLS="sqlmap arjun requests beautifulsoup4"
if [ "$IS_TERMUX" = 1 ]; then
  pip install --upgrade pip || true
  pip install $PYTOOLS
  pip install mitmproxy || echo "  mitmproxy install failed (safe to skip)"
else
  # Modern distros block system-wide pip (PEP 668), so use a private virtualenv
  VENV="$HOME/.monnix-lab/venv"
  mkdir -p "$HOME/.monnix-lab"
  if [ ! -x "$VENV/bin/python" ]; then python3 -m venv "$VENV" || echo "  venv creation failed (install python3-venv)"; fi
  if [ -x "$VENV/bin/pip" ]; then
    "$VENV/bin/pip" install --upgrade pip || true
    "$VENV/bin/pip" install $PYTOOLS
    "$VENV/bin/pip" install mitmproxy || echo "  mitmproxy install failed (safe to skip)"
    for b in sqlmap arjun mitmproxy mitmdump mitmweb; do
      [ -x "$VENV/bin/$b" ] && ln -sf "$VENV/bin/$b" "$HOME/bin/$b"
    done
  fi
fi

echo "[6/6] Wordlists, lab folders, launcher"
command -v nuclei >/dev/null 2>&1 && { nuclei -update-templates || true; }
mkdir -p "$HOME/wordlists"
if [ ! -d "$HOME/wordlists/SecLists" ]; then
  git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$HOME/wordlists/SecLists" || true
fi

mkdir -p "$HOME/lab/targets" "$HOME/lab/recon" "$HOME/lab/notes"
if [ ! -f "$HOME/lab/scope.txt" ]; then
  cat > "$HOME/lab/scope.txt" <<'SCOPE'
# Authorized scope for MONNIX LAB nmap commands (one entry per line).
# Private/loopback addresses are always allowed. Public targets must be listed here.
# Examples:
#   example.com
#   *.example.com
#   203.0.113.0/24
SCOPE
fi

# Launcher (uses /usr/bin/env so it works in Termux and on normal Linux/macOS)
printf '#!/usr/bin/env bash\nexec python3 "%s/server.py" "$@"\n' "$HERE" > "$HOME/bin/monnix-lab"
chmod 755 "$HOME/bin/monnix-lab"
chmod +x "$HERE/start.sh" 2>/dev/null || true
add_rc 'export PATH="$HOME/bin:$PATH"'

echo ""
echo "Done! Run: source $RC && monnix-lab     (or: $HERE/start.sh)"
echo "Then open http://127.0.0.1:3000 (the admin password is printed once on first run)."
echo "Verify tools: nmap --version && sqlmap --version   (or type 'tools' in the web terminal)"
