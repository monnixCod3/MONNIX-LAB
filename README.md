# MONNIX LAB v9.0.0
Security terminal in the browser. Python backend (stdlib only, no Go required) + web UI for Termux/Linux.

## Install (Termux, Linux, macOS)
```sh
chmod +x install.sh start.sh
./install.sh              # base lab: nmap, python tools (sqlmap, arjun), SecLists, folders
./install.sh --go-tools   # optional: also installs Go + subfinder httpx dnsx katana nuclei ffuf waybackurls anew gau (slow)
source ~/.bashrc && monnix-lab   # or: ./start.sh
```
`install.sh` auto-detects Termux (`pkg`), Debian/Ubuntu/Kali (`apt`), Fedora (`dnf`), Arch (`pacman`), Alpine (`apk`), openSUSE (`zypper`) and macOS (`brew`). On non-Termux systems it uses `sudo` when not root and installs Python tools into a private virtualenv (`~/.monnix-lab/venv`).

Open http://127.0.0.1:3000. The admin password is printed once on first run.

Upload to GitHub from Termux: see [GITHUB.md](GITHUB.md).

## Options
`--port 3000` `--host 127.0.0.1` `--shell` (enables `!command`; localhost only)

## Terminal commands
- `tcp [all|listen|est|stats]` TCP socket table (falls back to a loopback probe where Android blocks /proc/net/tcp)
- `tcping <host> <port> [count]` TCP connect latency
- `nmap <preset> <target> [-p ports] [-T 0-5] [--rate N] [--no-ping] [--script a,b]`
  Presets: `ping lan quick top full web svc os aggr vuln udp smart` (see `nmap presets`)
- `os <target>` OS detection: `nmap -O` with root, otherwise ICMP TTL + banners + SMB OS info
- `smart` = fast all-port discovery, then `-sV -sC` on open ports only
- `tools` lists recon tools; run them in the terminal: `subfinder httpx dnsx katana nuclei ffuf waybackurls gau sqlmap arjun`, plus `whois`
- Everything long-running is a background job with live output: `jobs`, `job <id>`, `kill <id>`, Ctrl+C
- `scope`, `scope add <target>` authorized scope (`~/lab/scope.txt`); private/loopback is always allowed, public targets must be listed
- `headers <url>` `tls <host[:port]>` `dns <domain>` `audit` `status ip memory disk whoami`

Non-root Termux has no raw sockets: scans use TCP connect; `-O` and UDP need root.
Recon tools are rate-limited, scope-checked and use conservative defaults (nuclei excludes dos/fuzz/intrusive; sqlmap level 1 / risk 1).
Use only on systems you own or are authorized to test.
