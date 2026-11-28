#!/usr/bin/env python3
"""MONNIX LAB v9 - security terminal in the browser. Python stdlib only (no Go, no pip deps).
Use only on systems you own or are authorized to test."""
import argparse, base64, fnmatch, hashlib, hmac, ipaddress, json, mimetypes, os, platform, re, secrets
import shutil, socket, ssl, subprocess, sys, tempfile, threading, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "9.0.0"
ROOT = os.path.dirname(os.path.abspath(__file__)); WEB = os.path.join(ROOT, "web")
HOME = os.path.expanduser("~"); CFG = os.path.join(HOME, ".monnix-lab")
SCOPE_FILE = os.path.join(HOME, "lab", "scope.txt")
STARTED = time.time(); LOCK = threading.RLock()
SESSIONS, FAILS, JOBS, AUTH = {}, {}, {}, {}
OPT = argparse.Namespace(host="127.0.0.1", port=3000, shell=False)
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
for _d in (os.path.join(HOME, "go", "bin"), os.path.join(HOME, "bin")):   # find tools even if ~/.bashrc was not sourced
    if os.path.isdir(_d) and _d not in os.environ.get("PATH", "").split(":"): os.environ["PATH"] = os.environ.get("PATH", "") + ":" + _d

HELP = """MONNIX LAB v9 terminal

Diagnostics : status  ip  memory  disk  whoami  clear
Network     : tcp [all|listen|est|stats]       TCP socket table of this device
              tcping <host> <port> [count]     TCP connect latency
Nmap        : nmap <preset> <target> [options] run `nmap presets` for the list
              os <target>                      OS detection (alias of: nmap os)
              scan <target> [ports]            quick top-1000 scan (alias)
Recon tools : tools                            list installed tools (subfinder httpx dnsx katana nuclei ffuf
                                               waybackurls gau sqlmap arjun) - run `tools` for usage
              whois <domain>
Jobs        : jobs | job <id> | kill <id>      background scans stream live output (Ctrl+C stops the running job)
Scope       : scope                            show authorized scope
              scope add <domain|ip|cidr>       add a target you are authorized to test
Web checks  : headers <url>  tls <host[:port]>  dns <domain>  audit
Shell       : !<command>                       only with --shell (localhost only)

Private/loopback targets are always allowed. Public targets must be in scope.
Use only on systems you own or are authorized to test."""

PRESETS = {
    "ping":  (["-sn"], "host discovery only, no port scan"),
    "lan":   (["-sn", "--min-hostgroup", "64", "--min-parallelism", "64"], "fast ping sweep of a subnet, e.g. 192.168.1.0/24"),
    "quick": (["-F", "--open", "--max-retries", "1"], "top 100 ports (fastest)"),
    "top":   (["--top-ports", "1000", "--open", "--min-parallelism", "32"], "top 1000 TCP ports"),
    "full":  (["-p-", "--open", "--min-rate", "1500", "--max-retries", "1", "--min-parallelism", "64", "--max-rtt-timeout", "800ms"], "all 65535 TCP ports, rate-boosted"),
    "web":   (["-p", "80,443,3000,5000,8000,8080,8443,8888", "--open", "-sV", "--version-light", "--script", "http-title,http-server-header,ssl-cert"], "common web ports: title, server header, TLS cert"),
    "svc":   (["-sV", "--version-light", "--open"], "service/version detection"),
    "os":    (["-sV", "--version-light", "--open", "--script", "banner,smb-os-discovery"], "OS detection (-O with root; else TTL + banners + SMB OS info)"),
    "aggr":  (["-sV", "-sC", "--open"], "versions + default scripts (+ -O with root)"),
    "vuln":  (["-sV", "--script", "vuln and safe"], "safe vulnerability-check scripts only"),
    "udp":   (["-sU", "--top-ports", "50", "--max-retries", "1", "--open"], "top 50 UDP ports (root only)"),
    "smart": ([], "2-phase: fast all-port discovery, then -sV -sC [-O] on open ports only (best speed/detail)"),
}
SAFE_SCRIPTS = {"default", "safe", "discovery", "version", "banner", "http-title", "http-headers", "http-methods",
                "http-server-header", "ssl-cert", "ssl-enum-ciphers", "smb-os-discovery", "dns-nsid"}
PRESET_HELP = ("Nmap presets (all use -n, -T4, --max-retries 2, --host-timeout 20m, live progress; Ctrl+C stops a scan):\n" +
    "\n".join(f"  {k:<6} {v[1]}" for k, v in PRESETS.items()) +
    "\n\nOptions: -p <ports|->  -T <0-5>  --rate <10-10000>  --no-ping  --script <" + "|".join(sorted(SAFE_SCRIPTS)) +
    "[,...]>\nExamples:\n  nmap smart 192.168.1.10\n  nmap os 192.168.1.10\n  nmap lan 192.168.1.0/24\n  nmap web example.com\n  nmap quick example.com -T 5\n  nmap svc 10.0.0.5 -p 22,80,443"
    "\nNon-root Termux cannot use raw sockets: scans use TCP connect (-sT); -O and -sU need root.")
RISKY = {21: "FTP is cleartext", 23: "Telnet is cleartext", 139: "SMB/NetBIOS exposed", 445: "SMB exposed",
         3306: "MySQL exposed", 3389: "RDP exposed", 5432: "PostgreSQL exposed", 5555: "ADB remote debugging",
         5900: "VNC exposed", 6379: "Redis (often no auth)", 27017: "MongoDB (often no auth)"}


def log(msg):
    line = time.strftime("%F %T ") + msg
    print(line, file=sys.stderr, flush=True)
    try:
        with open(os.path.join(CFG, "audit.log"), "a") as f: f.write(line + "\n")
    except OSError: pass

def b64e(b): return base64.b64encode(b).decode().rstrip("=")
def b64d(s): return base64.b64decode(s + "=" * (-len(s) % 4))
def derive(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 120000, 32)

def load_auth():
    os.makedirs(CFG, mode=0o700, exist_ok=True)
    f = os.path.join(CFG, "auth.json")
    try:
        d = json.load(open(f)); AUTH["salt"], AUTH["hash"] = b64d(d["salt"]), b64d(d["hash"])
        if AUTH["hash"]: return
    except Exception: pass
    pw, salt = secrets.token_urlsafe(15), secrets.token_bytes(16)
    AUTH["salt"], AUTH["hash"] = salt, derive(pw, salt)
    with os.fdopen(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump({"salt": b64e(salt), "hash": b64e(AUTH["hash"])}, fh)
    log(f"FIRST-RUN ADMIN PASSWORD: {pw}  (save it now; only a salted hash is stored)")

def is_loop(h): return h == "localhost" or (h.replace(".", "").isdigit() and h.startswith("127.")) or h == "::1"

def sh(argv, timeout=10):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr)[:65536]
    except Exception as e: return f"{argv[0]}: {e}"

def local_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); ips.add(s.getsockname()[0]); s.close()
    except OSError: pass
    if shutil.which("ip"): ips.update(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", sh(["ip", "-4", "-o", "addr"])))
    ips.discard("127.0.0.1")
    return sorted(ips)

def meminfo():
    try:
        m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
        rss = next(int(l.split()[1]) for l in open("/proc/self/status") if l.startswith("VmRSS"))
        return m.get("MemTotal", 0) // 1024, m.get("MemAvailable", 0) // 1024, rss // 1024
    except Exception: return 0, 0, 0

def nmap_version():
    if not shutil.which("nmap"): return None
    m = re.search(r"version ([\d.]+)", sh(["nmap", "--version"], 5)); return m.group(1) if m else "installed"

def status():
    tot, avail, rss = meminfo()
    return {"name": "MONNIX LAB", "version": VERSION, "os": platform.system().lower(), "arch": platform.machine(),
            "python": "Python " + platform.python_version(), "rss_mb": rss, "mem_total_mb": tot, "mem_avail_mb": avail,
            "threads": threading.active_count(), "uptime_seconds": int(time.time() - STARTED), "lan_ips": local_ips(),
            "port": OPT.port, "bind": OPT.host, "shell_enabled": OPT.shell, "nmap": nmap_version(), "root": IS_ROOT,
            "developer": "Tar2k4"}

# ---------------- TCP view ----------------
TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
              "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}

def hexaddr(h):
    a, p = h.split(":"); raw = bytes.fromhex(a)
    ip = socket.inet_ntoa(raw[::-1]) if len(raw) == 4 else socket.inet_ntop(
        socket.AF_INET6, b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    return f"{ip}:{int(p, 16)}"

def tcp_rows():
    rows = []
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for line in open(f).read().splitlines()[1:]:
                p = line.split(); rows.append((TCP_STATES.get(p[3], p[3]), hexaddr(p[1]), hexaddr(p[2])))
        except (OSError, ValueError, IndexError): pass
    if rows: return rows
    if shutil.which("ss"):
        for l in sh(["ss", "-tan"]).splitlines():
            p = l.split()
            if len(p) >= 5 and p[0] != "State": rows.append(("ESTABLISHED" if p[0] == "ESTAB" else p[0], p[3], p[4]))
    elif shutil.which("netstat"):
        for l in sh(["netstat", "-tan"]).splitlines():
            p = l.split()
            if len(p) >= 6 and p[0].startswith("tcp"): rows.append((p[5], p[3], p[4]))
    return rows

def svc_name(port):
    try: return socket.getservbyport(int(port), "tcp")
    except (OSError, ValueError, OverflowError): return "-"

def tcp_cmd(mode):
    mode = (mode or "all").lower()
    if mode not in ("all", "listen", "est", "stats"): return "Usage: tcp [all|listen|est|stats]"
    rows = tcp_rows(); b = []
    if not rows:
        b.append("[WARN] Kernel TCP table is blocked (Android 10+ hides /proc/net/tcp, ss and netstat from apps without root).")
        b.append("       Falling back to a loopback connect-probe of ports 1-1024 + common high ports:")
        ports = probe("127.0.0.1", list(range(1, 1025)) + [3000, 3306, 5432, 5555, 5900, 6379, 8000, 8080, 8443, 27017], 0.3)
        b += [f"LISTEN  127.0.0.1:{p:<6} {svc_name(p)}" for p in ports] or ["(no open local ports found)"]
        return "\n".join(b)
    counts = {}
    for s, _, _ in rows: counts[s] = counts.get(s, 0) + 1
    b.append("TCP states: " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if mode == "stats": return "\n".join(b)
    for title, st in (("LISTENING", "LISTEN"), ("CONNECTIONS", None)):
        if (title == "LISTENING" and mode == "est") or (title == "CONNECTIONS" and mode == "listen"): continue
        sel = [r for r in rows if (r[0] == "LISTEN") == (st == "LISTEN")]
        b.append(f"\n{title} ({len(sel)})\n{'STATE':<13}{'LOCAL':<28}{'REMOTE':<28}SERVICE")
        for s, l, r in sel[:150]: b.append(f"{s:<13}{l:<28}{r:<28}{svc_name(l.rsplit(':', 1)[1])}")
        if len(sel) > 150: b.append(f"... {len(sel) - 150} more")
    return "\n".join(b)

def tcping(host, port, n):
    try: port = int(port); n = max(1, min(int(n), 20)); ip = socket.gethostbyname(host)
    except (ValueError, OSError) as e: return f"Error: {e}"
    b, t = [f"TCP ping {host} ({ip}) port {port}"], []
    for i in range(n):
        t0 = time.time()
        try:
            socket.create_connection((ip, port), 3).close(); ms = (time.time() - t0) * 1000; t.append(ms)
            b.append(f"seq={i + 1} open  time={ms:.1f} ms")
        except OSError as e: b.append(f"seq={i + 1} {e.strerror or 'failed'}")
        time.sleep(0.2)
    if t: b.append(f"min/avg/max = {min(t):.1f}/{sum(t) / len(t):.1f}/{max(t):.1f} ms, {len(t)}/{n} succeeded")
    return "\n".join(b)

def probe(ip, ports, to=0.5):
    def one(p):
        try: socket.create_connection((ip, p), to).close(); return p
        except OSError: return None
    with ThreadPoolExecutor(128) as ex: return sorted(p for p in ex.map(one, ports) if p)

# ---------------- scope ----------------
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")

def load_scope():
    try: return [x for x in (l.split("#")[0].strip().lower() for l in open(SCOPE_FILE)) if x]
    except OSError: return []

def check_target(t):
    """Private/loopback targets are always allowed; public ones must be listed in scope.txt."""
    scope = load_scope()
    try:
        net = ipaddress.ip_network(t, strict=False)
        if net.version == 4 and net.num_addresses > 256: return False, "max /24 (256 addresses) per scan"
        if net.network_address.is_private and net.broadcast_address.is_private: return True, ""
        for s in scope:
            try:
                if net.subnet_of(ipaddress.ip_network(s, strict=False)): return True, ""
            except (ValueError, TypeError): pass
        return False, f"{t} is public and not in scope. Add it with: scope add {t}"
    except ValueError: pass
    if not HOST_RE.match(t): return False, "invalid target"
    h = t.lower()
    for s in scope:
        if re.fullmatch(r"[\d.:/]+", s): continue
        if h == s or fnmatch.fnmatch(h, s) or (s.startswith("*.") and h == s[2:]): return True, ""
    try: ips = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(h, None)}
    except OSError: return False, f"cannot resolve {t}"
    if all(i.is_private for i in ips): return True, ""
    return False, f"{t} is not in scope. Add it with: scope add {t}"

def scope_cmd(a):
    if a and a[0] == "add":
        if len(a) != 2 or not re.fullmatch(r"[\w.*:/-]{1,253}", a[1]): return "Usage: scope add <domain|*.domain|ip|cidr>"
        os.makedirs(os.path.dirname(SCOPE_FILE), exist_ok=True)
        with open(SCOPE_FILE, "a") as f: f.write(a[1].lower() + "\n")
        log(f"scope add {a[1]}"); return f"Added {a[1]} to scope. Only add targets you are authorized to test."
    s = load_scope()
    return f"Scope file: {SCOPE_FILE}\n" + ("\n".join(s) if s else "(empty - only private/loopback targets allowed)")

# ---------------- jobs / nmap ----------------
class Job:
    def __init__(self, cmd):
        self.id, self.cmd, self.buf, self.done, self.proc, self.killed, self.t0 = secrets.token_hex(3), cmd, [], False, None, False, time.time()
        self.base = 0                                   # number of lines already dropped from the front of buf
    def write(self, s):
        with LOCK:
            self.buf.append(s)
            if len(self.buf) > 5000: drop = len(self.buf) - 5000; del self.buf[:drop]; self.base += drop

def run_proc(job, argv, stdin=None, limit=1800):
    job.write("$ " + " ".join(argv))
    try:
        job.proc = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        wd = threading.Timer(limit, lambda: job.proc.poll() is None and (job.write(f"[timeout after {limit}s]"), job.proc.terminate()))
        wd.daemon = True; wd.start()
        if stdin is not None:
            try: job.proc.stdin.write(stdin + "\n"); job.proc.stdin.close()
            except OSError: pass
        for line in job.proc.stdout: job.write(line.rstrip("\n"))
        job.proc.wait(); wd.cancel()
    except OSError as e: job.write(f"error: {e}")

def start_job(cmd, fn):
    job = Job(cmd)
    with LOCK:
        JOBS[job.id] = job
        for k in sorted(JOBS, key=lambda k: JOBS[k].t0)[:-20]: JOBS.pop(k, None)
    def run():
        try: fn(job)
        except Exception as e: job.write(f"error: {e}")
        job.write(f"[{'killed' if job.killed else 'done'} in {time.time() - job.t0:.1f}s]"); job.done = True
    threading.Thread(target=run, daemon=True).start()
    return job.id

def parse_opts(rest):
    o, i = {"T": "4", "ports": None, "rate": None, "Pn": False, "script": None}, 0
    while i < len(rest):
        a, v = rest[i], (rest[i + 1] if i + 1 < len(rest) else "")
        if a == "-p-": o["ports"] = "-"; i += 1
        elif a in ("-p", "--ports"):
            if v != "-" and not re.fullmatch(r"\d{1,5}([,-]\d{1,5})*", v): return o, "bad port spec"
            o["ports"] = v; i += 2
        elif a in ("-T", "--timing"):
            if v not in list("012345"): return o, "timing must be 0-5"
            o["T"] = v; i += 2
        elif a == "--rate":
            if not v.isdigit() or not 10 <= int(v) <= 10000: return o, "rate must be 10-10000 packets/s"
            o["rate"] = v; i += 2
        elif a in ("--no-ping", "-Pn"): o["Pn"] = True; i += 1
        elif a == "--script":
            if not v or not all(x in SAFE_SCRIPTS for x in v.split(",")): return o, "script not allowed. Allowed: " + ", ".join(sorted(SAFE_SCRIPTS))
            o["script"] = v; i += 2
        else: return o, f"unknown option {a!r} (see: nmap presets)"
    return o, None

def tune(o):
    a = []
    if o["ports"]: a += ["-p", o["ports"]]
    if o["rate"]: a += ["--min-rate", o["rate"]]
    if o["Pn"]: a.append("-Pn")
    if o["script"]: a += ["--script", o["script"]]
    return a

def ttl_guess(job, target):
    if shutil.which("ping") and "/" not in target:
        m = re.search(r"ttl[=:](\d+)", sh(["ping", "-c", "1", "-W", "2", target], 6), re.I)
        if m:
            t = int(m.group(1))
            g = "Linux/Android/macOS/BSD (initial TTL 64)" if t <= 64 else "Windows (initial TTL 128)" if t <= 128 else "network device/Solaris (initial TTL 255)"
            job.write(f"[INFO] ICMP TTL={t} -> likely {g}")
    if not IS_ROOT: job.write("[INFO] nmap -O needs root. Using TTL + service banners ('Service Info: OS:') instead.")

def smart(job, target, o):
    fd, tmp = tempfile.mkstemp(suffix=".gnmap"); os.close(fd)
    job.write("== Phase 1/2: fast discovery of open TCP ports ==")
    a = ["nmap", "-n", "-T" + o["T"], "-p-", "--open", "--min-rate", o["rate"] or "1500", "--max-retries", "1",
         "--stats-every", "10s", "-oG", tmp]
    if "/" not in target or o["Pn"]: a.append("-Pn")
    run_proc(job, a + [target])
    txt = open(tmp).read(); os.unlink(tmp)
    ports = sorted({int(p) for p in re.findall(r"(\d+)/open/tcp", txt)})
    hosts = sorted({m.group(1) for m in re.finditer(r"Host: (\S+).*Ports:", txt)})
    if job.killed or not ports: job.write("No open TCP ports found." if not job.killed else ""); return
    job.write(f"== Phase 2/2: detection on {len(ports)} open port(s): {','.join(map(str, ports))} ==")
    b = ["nmap", "-n", "-Pn", "-T" + o["T"], "-sV", "-sC", "--stats-every", "10s", "-p", ",".join(map(str, ports))]
    if IS_ROOT: b += ["-O", "--osscan-guess"]
    else: job.write("[INFO] Not root: OS detection uses service banners only.")
    run_proc(job, b + hosts)

def nmap_cmd(args):
    if not shutil.which("nmap"): return "nmap is not installed. Run: ./install.sh (or install nmap with your package manager)", None
    if not args or args[0] in ("presets", "help"): return PRESET_HELP, None
    if args[0].lower() not in PRESETS: args = ["top"] + args          # legacy: scan <host> [ports]
    preset = args[0].lower()
    if len(args) < 2: return "Usage: nmap <preset> <target> [options]   (see: nmap presets)", None
    target, rest = args[1], args[2:]
    if rest and not rest[0].startswith("-"): rest = ["-p", rest[0]] + rest[1:]
    ok, why = check_target(target)
    if not ok: return "Refused: " + why, None
    o, err = parse_opts(rest)
    if err: return "Error: " + err, None
    if preset == "udp" and not IS_ROOT: return "UDP scan needs raw sockets (root). Not available in non-root Termux.", None
    log(f"nmap {preset} {target} {rest}")
    def work(job):
        if preset == "smart": return smart(job, target, o)
        a = ["nmap", "-n", "-T" + o["T"], "--max-retries", "2", "--host-timeout", "20m", "--stats-every", "10s"] + PRESETS[preset][0]
        if preset in ("os", "aggr") and IS_ROOT: a += ["-O", "--osscan-guess"]
        if preset == "os": ttl_guess(job, target)
        run_proc(job, a + tune(o) + [target])
    return "", start_job(" ".join(["nmap"] + args), work)

def jobs_cmd(c, a):
    with LOCK:
        if c == "jobs":
            return "\n".join(f"{j.id}  {'done' if j.done else 'running':<8} {int(time.time() - j.t0):>5}s  {j.cmd}"
                             for j in JOBS.values()) or "No jobs."
        j = JOBS.get(a[0]) if a else None
    if not j: return f"Usage: {c} <job-id>   (see: jobs)"
    if c == "kill":
        j.killed = True
        if j.proc and j.proc.poll() is None: j.proc.terminate()
        return f"Killing job {j.id}"
    return "", j.id

# ---------------- recon tools (optional binaries, run as scoped background jobs) ----------------
WORDS = os.path.join(HOME, "wordlists", "SecLists")
WORDLIST = os.path.join(WORDS, "Discovery", "Web-Content", "common.txt")
TOOLS = {
    "subfinder":   ("subfinder <domain>", "passive subdomain discovery"),
    "dnsx":        ("dnsx <domain>", "DNS records: A AAAA CNAME MX NS TXT"),
    "httpx":       ("httpx <host|url>", "HTTP probe: status, title, tech, server, IP"),
    "katana":      ("katana <url> [depth 1-3]", "web crawler (rate-limited)"),
    "nuclei":      ("nuclei <host|url> [severity,...]", "template scanner; dos/fuzz/intrusive excluded, rate-limited"),
    "ffuf":        ("ffuf <url> [wordlist-under-~/wordlists]", "directory discovery, 50 req/s (SecLists common.txt)"),
    "waybackurls": ("waybackurls <domain>", "archived URLs from the Wayback Machine"),
    "gau":         ("gau <domain>", "known URLs from web archives"),
    "sqlmap":      ("sqlmap <url-with-param>", "SQL injection test, level 1 / risk 1 / batch"),
    "arjun":       ("arjun <url>", "hidden HTTP parameter discovery"),
}
SEVERITIES = {"info", "low", "medium", "high", "critical"}

def tool_ok(name):
    p = shutil.which(name)
    if not p: return False
    if name == "httpx":      # the Python 'httpx' CLI uses the same command name as ProjectDiscovery httpx
        v = sh([p, "-version"], 8).lower(); return "projectdiscovery" in v or "current version" in v
    return True

def tools_cmd():
    b = ["Recon tools run as background jobs and only against private targets or targets in scope.",
         "Install the Go-based ones with: ./install.sh --go-tools   (sqlmap/arjun come from pip)", ""]
    for n, (u, d) in TOOLS.items(): b.append(f"[{'PASS' if tool_ok(n) else 'WARN'}] {u:<40} {d}" + ("" if tool_ok(n) else "  (not installed)"))
    b.append("\n[INFO] whois <domain> is also available. Wordlists: " + (WORDS if os.path.isdir(WORDS) else "missing (git clone SecLists, see installer)"))
    return "\n".join(b)

def tool_cmd(name, a):
    if not a: return "Usage: " + TOOLS[name][0], None
    t = a[0]
    if not re.fullmatch(r"[A-Za-z0-9][\w.:/?=&%~+#@\[\]-]{0,1000}", t): return "Error: invalid target", None
    if not tool_ok(name): return f"{name} is not installed. " + (f"Run: pip install {name}" if name in ("sqlmap", "arjun") else "Run: ./install.sh --go-tools"), None
    host = urlparse(t if "://" in t else "//" + t).hostname
    if not host: return "Error: cannot parse host from target", None
    ok, why = check_target(host)
    if not ok: return "Refused: " + why, None
    url, stdin = (t if "://" in t else "https://" + t), None
    if name == "subfinder": argv = ["subfinder", "-silent", "-d", host]
    elif name == "dnsx": argv, stdin = ["dnsx", "-silent", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp"], host
    elif name == "httpx": argv = ["httpx", "-u", t, "-silent", "-status-code", "-title", "-tech-detect", "-web-server", "-ip", "-follow-redirects", "-no-color"]
    elif name == "katana":
        depth = a[1] if len(a) > 1 and a[1] in ("1", "2", "3") else "2"
        argv = ["katana", "-u", url, "-d", depth, "-silent", "-jc", "-c", "10", "-rl", "50", "-timeout", "10"]
    elif name == "nuclei":
        sev = (a[1] if len(a) > 1 else "medium,high,critical").lower()
        if not set(sev.split(",")) <= SEVERITIES: return "Error: severity must be a comma list of " + ",".join(sorted(SEVERITIES)), None
        argv = ["nuclei", "-u", url, "-severity", sev, "-rl", "50", "-c", "25", "-etags", "dos,fuzz,intrusive", "-silent", "-no-color"]
    elif name == "ffuf":
        wl = WORDLIST
        if len(a) > 1:
            wl = os.path.realpath(os.path.join(HOME, "wordlists", a[1]))
            if not wl.startswith(os.path.join(HOME, "wordlists") + os.sep): return "Error: wordlist must be inside ~/wordlists", None
        if not os.path.isfile(wl): return f"Wordlist not found: {wl}\nInstall SecLists: git clone --depth 1 https://github.com/danielmiessler/SecLists.git ~/wordlists/SecLists", None
        argv = ["ffuf", "-u", url.rstrip("/") + "/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403", "-rate", "50", "-t", "20", "-s"]
    elif name == "waybackurls": argv, stdin = ["waybackurls"], host
    elif name == "gau": argv = ["gau", host]
    elif name == "sqlmap": argv = ["sqlmap", "-u", url, "--batch", "--level", "1", "--risk", "1", "--random-agent", "--disable-coloring"]
    else: argv = ["arjun", "-u", url, "-t", "5"]
    log(f"tool {name} {t}")
    return "", start_job(" ".join([name] + a), lambda job: run_proc(job, argv, stdin))

def whois_cmd(d):
    if not d or not HOST_RE.match(d): return "Usage: whois <domain>"
    if not shutil.which("whois"): return "whois is not installed. Run: ./install.sh (or install whois with your package manager)"
    return sh(["whois", d], 20)

# ---------------- web checks / audit ----------------
def headers_cmd(raw):
    if not raw: return "Usage: headers <url>"
    if "://" not in raw: raw = "https://" + raw
    if not raw.startswith(("http://", "https://")): return "Error: provide an http(s) URL"
    try: r = urllib.request.urlopen(urllib.request.Request(raw, headers={"User-Agent": "MonnixLab"}), timeout=8)
    except urllib.error.HTTPError as e: r = e
    except Exception as e: return "Request failed: " + str(e)
    h, final, b = r.headers, r.geturl(), []
    b.append(f"{final} -> HTTP {r.status if hasattr(r, 'status') else r.code}")
    if not final.startswith("https"): b.append("[FAIL] Served over plain HTTP")
    for n, why in (("Strict-Transport-Security", "forces HTTPS"), ("Content-Security-Policy", "mitigates XSS"),
                   ("X-Content-Type-Options", "stops MIME sniffing"), ("Referrer-Policy", "limits referrer leaks"),
                   ("Permissions-Policy", "restricts browser features")):
        b.append(f"[PASS] {n} present" if h.get(n) else f"[WARN] {n} missing - {why}")
    b.append("[PASS] Clickjacking protection present" if h.get("X-Frame-Options") or "frame-ancestors" in (h.get("Content-Security-Policy") or "")
             else "[WARN] No X-Frame-Options / frame-ancestors - clickjacking risk")
    for k in ("Server", "X-Powered-By"):
        if re.search(r"\d", h.get(k) or ""): b.append(f"[WARN] {k} discloses version: {h.get(k)}")
    for c in h.get_all("Set-Cookie") or []:
        lc = c.lower()
        if "httponly" not in lc or (final.startswith("https") and "secure" not in lc): b.append(f"[WARN] Cookie {c.split('=')[0]!r} missing HttpOnly/Secure")
    return "\n".join(b)

def tls_cmd(t):
    if not t: return "Usage: tls <host[:port]>"
    host, _, port = t.partition(":"); port = int(port) if port.isdigit() else 443; b = []
    def conn(ctx):
        with socket.create_connection((host, port), 6) as s, ctx.wrap_socket(s, server_hostname=host) as w:
            return w.getpeercert(), w.version(), w.cipher()[0]
    try: cert, ver, cipher = conn(ssl.create_default_context()); b.append("[PASS] Certificate chain and hostname valid")
    except ssl.SSLCertVerificationError as e:
        b.append(f"[FAIL] Certificate validation failed: {e.verify_message}"); cert = {}
        try:
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            _, ver, cipher = conn(ctx)
        except Exception as e2: return "\n".join(b) + f"\nTLS connection failed: {e2}"
    except Exception as e: return f"TLS connection failed: {e}"
    if cert:
        d = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
        b.append(f"[FAIL] Certificate expired {-d} days ago" if d < 0 else f"[WARN] Certificate expires in {d} days" if d < 14 else f"[PASS] Certificate valid for {d} more days")
        b.append(f"Issuer: {dict(x[0] for x in cert['issuer']).get('organizationName', '?')}\nSANs: " + ", ".join(v for k, v in cert.get("subjectAltName", ()) if k == "DNS"))
    b.append(f"[{'FAIL' if ver in ('TLSv1', 'TLSv1.1') else 'PASS'}] Protocol {ver}, cipher {cipher}")
    return "\n".join(b)

def dns_cmd(d):
    if not d: return "Usage: dns <domain>"
    try: addrs = sorted({a[4][0] for a in socket.getaddrinfo(d, None)})
    except OSError as e: return "Lookup failed: " + str(e)
    b = ["A/AAAA: " + ", ".join(addrs)]
    if not shutil.which("dig"): return "\n".join(b + ["[INFO] Install dig (dnsutils / bind-utils; ./install.sh does this) for MX/SPF/DMARC checks"])
    mx = sh(["dig", "+short", "MX", d], 8).strip()
    if mx: b += ["MX: " + l for l in mx.splitlines()]
    for name, q, tag in (("SPF", d, "v=spf1"), ("DMARC", "_dmarc." + d, "v=DMARC1")):
        ok = tag in sh(["dig", "+short", "TXT", q], 8)
        b.append(f"[PASS] {name} record found" if ok else f"[WARN] No {name} record - email spoofing risk")
    return "\n".join(b)

def audit():
    b, c = [], {"PASS": 0, "WARN": 0, "FAIL": 0}
    def add(lv, m): c[lv] += 1; b.append(f"[{lv}] {m}")
    add("PASS", f"Panel bound to loopback only ({OPT.host})") if is_loop(OPT.host) else add("WARN", f"Panel listens on {OPT.host} over plain HTTP; use VPN or HTTPS proxy")
    add("WARN", "Web shell enabled (--shell): admin password = code execution") if OPT.shell else add("PASS", "Web shell disabled")
    def chk(path, mx, lv):
        try: m = os.stat(path).st_mode & 0o777
        except OSError: return
        add(lv, f"{path} mode {m:04o} is too open (want <= {mx:04o})") if m & ~mx else add("PASS", f"{path} permissions OK ({m:04o})")
    chk(CFG, 0o700, "FAIL"); chk(os.path.join(CFG, "auth.json"), 0o600, "FAIL")
    chk(os.path.join(HOME, ".ssh"), 0o700, "WARN")
    ports = sorted(RISKY); found = 0
    for t in ["127.0.0.1"] + local_ips():
        for p in probe(t, ports, 0.4):
            found += 1; add("WARN" if t == "127.0.0.1" else "FAIL", f"{t}:{p} ({svc_name(p)}) open - {RISKY[p]}")
    if not found: add("PASS", f"No risky services open ({len(ports)} ports)")
    return "\n".join(b) + f"\n\nResult: {c['PASS']} pass, {c['WARN']} warn, {c['FAIL']} fail"

def run_shell(sess, c):
    if not OPT.shell: return "Shell is disabled. Restart with: python3 server.py --shell  (localhost only)"
    if not c: return ""
    log(f"shell: {c}")
    try:
        r = subprocess.run(["sh", "-c", c + "\n__rc=$?; printf '\\n@@CWD@@%s' \"$PWD\"; exit $__rc"], cwd=sess["cwd"],
                           capture_output=True, text=True, timeout=30)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return out + "\n[timed out after 30s; use background scans (nmap ...) for long tasks]"
    i = out.rfind("\n@@CWD@@")
    if i >= 0:
        if out[i + 8:].strip(): sess["cwd"] = out[i + 8:].strip()
        out = out[:i]
    return out[:65536]

def execute(sess, line):
    """Returns (text, job_id or None)."""
    line = line.strip()
    if line.startswith("!"): return run_shell(sess, line[1:].strip()), None
    f = line.split()
    if not f: return "", None
    c, a = f[0].lower(), f[1:]
    arg = lambda i, d="": a[i] if i < len(a) else d
    if c == "help": return HELP, None
    if c == "clear": return "", None
    if c in ("nmap", "scan"): return nmap_cmd(a)
    if c in TOOLS: return tool_cmd(c, a)
    if c == "os": return nmap_cmd(["os"] + a)
    if c in ("jobs", "job", "kill"):
        r = jobs_cmd(c, a); return r if isinstance(r, tuple) else (r, None)
    simple = {
        "status": lambda: f"MONNIX LAB v{VERSION} | {platform.system()} {platform.machine()} | {platform.python_version()} | nmap={nmap_version() or 'missing'} | root={IS_ROOT} | uptime={int(time.time() - STARTED)}s | bind={OPT.host}:{OPT.port}",
        "ip": lambda: "Local addresses: " + ", ".join(local_ips() or ["none found"]),
        "memory": lambda: "RAM total %d MB | available %d MB | server RSS %d MB" % meminfo(),
        "disk": lambda: "%s free of %s GB" % tuple(f"{x / 1e9:.1f}" for x in (shutil.disk_usage(HOME).free, shutil.disk_usage(HOME).total)),
        "whoami": lambda: f"uid={os.getuid()} host={socket.gethostname()}",
        "audit": audit, "tools": tools_cmd, "whois": lambda: whois_cmd(arg(0)), "tcp": lambda: tcp_cmd(arg(0)), "tcping": lambda: tcping(arg(0), arg(1, "80"), arg(2, "4")) if a else "Usage: tcping <host> <port> [count]",
        "scope": lambda: scope_cmd(a), "headers": lambda: headers_cmd(arg(0)), "tls": lambda: tls_cmd(arg(0)), "dns": lambda: dns_cmd(arg(0)),
    }
    return (simple[c](), None) if c in simple else ("Unknown command. Type help.", None)

# ---------------- HTTP ----------------
CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

class Handler(BaseHTTPRequestHandler):
    server_version = "MonnixLab"
    def log_message(self, *a): pass
    def send(self, code, body, ctype="application/json", extra=None):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(body)), "Content-Security-Policy": CSP, "X-Frame-Options": "DENY",
                     "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def blocked(self):
        h = self.headers.get("Host", "")
        host = h[1:h.find("]")] if h.startswith("[") else h.split(":")[0]
        if is_loop(OPT.host) and host not in ("localhost", "127.0.0.1", "::1"): return "forbidden host"
        o = self.headers.get("Origin")
        if self.command == "POST" and o and not o.endswith("//" + h): return "forbidden origin"
    def session(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get("monnix_session")
        with LOCK:
            s = SESSIONS.get(c.value) if c else None
            if s and time.time() > s["exp"]: SESSIONS.pop(c.value, None); s = None
        if not s: self.send(401, {"error": "login required"}); return None
        if self.command == "POST" and not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
            self.send(403, {"error": "csrf validation failed"}); return None
        return s
    def body(self):
        try: return json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 4096)) or b"{}")
        except Exception: return {}
    def do_GET(self):
        why = self.blocked()
        if why: return self.send(403, why.encode(), "text/plain")
        u = urlparse(self.path)
        if u.path == "/api/status":
            if self.session(): self.send(200, status())
        elif u.path == "/api/job":
            if not self.session(): return
            q = parse_qs(u.query); j = JOBS.get(q.get("id", [""])[0])
            if not j: return self.send(404, {"error": "no such job"})
            try: frm = max(0, int(q.get("from", ["0"])[0]))
            except ValueError: frm = 0
            with LOCK:
                out, n, done = "\n".join(j.buf[max(0, frm - j.base):]), j.base + len(j.buf), j.done
            self.send(200, {"output": out, "next": n, "done": done})
        else:
            p = os.path.realpath(os.path.join(WEB, "index.html" if u.path == "/" else u.path.lstrip("/")))
            if not p.startswith(WEB + os.sep) or not os.path.isfile(p): return self.send(404, b"not found", "text/plain")
            self.send(200, open(p, "rb").read(), mimetypes.guess_type(p)[0] or "application/octet-stream")
    def do_POST(self):
        why = self.blocked()
        if why: return self.send(403, why.encode(), "text/plain")
        path = urlparse(self.path).path
        if path == "/api/login":
            ip = self.client_address[0]
            with LOCK:
                FAILS[ip] = [t for t in FAILS.get(ip, []) if time.time() - t < 300]; locked = len(FAILS[ip]) >= 5
            if locked: return self.send(429, {"error": "too many attempts, wait 5 minutes"})
            pw = str(self.body().get("password", ""))
            if not hmac.compare_digest(derive(pw, AUTH["salt"]), AUTH["hash"]):
                with LOCK: FAILS[ip].append(time.time())
                log(f"failed login from {ip}"); return self.send(401, {"error": "incorrect password"})
            sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
            with LOCK: SESSIONS[sid] = {"csrf": csrf, "exp": time.time() + 3600, "cwd": HOME}
            return self.send(200, {"ok": True, "csrf": csrf}, extra={"Set-Cookie": f"monnix_session={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=3600"})
        s = self.session()
        if not s: return
        if path == "/api/logout":
            c = SimpleCookie(self.headers.get("Cookie", "")).get("monnix_session")
            with LOCK: SESSIONS.pop(c.value, None)
            self.send(200, {"ok": True}, extra={"Set-Cookie": "monnix_session=; Path=/; Max-Age=0; HttpOnly"})
        elif path == "/api/console":
            out, job = execute(s, str(self.body().get("command", "")))
            self.send(200, {"output": out, "cwd": s["cwd"], "job": job})
        else: self.send(404, {"error": "not found"})

def main():
    ap = argparse.ArgumentParser(description="MONNIX LAB v9")
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=3000)
    ap.add_argument("--shell", action="store_true", help="enable !command (localhost only)")
    ap.parse_args(namespace=OPT)
    if OPT.shell and not is_loop(OPT.host): sys.exit("--shell is only allowed with a loopback bind (127.0.0.1).")
    load_auth()
    srv = ThreadingHTTPServer((OPT.host, OPT.port), Handler); srv.daemon_threads = True
    log(f"MONNIX LAB v{VERSION} listening at http://{OPT.host}:{OPT.port} (shell={OPT.shell}, root={IS_ROOT}, nmap={nmap_version() or 'missing'})")
    try: srv.serve_forever()
    except KeyboardInterrupt: log("bye")

if __name__ == "__main__": main()
