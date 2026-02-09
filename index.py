#!/usr/bin/env python3
"""
System Proxy Manager with Auto-Failover
========================================
Runs a LOCAL proxy bridge on localhost that handles authentication
automatically. No browser password prompts!

Browser → localhost:8888 (no auth) → Remote Proxy (auth handled) → Internet

Usage:
    python index.py start                # Start proxy bridge
    python index.py start --port 8888    # Custom local port
    python index.py start --interval 15  # Health check every 15s
    python index.py stop                 # Disable proxy
    python index.py status               # Show current state
    python index.py test                 # Test all proxies
"""

import subprocess
import sys
import os
import platform
import argparse
import json
import time
import threading
import socket
import select
import base64
import struct
from datetime import datetime

try:
    import requests
except ImportError:
    print("Installing requests...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "requests", "-q"])
    import requests


# ─── Colors ───
class C:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    END = "\033[0m"


def log(msg, color=C.GREEN):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{color}{C.BOLD}[PROXY {ts}]{C.END} {msg}")


# ═══════════════════════════════════════════════
#  PROXY LIST — format: IP:PORT:USER:PASS
# ═══════════════════════════════════════════════




def parse_proxy_string(proxy_str):
    parts = proxy_str.strip().strip('"').strip(",").split(":")
    if len(parts) == 4:
        ip, port, user, pwd = parts
        auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        return {
            "host": ip,
            "port": int(port),
            "username": user,
            "password": pwd,
            "auth_header": f"Basic {auth}",
            "url_http": f"http://{user}:{pwd}@{ip}:{port}",
            "raw": proxy_str.strip(),
        }
    return None


PROXIES = [parse_proxy_string(p) for p in PROXIES_RAW if parse_proxy_string(p)]


# ═══════════════════════════════════════════════
#  PROXY TESTING
# ═══════════════════════════════════════════════

def test_proxy(proxy, timeout=10):
    proxy_url = proxy["url_http"]
    proxies = {"http": proxy_url, "https": proxy_url}
    try:
        start = time.time()
        resp = requests.get("http://httpbin.org/ip", proxies=proxies, timeout=timeout)
        elapsed = int((time.time() - start) * 1000)
        if resp.status_code == 200:
            ip = resp.json().get("origin", "unknown")
            return True, elapsed, ip
    except Exception:
        pass
    return False, 0, None


def find_working_proxy(start_index=0):
    for i in range(len(PROXIES)):
        idx = (start_index + i) % len(PROXIES)
        proxy = PROXIES[idx]
        log(f"Testing proxy #{idx + 1}: {proxy['host']}:{proxy['port']}...", C.YELLOW)
        success, ms, ip = test_proxy(proxy)
        if success:
            log(f"✅ Proxy #{idx + 1} WORKING — {ms}ms — IP: {ip}", C.GREEN)
            return idx, proxy
        else:
            log(f"❌ Proxy #{idx + 1} FAILED", C.RED)
    return -1, None


# ═══════════════════════════════════════════════
#  LOCAL PROXY BRIDGE SERVER
#  Browser → localhost:PORT → Remote Proxy (with auth)
# ═══════════════════════════════════════════════

class ProxyBridge:
    """Local proxy server that forwards traffic to remote proxy with auth."""

    def __init__(self, local_port=8888):
        self.local_port = local_port
        self.current_proxy = None
        self.current_index = 0
        self.server_socket = None
        self.running = False
        self.lock = threading.Lock()

    def set_proxy(self, index, proxy):
        with self.lock:
            self.current_index = index
            self.current_proxy = proxy
            log(f"Bridge targeting: {proxy['host']}:{proxy['port']}", C.CYAN)

    def get_proxy(self):
        with self.lock:
            return self.current_index, self.current_proxy

    def start(self):
        self.running = True
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind(("127.0.0.1", self.local_port))
        self.server_socket.listen(100)
        self.server_socket.settimeout(1.0)

        thread = threading.Thread(target=self._accept_loop, daemon=True)
        thread.start()

    def stop(self):
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass

    def _accept_loop(self):
        while self.running:
            try:
                client_socket, addr = self.server_socket.accept()
                t = threading.Thread(target=self._handle_client, args=(client_socket,), daemon=True)
                t.start()
            except socket.timeout:
                continue
            except Exception:
                if self.running:
                    continue
                break

    def _handle_client(self, client_socket):
        """Handle a single client connection."""
        try:
            client_socket.settimeout(30)
            request = b""

            # Read the initial request
            while True:
                chunk = client_socket.recv(4096)
                if not chunk:
                    client_socket.close()
                    return
                request += chunk
                if b"\r\n\r\n" in request:
                    break

            # Parse first line
            first_line = request.split(b"\r\n")[0].decode("utf-8", errors="replace")
            parts = first_line.split(" ")

            if len(parts) < 3:
                client_socket.close()
                return

            method = parts[0].upper()
            _, proxy = self.get_proxy()

            if not proxy:
                client_socket.sendall(b"HTTP/1.1 502 No proxy available\r\n\r\n")
                client_socket.close()
                return

            if method == "CONNECT":
                self._handle_connect(client_socket, request, proxy)
            else:
                self._handle_http(client_socket, request, proxy)

        except Exception:
            pass
        finally:
            try:
                client_socket.close()
            except Exception:
                pass

    def _handle_connect(self, client_socket, request, proxy):
        """Handle HTTPS CONNECT tunneling through remote proxy."""
        first_line = request.split(b"\r\n")[0].decode("utf-8", errors="replace")

        try:
            # Connect to remote proxy
            remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote.settimeout(15)
            remote.connect((proxy["host"], proxy["port"]))

            # Send CONNECT with auth to remote proxy
            connect_req = f"{first_line}\r\n"
            connect_req += f"Host: {first_line.split(' ')[1]}\r\n"
            connect_req += f"Proxy-Authorization: {proxy['auth_header']}\r\n"
            connect_req += "Proxy-Connection: keep-alive\r\n"
            connect_req += "\r\n"

            remote.sendall(connect_req.encode())

            # Read response from remote proxy
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = remote.recv(4096)
                if not chunk:
                    break
                response += chunk

            if b"200" in response.split(b"\r\n")[0]:
                # Tell client the tunnel is established
                client_socket.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

                # Relay data bidirectionally
                self._relay(client_socket, remote)
            else:
                client_socket.sendall(b"HTTP/1.1 502 Proxy connection failed\r\n\r\n")

            remote.close()

        except Exception:
            try:
                client_socket.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass

    def _handle_http(self, client_socket, request, proxy):
        """Handle plain HTTP request through remote proxy."""
        try:
            # Inject Proxy-Authorization header
            lines = request.split(b"\r\n")
            new_lines = [lines[0]]

            auth_added = False
            for line in lines[1:]:
                if line.lower().startswith(b"proxy-authorization:"):
                    continue  # Remove existing
                new_lines.append(line)
                if line == b"" and not auth_added:
                    # Insert auth before the empty line
                    new_lines.insert(-1, f"Proxy-Authorization: {proxy['auth_header']}".encode())
                    auth_added = True

            modified_request = b"\r\n".join(new_lines)

            # Forward to remote proxy
            remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote.settimeout(15)
            remote.connect((proxy["host"], proxy["port"]))
            remote.sendall(modified_request)

            # Relay response back
            while True:
                data = remote.recv(4096)
                if not data:
                    break
                client_socket.sendall(data)

            remote.close()

        except Exception:
            try:
                client_socket.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass

    def _relay(self, sock1, sock2, timeout=60):
        """Bidirectional relay between two sockets."""
        sockets = [sock1, sock2]
        deadline = time.time() + timeout

        while time.time() < deadline:
            try:
                readable, _, errors = select.select(sockets, [], sockets, 1.0)

                if errors:
                    break

                for s in readable:
                    data = s.recv(8192)
                    if not data:
                        return

                    target = sock2 if s is sock1 else sock1
                    target.sendall(data)
                    deadline = time.time() + timeout  # Reset timeout on activity

            except Exception:
                break


# ═══════════════════════════════════════════════
#  HEALTH MONITOR
# ═══════════════════════════════════════════════

class ProxyMonitor:
    def __init__(self, bridge, check_interval=30):
        self.bridge = bridge
        self.check_interval = check_interval
        self.running = False
        self.switch_count = 0

    def start(self):
        self.running = True
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()

    def stop(self):
        self.running = False

    def _loop(self):
        while self.running:
            time.sleep(self.check_interval)
            if not self.running:
                break

            idx, proxy = self.bridge.get_proxy()
            success, ms, ip = test_proxy(proxy, timeout=8)

            if success:
                log(f"Health OK — Proxy #{idx + 1} ({proxy['host']}) — {ms}ms", C.GREEN)
            else:
                log(f"⚠️  Proxy #{idx + 1} DOWN! Switching...", C.RED)
                next_start = (idx + 1) % len(PROXIES)
                new_idx, new_proxy = find_working_proxy(next_start)

                if new_proxy:
                    self.bridge.set_proxy(new_idx, new_proxy)
                    save_state(new_idx, new_proxy)
                    self.switch_count += 1
                    log(f"🔄 Switched → Proxy #{new_idx + 1}: {new_proxy['host']}:{new_proxy['port']} "
                        f"(total switches: {self.switch_count})", C.CYAN)
                else:
                    log("❌ ALL PROXIES DOWN! Retrying next cycle...", C.RED)


# ═══════════════════════════════════════════════
#  SYSTEM PROXY SETTINGS
# ═══════════════════════════════════════════════

def detect_os():
    system = platform.system().lower()
    if system == "linux":
        desktop = os.environ.get("XDG_CURRENT_DESKTOP", "").lower()
        if "gnome" in desktop or "unity" in desktop:
            return "linux-gnome"
        return "linux-generic"
    elif system == "darwin":
        return "macos"
    elif system == "windows":
        return "windows"
    return system


def set_system_proxy(local_port):
    """Point system proxy to localhost (NO AUTH NEEDED)."""
    os_type = detect_os()
    proxy_str = f"127.0.0.1:{local_port}"

    if os_type == "windows":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_SET_VALUE
            )
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_str)
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ,
                              "localhost;127.0.0.1;::1;<local>")
            winreg.CloseKey(key)

            # Refresh settings immediately
            subprocess.run([
                'powershell', '-Command',
                '$sig = \'[DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);\';'
                '$type = Add-Type -MemberDefinition $sig -Name WinInet -Namespace PInvoke -PassThru;'
                '$type::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0);'
                '$type::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)'
            ], capture_output=True)

            log(f"Windows system proxy → {proxy_str} ✓")
        except Exception as e:
            log(f"Windows proxy error: {e}", C.RED)

    elif os_type == "linux-gnome":
        try:
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "'manual'"], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.http", "host", "127.0.0.1"], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.http", "port", str(local_port)], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.https", "host", "127.0.0.1"], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.https", "port", str(local_port)], check=True)
            log(f"GNOME system proxy → {proxy_str} ✓")
        except Exception:
            pass

    elif os_type == "macos":
        try:
            result = subprocess.run(["networksetup", "-listallnetworkservices"],
                                    capture_output=True, text=True, check=True)
            services = [s.strip() for s in result.stdout.splitlines() if s.strip() and not s.startswith("*")]
            svc = services[0] if services else "Wi-Fi"
            subprocess.run(["networksetup", "-setwebproxy", svc, "127.0.0.1", str(local_port)], check=True)
            subprocess.run(["networksetup", "-setsecurewebproxy", svc, "127.0.0.1", str(local_port)], check=True)
            log(f"macOS proxy → {proxy_str} on '{svc}' ✓")
        except Exception:
            pass

    # Env vars for CLI tools
    proxy_url = f"http://127.0.0.1:{local_port}"
    os.environ["http_proxy"] = proxy_url
    os.environ["https_proxy"] = proxy_url
    os.environ["HTTP_PROXY"] = proxy_url
    os.environ["HTTPS_PROXY"] = proxy_url

    env_file = os.path.expanduser("~/.proxy_env")
    with open(env_file, "w") as f:
        f.write(f'export http_proxy="{proxy_url}"\n')
        f.write(f'export https_proxy="{proxy_url}"\n')
        f.write(f'export HTTP_PROXY="{proxy_url}"\n')
        f.write(f'export HTTPS_PROXY="{proxy_url}"\n')
        f.write(f'export no_proxy="localhost,127.0.0.1,::1"\n')


def unset_system_proxy():
    """Remove system proxy settings."""
    os_type = detect_os()

    if os_type == "windows":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_SET_VALUE
            )
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            winreg.CloseKey(key)

            subprocess.run([
                'powershell', '-Command',
                '$sig = \'[DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);\';'
                '$type = Add-Type -MemberDefinition $sig -Name WinInet -Namespace PInvoke -PassThru;'
                '$type::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0);'
                '$type::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)'
            ], capture_output=True)

            log("Windows proxy disabled ✓")
        except Exception:
            pass

    elif os_type == "linux-gnome":
        try:
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "'none'"], check=True)
        except Exception:
            pass

    elif os_type == "macos":
        try:
            result = subprocess.run(["networksetup", "-listallnetworkservices"],
                                    capture_output=True, text=True, check=True)
            services = [s.strip() for s in result.stdout.splitlines() if s.strip() and not s.startswith("*")]
            svc = services[0] if services else "Wi-Fi"
            subprocess.run(["networksetup", "-setwebproxystate", svc, "off"], check=True)
            subprocess.run(["networksetup", "-setsecurewebproxystate", svc, "off"], check=True)
        except Exception:
            pass

    for var in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"]:
        os.environ.pop(var, None)

    clear_state()
    log("System proxy disabled ✓")


# ═══════════════════════════════════════════════
#  STATE
# ═══════════════════════════════════════════════

STATE_FILE = os.path.expanduser("~/.system_proxy_state.json")


def save_state(proxy_index, proxy):
    with open(STATE_FILE, "w") as f:
        json.dump({"active": True, "proxy_index": proxy_index,
                    "host": proxy["host"], "port": proxy["port"]}, f)


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"active": False}


def clear_state():
    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)


# ═══════════════════════════════════════════════
#  COMMANDS
# ═══════════════════════════════════════════════

def cmd_start(local_port=8888, check_interval=30):
    print()
    log(f"{'═' * 58}")
    log(f"  SYSTEM PROXY — LOCAL BRIDGE + AUTO-FAILOVER")
    log(f"{'═' * 58}")
    log(f"OS             : {C.CYAN}{detect_os()}{C.END}")
    log(f"Local Port     : {C.CYAN}localhost:{local_port}{C.END}")
    log(f"Proxies Loaded : {C.CYAN}{len(PROXIES)}{C.END}")
    log(f"Health Check   : Every {C.CYAN}{check_interval}s{C.END}")
    print()

    # Find working proxy
    log("Finding a working proxy...", C.YELLOW)
    idx, proxy = find_working_proxy(0)

    if not proxy:
        log("❌ NO WORKING PROXIES! Check your proxy list.", C.RED)
        sys.exit(1)

    # Start local bridge server
    bridge = ProxyBridge(local_port)
    bridge.set_proxy(idx, proxy)
    bridge.start()
    log(f"Local bridge running on 127.0.0.1:{local_port} ✓", C.GREEN)

    # Set system proxy to point to local bridge (NO AUTH!)
    set_system_proxy(local_port)
    save_state(idx, proxy)

    # Start health monitor
    monitor = ProxyMonitor(bridge, check_interval)
    monitor.start()

    print()
    log(f"{'═' * 58}")
    log(f"  ✅ PROXY ACTIVE")
    log(f"  Local Bridge : 127.0.0.1:{local_port} (no auth)")
    log(f"  Remote Proxy : #{idx + 1} → {proxy['host']}:{proxy['port']}")
    log(f"{'═' * 58}")
    print()
    log("✅ No password prompts — auth handled automatically!", C.GREEN)
    log("All browsers will route through the proxy now.", C.CYAN)
    log("Auto-failover active — switches if proxy dies.", C.CYAN)
    print()
    log("Verify at: https://whatismyipaddress.com", C.CYAN)
    log(f"Stop: {C.CYAN}python {sys.argv[0]} stop{C.END}", C.YELLOW)
    log("Press Ctrl+C to stop.", C.YELLOW)
    print()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print()
        log("Shutting down...", C.YELLOW)
        monitor.stop()
        bridge.stop()
        unset_system_proxy()
        log("✅ Proxy disabled. Direct connection restored.", C.GREEN)


def cmd_stop():
    print()
    log(f"{'═' * 58}")
    log(f"  STOPPING PROXY")
    log(f"{'═' * 58}")
    print()
    unset_system_proxy()
    print()
    log("✅ Direct connection restored. No proxy active.", C.GREEN)
    print()


def cmd_status():
    state = load_state()
    print()
    log(f"{'═' * 58}")
    log(f"  PROXY STATUS")
    log(f"{'═' * 58}")
    log(f"OS: {C.CYAN}{detect_os()}{C.END}")
    if state.get("active"):
        log(f"Status : {C.GREEN}ACTIVE ✓{C.END}")
        log(f"Proxy  : {C.CYAN}#{state['proxy_index'] + 1} — {state['host']}:{state['port']}{C.END}")
    else:
        log(f"Status : {C.RED}INACTIVE ✗{C.END}")
    print()


def cmd_test():
    print()
    log(f"{'═' * 58}")
    log(f"  TESTING ALL {len(PROXIES)} PROXIES")
    log(f"{'═' * 58}")
    print()
    working = 0
    for i, proxy in enumerate(PROXIES):
        log(f"#{i + 1}: {proxy['host']}:{proxy['port']}...", C.YELLOW)
        success, ms, ip = test_proxy(proxy)
        if success:
            log(f"  ✅ OK — {ms}ms — IP: {ip}", C.GREEN)
            working += 1
        else:
            log(f"  ❌ FAILED", C.RED)
    print()
    log(f"Results: {C.CYAN}{working}/{len(PROXIES)}{C.END} proxies working")
    print()


# ═══════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="System Proxy Manager with Auto-Failover (Local Bridge)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
How it works:
  Browser → localhost:8888 (no auth) → Remote Proxy (auth auto) → Internet

Examples:
  python index.py start                  # Start on port 8888
  python index.py start --port 9090      # Custom port
  python index.py start --interval 15    # Health check every 15s
  python index.py stop                   # Disable proxy
  python index.py status                 # Show current state
  python index.py test                   # Test all proxies
        """
    )

    sub = parser.add_subparsers(dest="command")

    start_p = sub.add_parser("start", help="Start proxy bridge with auto-failover")
    start_p.add_argument("--port", "-p", type=int, default=8888,
                         help="Local bridge port (default: 8888)")
    start_p.add_argument("--interval", "-i", type=int, default=30,
                         help="Health check interval in seconds (default: 30)")

    sub.add_parser("stop", help="Disable proxy")
    sub.add_parser("status", help="Show proxy status")
    sub.add_parser("test", help="Test all proxies")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "start":
        cmd_start(args.port, args.interval)
    elif args.command == "stop":
        cmd_stop()
    elif args.command == "status":
        cmd_status()
    elif args.command == "test":
        cmd_test()


if __name__ == "__main__":
    main()