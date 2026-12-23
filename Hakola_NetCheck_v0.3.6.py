from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
import socket
import sqlite3
import ssl
import sys
import threading
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog
from urllib.parse import urlparse

import certifi
import customtkinter as ctk
import requests

APP_NAME = "Hakola NetCheck"
APP_VERSION = "v0.3.6"
USER_AGENT = f"HakolaNetCheck/{APP_VERSION}"
HIBP_WEB_URL = "https://haveibeenpwned.com/"

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443,
]


def resource_path(relative_path: str) -> str:
    base_path = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_path, relative_path)


def apply_window_icon(window, ico_name: str = "icon.ico") -> None:
    ico_path = Path(resource_path(ico_name))
    if not ico_path.exists():
        alt = Path(resource_path(os.path.join("_internal", ico_name)))
        if alt.exists():
            ico_path = alt
        else:
            return

    def _set_icon() -> None:
        try:
            window.wm_iconbitmap(default=str(ico_path))
        except Exception:
            try:
                window.iconbitmap(str(ico_path))
            except Exception:
                pass

    _set_icon()
    window.after(300, _set_icon)
    window.after(800, _set_icon)


def get_data_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home())
    data_dir = Path(base) / "HakolaNetCheck"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


DB_PATH = get_data_dir() / "history.db"


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                check_type TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL
            )
            """
        )
        conn.commit()


def add_history(check_type: str, target: str, result: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO checks (timestamp, check_type, target, result) VALUES (?, ?, ?, ?)",
            (ts, check_type, target, result),
        )
        conn.commit()


def fetch_history(limit: int = 20) -> list[tuple[str, str, str, str]]:
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "SELECT timestamp, check_type, target, result FROM checks ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return cur.fetchall()


def check_password_pwned(password: str) -> int:
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp = requests.get(
        url,
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
        timeout=15,
        verify=certifi.where(),
    )
    resp.raise_for_status()
    for line in resp.text.splitlines():
        if ":" not in line:
            continue
        h_suffix, count_str = line.split(":", 1)
        if h_suffix.strip() == suffix:
            return int(count_str.strip())
    return 0


def normalize_hostname(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if "://" not in value:
        value = f"https://{value}"
    parsed = urlparse(value)
    return (parsed.hostname or "").strip().lower()


def parse_ports(raw: str) -> list[int]:
    ports: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535) or (end - start) > 1024:
                raise ValueError(f"Virheellinen tai liian laaja porttivÃ¤li: {token}")
            ports.update(range(start, end + 1))
        else:
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError(f"Portti rajojen ulkopuolella: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("SyÃ¶tÃ¤ vÃ¤hintÃ¤Ã¤n yksi portti.")
    return sorted(ports)


def _probe_tcp_port(ip_addr: str, port: int, timeout: float) -> dict:
    status = "CLOSED / FILTERED"
    try:
        with socket.create_connection((ip_addr, port), timeout=timeout):
            status = "OPEN"
    except ConnectionRefusedError:
        status = "CLOSED"
    except TimeoutError:
        status = "FILTERED / STEALTH?"
    except OSError as exc:
        status = f"FILTERED ({exc.errno or 'os'})"
    return {"port": port, "status": status}


def scan_ports_tcp(raw_target: str, ports: list[int], timeout: float = 1.0) -> tuple[str, str, dict]:
    target = normalize_hostname(raw_target) or raw_target.strip()
    if not target:
        raise ValueError("SyÃ¶tÃ¤ kelvollinen IP, localhost tai domain.")

    try:
        ip_addr = socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS-haku epÃ¤onnistui kohteelle '{target}': {exc}") from exc

    max_workers = min(40, max(4, len(ports)))
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_probe_tcp_port, ip_addr, p, timeout) for p in ports]
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda r: r["port"])
    open_ports = [r["port"] for r in results if r["status"] == "OPEN"]
    closed_ports = [r["port"] for r in results if r["status"] == "CLOSED"]
    filtered_ports = [r["port"] for r in results if r["status"].startswith("FILTERED")]

    summary = f"{len(open_ports)} auki / {len(ports)}"
    lines = [
        f"Kohde: {target} ({ip_addr})",
        f"Yhteenveto: {len(open_ports)} OPEN Â· {len(closed_ports)} CLOSED Â· {len(filtered_ports)} FILTERED/STEALTH?",
        f"Aikakatkaisu: {timeout:.1f}s (TCP connect)",
        "Huom: Tavallinen TCP-yhteys ei varmista stealth-tilaa (RST vs. drop); ulkoinen IP testaa vain reitittimen/palomuurin reunan.",
        "",
    ]
    for r in results:
        lines.append(f"  â€¢ Portti {r['port']:<5} -> {r['status']}")

    report = {
        "type": "tcp_port_scan",
        "host": target,
        "ip": ip_addr,
        "timeout": timeout,
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "filtered_ports": filtered_ports,
        "results": results,
    }
    return "\n".join(lines), summary, report


def _format_x509_name(name_tuples: tuple) -> str:
    parts = {}
    for rdn in name_tuples:
        for key, val in rdn:
            parts[key] = val
    return parts.get("commonName") or parts.get("organizationName") or "-"


def _extract_san_names(cert: dict) -> list[str]:
    names: list[str] = []
    for kind, val in cert.get("subjectAltName", ()):
        if kind in ("DNS", "IP Address") and val not in names:
            names.append(val)
    return names


def check_security_headers(host: str, port: int = 443) -> tuple[str, dict[str, bool]]:
    base_url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
    headers_req = {"User-Agent": USER_AGENT}
    resp = None
    try:
        resp = requests.head(
            base_url,
            headers=headers_req,
            timeout=10,
            allow_redirects=True,
            verify=certifi.where(),
        )
        if resp.status_code in (405, 501):
            resp = requests.get(
                base_url,
                headers=headers_req,
                timeout=10,
                allow_redirects=True,
                verify=certifi.where(),
                stream=True,
            )
    except requests.RequestException:
        try:
            resp = requests.get(
                base_url,
                headers=headers_req,
                timeout=10,
                allow_redirects=True,
                verify=certifi.where(),
                stream=True,
            )
        except requests.RequestException as exc:
            return f"Ei saatavilla ({exc})", {}

    try:
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        checks = {
            "Strict-Transport-Security (HSTS)": "strict-transport-security" in hdrs,
            "X-Content-Type-Options": "x-content-type-options" in hdrs,
            "Content-Security-Policy": "content-security-policy" in hdrs,
        }
        lines = [f"HTTP-tila: {resp.status_code}"]
        for label, present in checks.items():
            state = "OK" if present else "PUUTTUU"
            lines.append(f"  â€¢ {label}: {state}")
        return "\n".join(lines), checks
    finally:
        resp.close()


def check_tls_certificate(raw_target: str, port: int = 443) -> tuple[str, str, dict]:
    host = normalize_hostname(raw_target)
    if not host:
        raise ValueError("SyÃ¶tÃ¤ kelvollinen domain tai URL (esim. example.com).")

    try:
        ip_addr = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS-haku epÃ¤onnistui kohteelle '{host}': {exc}") from exc

    context = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version() or "-"
    except ssl.SSLCertVerificationError as exc:
        report = {
            "type": "tls",
            "host": host,
            "ip": ip_addr,
            "port": port,
            "status": "VIRHE (cert)",
            "error": str(exc.verify_message or exc),
        }
        msg = (
            f"VAROITUS: TLS-varmenne ei lÃ¤pÃ¤issyt tarkistusta!\n"
            f"Kohde: {host} ({ip_addr}:{port})\n"
            f"Syy: {exc.verify_message or exc}\n\n"
            "Varmenne voi olla vanhentunut, itseallekirjoitettu tai vÃ¤Ã¤rÃ¤lle domainille."
        )
        return msg, "VIRHE (cert)", report
    except (OSError, ssl.SSLError) as exc:
        raise RuntimeError(f"Yhteys kohteeseen {host}:{port} epÃ¤onnistui: {exc}") from exc

    not_before_str = cert.get("notBefore", "")
    not_after_str = cert.get("notAfter", "")
    not_before = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )
    not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )
    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days

    issuer = _format_x509_name(cert.get("issuer", ()))
    subject = _format_x509_name(cert.get("subject", ()))
    san_names = _extract_san_names(cert)
    headers_text, headers_map = check_security_headers(host, port)

    if days_left < 0:
        status_line = f"VANHENTUNUT ({abs(days_left)} pv sitten)"
        summary = "vanhentunut"
    elif days_left <= 14:
        status_line = f"KOHTA VANHENEE ({days_left} pv jÃ¤ljellÃ¤)"
        summary = f"OK ({days_left} pv!)"
    else:
        status_line = f"OK ({days_left} pv jÃ¤ljellÃ¤)"
        summary = f"OK ({days_left} pv)"

    san_preview = ", ".join(san_names[:12]) if san_names else "-"
    if len(san_names) > 12:
        san_preview += f" (+{len(san_names) - 12} muuta)"

    msg = (
        f"Tila: {status_line}\n"
        f"Kohde: {host} ({ip_addr}:{port})\n"
        f"TLS-versio: {tls_version}\n"
        f"Varmenne (Subject): {subject}\n"
        f"MyÃ¶ntÃ¤jÃ¤ (Issuer): {issuer}\n"
        f"Voimassa: {not_before.strftime('%Y-%m-%d')} â€“ {not_after.strftime('%Y-%m-%d')} UTC\n"
        f"SAN-nimet ({len(san_names)}): {san_preview}\n\n"
        f"Turvaotsikot:\n{headers_text}\n\n"
        "Huom: Kelvollinen HTTPS-varmenne todentaa salatun yhteyden, mutta ei\n"
        "takaa etteikÃ¶ sivusto voisi olla huijaus- tai phishing-sivu."
    )
    report = {
        "type": "tls",
        "host": host,
        "ip": ip_addr,
        "port": port,
        "status": status_line,
        "tls_version": tls_version,
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": days_left,
        "san": san_names,
        "security_headers": headers_map,
    }
    return msg, summary, report


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


class HakolaNetCheckApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title(f"{APP_NAME} {APP_VERSION}")
        self.geometry("760x660")
        self.minsize(680, 560)
        self.configure(fg_color="#111317")
        apply_window_icon(self, "icon.ico")

        self._last_reports: dict[str, dict] = {}
        self._selected_file: Path | None = None

        init_db()
        self._build_ui()
        self._refresh_history()

    def _build_ui(self) -> None:
        header = ctk.CTkFrame(self, fg_color="#181b21", corner_radius=12)
        header.pack(fill="x", padx=16, pady=(16, 10))

        ctk.CTkLabel(
            header,
            text=APP_NAME,
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#e6e9ef",
        ).pack(anchor="w", padx=16, pady=(12, 2))

        ctk.CTkLabel(
            header,
            text=f"{APP_VERSION}  â€¢  Portit, salasanavuoto, TLS + SAN/otsikot & SHA-256  â€¢  Ilmainen",
            font=ctk.CTkFont(size=12),
            text_color="#8e96a4",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        self.tabs = ctk.CTkTabview(
            self,
            fg_color="#181b21",
            segmented_button_fg_color="#232730",
            segmented_button_selected_color="#2f6f9f",
        )
        self.tabs.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        self.tab_ports = self.tabs.add("Portit")
        self.tab_pw = self.tabs.add("Salasanatarkistus")
        self.tab_tls = self.tabs.add("TLS-tarkistus")
        self.tab_sha = self.tabs.add("SHA-256")
        self.tab_email = self.tabs.add("SÃ¤hkÃ¶posti (selain)")
        self.tab_hist = self.tabs.add("Historia")

        # --- Portit (ensimmÃ¤inen vÃ¤lilehti) ---
        ctk.CTkLabel(
            self.tab_ports,
            text=(
                "Tarkista TCP-porttien tila (OPEN / CLOSED / FILTERED / STEALTH?).\n"
                "Tee tarkistus vain omiin laitteisiin, verkkoihin tai palvelimiin luvalla."
            ),
            justify="left",
            text_color="#aeb6c4",
        ).pack(anchor="w", padx=12, pady=(12, 8))

        self.ports_host_entry = ctk.CTkEntry(
            self.tab_ports,
            placeholder_text="Kohde (esim. 127.0.0.1 tai example.com)",
            height=36,
        )
        self.ports_host_entry.insert(0, "127.0.0.1")
        self.ports_host_entry.pack(fill="x", padx=12, pady=4)

        ports_row = ctk.CTkFrame(self.tab_ports, fg_color="transparent")
        ports_row.pack(fill="x", padx=12, pady=4)

        self.ports_list_entry = ctk.CTkEntry(
            ports_row,
            placeholder_text="Portit (esim. 80,443,8080 tai 1-1024)",
            height=36,
        )
        self.ports_list_entry.insert(0, ",".join(str(p) for p in COMMON_PORTS))
        self.ports_list_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.ports_timeout_entry = ctk.CTkEntry(
            ports_row,
            width=95,
            placeholder_text="Aika (s)",
            height=36,
        )
        self.ports_timeout_entry.insert(0, "1.0")
        self.ports_timeout_entry.pack(side="left")

        ports_actions = ctk.CTkFrame(self.tab_ports, fg_color="transparent")
        ports_actions.pack(fill="x", padx=12, pady=4)

        self.ports_btn = ctk.CTkButton(
            ports_actions, text="Skannaa portit", height=36, command=self._start_ports_check
        )
        self.ports_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            ports_actions,
            text="Yleiset portit",
            width=120,
            height=36,
            fg_color="#2a313d",
            hover_color="#384252",
            command=self._set_common_ports,
        ).pack(side="left")

        self.ports_result = ctk.CTkTextbox(self.tab_ports, height=180, fg_color="#111317")
        self.ports_result.pack(fill="both", expand=True, padx=12, pady=(10, 6))
        self._add_export_bar(self.tab_ports, "ports", self.ports_result)

        # --- SalasanavÃ¤lilehti ---
        ctk.CTkLabel(
            self.tab_pw,
            text=(
                "Tarkista, esiintyykÃ¶ salasana HIBP Pwned Passwords -vuotoaineistossa.\n"
                "Aineisto kokoaa yhteen sekÃ¤ tavallisten www-palvelujen tietomurrot ettÃ¤\n"
                "darkweb-/stealer- ja kombo-listojen vuodot (ei erittele yksittÃ¤istÃ¤ lÃ¤hdettÃ¤).\n\n"
                "Salasana ei poistu koneeltasi â€” verkkoon lÃ¤hetetÃ¤Ã¤n vain SHA-1:n 5 ekaa merkkiÃ¤."
            ),
            justify="left",
            text_color="#aeb6c4",
        ).pack(anchor="w", padx=12, pady=(12, 8))

        self.pw_entry = ctk.CTkEntry(
            self.tab_pw,
            placeholder_text="SyÃ¶tÃ¤ tarkistettava salasana...",
            show="â€¢",
            height=38,
        )
        self.pw_entry.pack(fill="x", padx=12, pady=6)
        self.pw_entry.bind("<Return>", lambda _e: self._start_pw_check())

        self.pw_show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self.tab_pw,
            text="NÃ¤ytÃ¤ salasana",
            variable=self.pw_show_var,
            command=self._toggle_pw,
        ).pack(anchor="w", padx=12, pady=(0, 10))

        self.pw_btn = ctk.CTkButton(
            self.tab_pw, text="Tarkista salasana", height=36, command=self._start_pw_check
        )
        self.pw_btn.pack(anchor="w", padx=12, pady=4)

        self.pw_result = ctk.CTkTextbox(self.tab_pw, height=155, fg_color="#111317")
        self.pw_result.pack(fill="both", expand=True, padx=12, pady=(12, 6))
        self._add_export_bar(self.tab_pw, "pw", self.pw_result)

        # --- TLS-tarkistus ---
        ctk.CTkLabel(
            self.tab_tls,
            text=(
                "Tarkista DNS, HTTPS/TLS-varmenne, SAN-nimet, voimassaolo ja perusotsikot.\n"
                "Huom: Kelvollinen varmenne ei takaa, ettÃ¤ sivusto olisi luotettava tai huijausvapaa."
            ),
            justify="left",
            text_color="#aeb6c4",
        ).pack(anchor="w", padx=12, pady=(12, 8))

        self.tls_entry = ctk.CTkEntry(
            self.tab_tls,
            placeholder_text="SyÃ¶tÃ¤ domain tai URL (esim. example.com tai https://yle.fi)",
            height=38,
        )
        self.tls_entry.pack(fill="x", padx=12, pady=6)
        self.tls_entry.bind("<Return>", lambda _e: self._start_tls_check())

        self.tls_btn = ctk.CTkButton(
            self.tab_tls, text="Tarkista TLS", height=36, command=self._start_tls_check
        )
        self.tls_btn.pack(anchor="w", padx=12, pady=4)

        self.tls_result = ctk.CTkTextbox(self.tab_tls, height=200, fg_color="#111317")
        self.tls_result.pack(fill="both", expand=True, padx=12, pady=(12, 6))
        self._add_export_bar(self.tab_tls, "tls", self.tls_result)

        # --- SHA-256 ---
        ctk.CTkLabel(
            self.tab_sha,
            text=(
                "Laske ladatun tiedoston (.exe, .zip, .iso ym.) SHA-256-tiiviste paikallisesti\n"
                "ja vertaa sitÃ¤ halutessasi julkaisijan ilmoittamaan summaan."
            ),
            justify="left",
            text_color="#aeb6c4",
        ).pack(anchor="w", padx=12, pady=(12, 8))

        file_row = ctk.CTkFrame(self.tab_sha, fg_color="transparent")
        file_row.pack(fill="x", padx=12, pady=4)

        ctk.CTkButton(
            file_row, text="Valitse tiedosto...", width=150, height=36, command=self._pick_file
        ).pack(side="left", padx=(0, 8))

        self.sha_file_lbl = ctk.CTkLabel(
            file_row, text="Ei tiedostoa valittuna", text_color="#8e96a4"
        )
        self.sha_file_lbl.pack(side="left", fill="x")

        self.sha_expected_entry = ctk.CTkEntry(
            self.tab_sha,
            placeholder_text="Odotettu SHA-256 (valinnainen, heksana)...",
            height=36,
        )
        self.sha_expected_entry.pack(fill="x", padx=12, pady=6)

        self.sha_btn = ctk.CTkButton(
            self.tab_sha, text="Laske ja tarkista", height=36, command=self._start_sha_check
        )
        self.sha_btn.pack(anchor="w", padx=12, pady=4)

        self.sha_result = ctk.CTkTextbox(self.tab_sha, height=160, fg_color="#111317")
        self.sha_result.pack(fill="both", expand=True, padx=12, pady=(12, 6))
        self._add_export_bar(self.tab_sha, "sha", self.sha_result)

        # --- SÃ¤hkÃ¶posti selaimessa ---
        ctk.CTkLabel(
            self.tab_email,
            text=(
                "SÃ¤hkÃ¶postin suora API-haku on maksullinen, joten se on jÃ¤tetty pois.\n"
                "Voit kuitenkin tarkistaa oman sÃ¤hkÃ¶postisi ilmaiseksi Have I Been Pwnedin sivulla."
            ),
            justify="left",
            text_color="#aeb6c4",
        ).pack(anchor="w", padx=12, pady=(16, 12))

        ctk.CTkButton(
            self.tab_email,
            text="Avaa Have I Been Pwned selaimessa",
            height=38,
            command=lambda: webbrowser.open(HIBP_WEB_URL),
        ).pack(anchor="w", padx=12, pady=6)

        # --- Historia ---
        ctk.CTkLabel(
            self.tab_hist,
            text=(
                "Paikallinen muistio tehdyistÃ¤ tarkistuksista (vain tÃ¤llÃ¤ koneella, ei pilvessÃ¤).\n"
                "Kertoo milloin haku tehtiin ja tuloksen â€” ei tallenna salasanaa eikÃ¤ kerro,\n"
                "millÃ¤ sivustolla salasanavuoto on tapahtunut."
            ),
            justify="left",
            text_color="#aeb6c4",
        ).pack(anchor="w", padx=12, pady=(12, 8))

        self.hist_box = ctk.CTkTextbox(self.tab_hist, fg_color="#111317")
        self.hist_box.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        btn_row = ctk.CTkFrame(self.tab_hist, fg_color="transparent")
        btn_row.pack(fill="x", padx=12, pady=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="TyhjennÃ¤ historia",
            width=140,
            fg_color="#3b2626",
            hover_color="#5c3333",
            command=self._clear_history,
        ).pack(side="left")

        ctk.CTkButton(
            btn_row, text="PÃ¤ivitÃ¤ historia", width=140, command=self._refresh_history
        ).pack(side="right")

        # --- Status ---
        self.status_lbl = ctk.CTkLabel(
            self,
            text=f"Valmis  â€¢  DB: {DB_PATH}",
            font=ctk.CTkFont(size=11),
            text_color="#6f7785",
        )
        self.status_lbl.pack(anchor="w", padx=20, pady=(0, 10))

    def _add_export_bar(self, parent, key: str, textbox: ctk.CTkTextbox) -> None:
        bar = ctk.CTkFrame(parent, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(0, 10))

        ctk.CTkButton(
            bar,
            text="Kopioi",
            width=90,
            fg_color="#2a313d",
            hover_color="#384252",
            command=lambda: self._copy_textbox(textbox),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            bar,
            text="Tallenna TXT",
            width=115,
            fg_color="#2a313d",
            hover_color="#384252",
            command=lambda: self._save_txt(key, textbox),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            bar,
            text="Tallenna JSON",
            width=120,
            fg_color="#2a313d",
            hover_color="#384252",
            command=lambda: self._save_json(key, textbox),
        ).pack(side="left")

    def _copy_textbox(self, textbox: ctk.CTkTextbox) -> None:
        content = textbox.get("1.0", "end").strip()
        if not content:
            return
        self.clipboard_clear()
        self.clipboard_append(content)
        self.status_lbl.configure(text="Kopioitu leikepÃ¶ydÃ¤lle.")

    def _save_txt(self, key: str, textbox: ctk.CTkTextbox) -> None:
        content = textbox.get("1.0", "end").strip()
        if not content:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"hakola_netcheck_{key}.txt",
            filetypes=[("Tekstitiedosto", "*.txt"), ("Kaikki tiedostot", "*.*")],
        )
        if not path:
            return
        Path(path).write_text(content, encoding="utf-8")
        self.status_lbl.configure(text=f"Tallennettu: {path}")

    def _save_json(self, key: str, textbox: ctk.CTkTextbox) -> None:
        content = textbox.get("1.0", "end").strip()
        payload = self._last_reports.get(key)
        if payload is None and not content:
            return
        data = {
            "app": APP_NAME,
            "version": APP_VERSION,
            "exported_at": datetime.now().isoformat(),
            "report": payload if payload is not None else {"text": content},
        }
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile=f"hakola_netcheck_{key}.json",
            filetypes=[("JSON-tiedosto", "*.json"), ("Kaikki tiedostot", "*.*")],
        )
        if not path:
            return
        Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        self.status_lbl.configure(text=f"Tallennettu: {path}")

    def _toggle_pw(self) -> None:
        self.pw_entry.configure(show="" if self.pw_show_var.get() else "â€¢")

    def _set_text(self, box: ctk.CTkTextbox, text: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    # --- Portit ---
    def _set_common_ports(self) -> None:
        self.ports_list_entry.delete(0, "end")
        self.ports_list_entry.insert(0, ",".join(str(p) for p in COMMON_PORTS))

    def _start_ports_check(self) -> None:
        host = self.ports_host_entry.get().strip()
        ports_raw = self.ports_list_entry.get().strip()
        timeout_raw = self.ports_timeout_entry.get().strip() or "1.0"
        try:
            ports = parse_ports(ports_raw)
            timeout = float(timeout_raw)
            if timeout <= 0 or timeout > 10:
                raise ValueError("Aikakatkaisun tulee olla 0,1â€“10 s.")
        except ValueError as exc:
            self._set_text(self.ports_result, f"SyÃ¶tevirhe: {exc}")
            return

        self.ports_btn.configure(state="disabled")
        self.status_lbl.configure(text=f"Skannataan {len(ports)} porttia: {host}...")
        threading.Thread(
            target=self._run_ports_check, args=(host, ports, timeout), daemon=True
        ).start()

    def _run_ports_check(self, host: str, ports: list[int], timeout: float) -> None:
        target = normalize_hostname(host) or host
        try:
            msg, summary, report = scan_ports_tcp(host, ports, timeout)
            add_history("Portit", target[:24], summary)
        except Exception as exc:
            msg = f"Virhe porttiskannauksessa: {exc}"
            report = {"type": "tcp_port_scan", "host": target, "status": "error", "error": str(exc)}
        self.after(0, self._finish_ports_check, msg, report)

    def _finish_ports_check(self, msg: str, report: dict) -> None:
        self._last_reports["ports"] = report
        self._set_text(self.ports_result, msg)
        self.ports_btn.configure(state="normal")
        self.status_lbl.configure(text=f"Valmis  â€¢  DB: {DB_PATH}")
        self._refresh_history()

    # --- Salasanatarkistus ---
    def _start_pw_check(self) -> None:
        pw = self.pw_entry.get()
        if not pw:
            self._set_text(self.pw_result, "SyÃ¶tÃ¤ ensin salasana.")
            return
        self.pw_btn.configure(state="disabled")
        self.status_lbl.configure(text="Tarkistetaan salasanaa...")
        threading.Thread(target=self._run_pw_check, args=(pw,), daemon=True).start()

    def _run_pw_check(self, pw: str) -> None:
        try:
            count = check_password_pwned(pw)
            if count > 0:
                msg = (
                    f"VAROITUS: Salasana lÃ¶ytyi vuotomateriaalista {count:,} kertaa.\n"
                    "TÃ¤mÃ¤ on yhteismÃ¤Ã¤rÃ¤ tunnetuista www-palvelujen tietomurroista ja\n"
                    "darkweb-/stealer-vuodoista (rajapinta ei erittele lÃ¤hteitÃ¤).\n\n"
                    "Tarkistuslista (vaihda heti, jos kÃ¤ytÃ¶ssÃ¤):\n"
                    "  â€¢ SÃ¤hkÃ¶posti (tÃ¤rkein avain muihin tileihin)\n"
                    "  â€¢ Pankki / maksupalvelut ja verkkokaupat\n"
                    "  â€¢ PÃ¤Ã¤tilin 2FA (varmista ja pÃ¤ivitÃ¤ kaksivaiheinen tunnistautuminen)\n"
                    "  â€¢ Muut tilit, joissa sama tai samankaltainen salasana on kÃ¤ytÃ¶ssÃ¤"
                )
                summary = f"{count} osumaa"
                status = "pwned"
            else:
                msg = (
                    "OK: Salasanaa ei lÃ¶ytynyt HIBP Pwned Passwords -aineistosta\n"
                    "(kattavuus: indeksoidut www-tietomurrot sekÃ¤ darkweb-/stealer-vuodot)."
                )
                summary = "0 osumaa"
                status = "clean"
            report = {"type": "password_k_anonymity", "status": status, "count": count}
            add_history("Salasana", "(piilotettu)", summary)
        except Exception as exc:
            msg = f"Virhe haussa: {exc}"
            report = {"type": "password_k_anonymity", "status": "error", "error": str(exc)}
        self.after(0, self._finish_pw_check, msg, report)

    def _finish_pw_check(self, msg: str, report: dict) -> None:
        self._last_reports["pw"] = report
        self._set_text(self.pw_result, msg)
        self.pw_btn.configure(state="normal")
        self.status_lbl.configure(text=f"Valmis  â€¢  DB: {DB_PATH}")
        self._refresh_history()

    # --- TLS-tarkistus ---
    def _start_tls_check(self) -> None:
        target = self.tls_entry.get().strip()
        if not target:
            self._set_text(self.tls_result, "SyÃ¶tÃ¤ ensin domain tai URL.")
            return
        self.tls_btn.configure(state="disabled")
        self.status_lbl.configure(text=f"Tarkistetaan TLS: {target}...")
        threading.Thread(target=self._run_tls_check, args=(target,), daemon=True).start()

    def _run_tls_check(self, target: str) -> None:
        host = normalize_hostname(target) or target
        try:
            msg, summary, report = check_tls_certificate(target)
            add_history("TLS", host[:24], summary)
        except Exception as exc:
            msg = f"Virhe tarkistuksessa: {exc}"
            report = {"type": "tls", "host": host, "status": "error", "error": str(exc)}
        self.after(0, self._finish_tls_check, msg, report)

    def _finish_tls_check(self, msg: str, report: dict) -> None:
        self._last_reports["tls"] = report
        self._set_text(self.tls_result, msg)
        self.tls_btn.configure(state="normal")
        self.status_lbl.configure(text=f"Valmis  â€¢  DB: {DB_PATH}")
        self._refresh_history()

    # --- SHA-256 ---
    def _pick_file(self) -> None:
        path = filedialog.askopenfilename(title="Valitse tarkistettava tiedosto")
        if not path:
            return
        self._selected_file = Path(path)
        self.sha_file_lbl.configure(text=self._selected_file.name)

    def _start_sha_check(self) -> None:
        if not self._selected_file or not self._selected_file.exists():
            self._set_text(self.sha_result, "Valitse ensin olemassa oleva tiedosto.")
            return
        expected = self.sha_expected_entry.get().strip().lower().replace(" ", "")
        self.sha_btn.configure(state="disabled")
        self.status_lbl.configure(text=f"Lasketaan SHA-256: {self._selected_file.name}...")
        threading.Thread(
            target=self._run_sha_check, args=(self._selected_file, expected), daemon=True
        ).start()

    def _run_sha_check(self, file_path: Path, expected: str) -> None:
        try:
            digest = compute_sha256(file_path)
            size_bytes = file_path.stat().st_size
            if expected:
                match = digest == expected
                if match:
                    status_line = "OK: SHA-256 tÃ¤smÃ¤Ã¤ julkaisijan summan kanssa."
                    summary = "OK (tÃ¤smÃ¤Ã¤)"
                else:
                    status_line = "VAROITUS: SHA-256 EI tÃ¤smÃ¤Ã¤ odotetun summan kanssa!"
                    summary = "VIRHE (ei tÃ¤smÃ¤Ã¤)"
                msg = (
                    f"{status_line}\n"
                    f"Tiedosto: {file_path.name} ({size_bytes:,} tavua)\n"
                    f"Laskettu: {digest}\n"
                    f"Odotettu: {expected}"
                )
                report = {
                    "type": "sha256",
                    "file": file_path.name,
                    "size_bytes": size_bytes,
                    "sha256": digest,
                    "expected": expected,
                    "match": match,
                }
            else:
                msg = (
                    f"Tiedosto: {file_path.name} ({size_bytes:,} tavua)\n"
                    f"SHA-256: {digest}"
                )
                summary = "laskettu"
                report = {
                    "type": "sha256",
                    "file": file_path.name,
                    "size_bytes": size_bytes,
                    "sha256": digest,
                    "expected": None,
                    "match": None,
                }
            add_history("SHA-256", file_path.name[:24], summary)
        except Exception as exc:
            msg = f"Virhe SHA-256-laskennassa: {exc}"
            report = {"type": "sha256", "file": file_path.name, "error": str(exc)}
        self.after(0, self._finish_sha_check, msg, report)

    def _finish_sha_check(self, msg: str, report: dict) -> None:
        self._last_reports["sha"] = report
        self._set_text(self.sha_result, msg)
        self.sha_btn.configure(state="normal")
        self.status_lbl.configure(text=f"Valmis  â€¢  DB: {DB_PATH}")
        self._refresh_history()

    # --- Historia ---
    def _refresh_history(self) -> None:
        rows = fetch_history(20)
        if not rows:
            self._set_text(self.hist_box, "Ei vielÃ¤ tarkistuksia.")
            return
        header = "Aika              | Tyyppi     | Kohde                    | Tulos"
        sep = "-" * len(header)
        lines = [
            f"{ts}  | {ctype:<10} | {target:<24} | {res}"
            for ts, ctype, target, res in rows
        ]
        self._set_text(self.hist_box, "\n".join([header, sep, *lines]))

    def _clear_history(self) -> None:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("DELETE FROM checks")
            conn.commit()
        self._refresh_history()


if __name__ == "__main__":
    app = HakolaNetCheckApp()
    app.mainloop()