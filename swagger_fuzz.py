#!/usr/bin/env python3
"""
swagger_fuzz.py — Swagger API Fuzzer estilo ffuf
Obtiene el JSON de un Swagger, genera peticiones con valores aleatorios
y prueba cada endpoint con múltiples métodos HTTP.
"""

import sys
import json
import random
import string
import time
import argparse
import urllib.request
import urllib.error
import urllib.parse
import http.client
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ──────────────────────────────────────────────────────────────────────────────
# ANSI Colors
# ──────────────────────────────────────────────────────────────────────────────
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# Status colors
C_2XX   = "\033[92m"   # verde brillante
C_3XX   = "\033[96m"   # cian
C_4XX   = "\033[93m"   # amarillo
C_5XX   = "\033[91m"   # rojo
C_ERR   = "\033[35m"   # magenta

# Method colors
M_GET    = "\033[94m"   # azul
M_POST   = "\033[92m"   # verde
M_PUT    = "\033[93m"   # amarillo
M_PATCH  = "\033[96m"   # cian
M_DELETE = "\033[91m"   # rojo
M_HEAD   = "\033[35m"   # magenta
M_OPTS   = "\033[90m"   # gris

C_URL    = "\033[97m"
C_SIZE   = "\033[90m"
C_SNIP   = "\033[33m"
C_LABEL  = "\033[90m"
C_TIME   = "\033[90m"
C_BANNER = "\033[95m"

# Global print lock — prevents interleaved output from concurrent threads
_print_lock = threading.Lock()


# ──────────────────────────────────────────────────────────────────────────────
# Progress bar (written to stderr so it doesn't pollute stdout results)
# ──────────────────────────────────────────────────────────────────────────────
class ProgressBar:
    """
    Single-line animated progress bar rendered on stderr.
    Thread-safe via its own lock.
    Format:
      [████████░░░░░░░░░░]  42%  420/1000  12.3 req/s  ETA 00:45
    """
    BAR_WIDTH = 30
    _lock     = threading.Lock()

    def __init__(self, total: int):
        self.total    = total
        self.done     = 0
        self.t_start  = time.time()
        self._stopped = False

    def update(self, n: int = 1):
        with self._lock:
            self.done = min(self.done + n, self.total)
            self._render()

    def stop(self):
        """Print final state and move to next line."""
        with self._lock:
            self._stopped = True
            self._render(final=True)
            sys.stderr.write("\n")
            sys.stderr.flush()

    def _render(self, final: bool = False):
        if self.total == 0:
            return
        pct      = self.done / self.total
        filled   = int(self.BAR_WIDTH * pct)
        bar      = "█" * filled + "░" * (self.BAR_WIDTH - filled)
        elapsed  = time.time() - self.t_start
        rps      = self.done / elapsed if elapsed > 0 else 0.0
        remaining = self.total - self.done
        eta_s    = int(remaining / rps) if rps > 0 else 0
        eta_str  = f"{eta_s // 60:02d}:{eta_s % 60:02d}"

        # Color the bar: green when done, yellow in progress
        bar_c = C_2XX if self.done >= self.total else C_4XX
        line  = (
            f"\r  {bar_c}[{bar}]{RESET}"
            f"  {BOLD}{pct:5.1%}{RESET}"
            f"  {DIM}{self.done}/{self.total}{RESET}"
            f"  {C_TIME}{rps:6.1f} req/s{RESET}"
            f"  ETA {C_BANNER}{eta_str}{RESET}"
            + ("  ✓" if final else "  ")
        )
        sys.stderr.write(line)
        sys.stderr.flush()

METHOD_COLORS = {
    # Standard
    "GET":              M_GET,
    "POST":             M_POST,
    "PUT":              M_PUT,
    "PATCH":            M_PATCH,
    "DELETE":           M_DELETE,
    "HEAD":             M_HEAD,
    "OPTIONS":          M_OPTS,
    "CONNECT":          "\033[35m",
    "TRACE":            "\033[33m",
    # WebDAV / extended
    "PROPFIND":         "\033[36m",
    "PROPPATCH":        "\033[36m",
    "MKCOL":            "\033[36m",
    "COPY":             "\033[36m",
    "MOVE":             "\033[36m",
    "LOCK":             "\033[36m",
    "UNLOCK":           "\033[36m",
    "CHECKIN":          "\033[96m",
    "CHECKOUT":         "\033[96m",
    "UNCHECKOUT":       "\033[96m",
    "REPORT":           "\033[96m",
    "UPDATE":           "\033[93m",
    "UPDATEREDIRECTREF":"\033[93m",
    "LABEL":            "\033[93m",
    "MERGE":            "\033[93m",
    "MKACTIVITY":       "\033[93m",
    "MKWORKSPACE":      "\033[93m",
    "MKCALENDAR":       "\033[93m",
    "VERSION-CONTROL":  "\033[93m",
    "BASELINE-CONTROL": "\033[93m",
    "ORDERPATCH":       "\033[93m",
    "SEARCH":           "\033[94m",
    "BIND":             "\033[94m",
    "UNBIND":           "\033[94m",
    "REBIND":           "\033[94m",
    "MKREDIRECTREF":    "\033[94m",
    "LINK":             "\033[95m",
    "UNLINK":           "\033[95m",
    "NOTIFY":           "\033[95m",
    "SUBSCRIBE":        "\033[95m",
    "UNSUBSCRIBE":      "\033[95m",
    "POLL":             "\033[95m",
    "TRACK":            "\033[95m",
    "INDEX":            "\033[95m",
    "DEBUG":            "\033[91m",
    "ARBITRARY":        "\033[91m",
    "ACL":              "\033[91m",
    "BCOPY":            "\033[90m",
    "BDELETE":          "\033[90m",
    "BMOVE":            "\033[90m",
    "BPROPFIND":        "\033[90m",
    "BPROPPATCH":       "\033[90m",
    "COPY":             "\033[90m",
    "RPC_IN_DATA":      "\033[33m",
    "RPC_OUT_DATA":     "\033[33m",
    "X-MS-ENUMATTS":    "\033[33m",
}

ALL_METHODS = [
    "GET", "POST", "HEAD", "CONNECT", "PUT", "TRACE", "OPTIONS", "DELETE",
    "ACL", "ARBITRARY", "BASELINE-CONTROL", "BCOPY", "BDELETE", "BIND",
    "BMOVE", "BPROPFIND", "BPROPPATCH", "CHECKIN", "CHECKOUT", "COPY",
    "DEBUG", "INDEX", "LABEL", "LINK", "LOCK", "MERGE", "MKACTIVITY",
    "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE", "NOTIFY",
    "ORDERPATCH", "PATCH", "POLL", "PROPFIND", "PROPPATCH", "REBIND",
    "REPORT", "RPC_IN_DATA", "RPC_OUT_DATA", "SEARCH", "SUBSCRIBE", "TRACK",
    "UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK", "UNSUBSCRIBE", "UPDATE",
    "UPDATEREDIRECTREF", "VERSION-CONTROL", "X-MS-ENUMATTS",
]

# ──────────────────────────────────────────────────────────────────────────────
# IP Spoofing headers & representative IPs per RFC-private range
# ──────────────────────────────────────────────────────────────────────────────
SPOOF_HEADERS = [
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Client-IP",
    "X-Forwarded-Host",
    "X-Host",
    "Forwarded",
    "X-Original-URL",
    "Origin",
    "X-Original-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-Server",
    "X-HTTP-Host-Override",
]

# A handful of representative IPs from each private/special range
SPOOF_IPS = [
    # 10.0.0.0/8
    "10.0.0.1", "10.0.0.254", "10.10.10.10", "10.255.255.254",
    # 100.64.0.0/10  (CGNAT)
    "100.64.0.1", "100.100.100.100", "100.127.255.254",
    # 127.0.0.0/8  (loopback)
    "127.0.0.1", "127.0.0.2", "127.1.1.1", "127.255.255.254",
    # 172.16.0.0/12
    "172.16.0.1", "172.16.0.254", "172.20.0.1", "172.31.255.254",
    # 192.0.0.0/24
    "192.0.0.1", "192.0.0.254",
    # 198.18.0.0/15  (benchmarking)
    "198.18.0.1", "198.18.255.254", "198.19.0.1", "198.19.255.254",
]


# ──────────────────────────────────────────────────────────────────────────────
# Filter helpers
# ──────────────────────────────────────────────────────────────────────────────
def parse_size_filter(expr: str):
    """
    Expresiones soportadas  (sufijos k/K = x1024, m/M = x1048576):
      >500   <200   >=1k   <=512   100-500   200
    """
    def to_bytes(s: str) -> int:
        s = s.strip()
        if s.lower().endswith("m"):
            return int(float(s[:-1]) * 1_048_576)
        if s.lower().endswith("k"):
            return int(float(s[:-1]) * 1_024)
        return int(s)

    def parse_single(e: str):
        e = e.strip()
        if "-" in e and not e.startswith("-"):
            lo, hi = e.split("-", 1)
            lo_b, hi_b = to_bytes(lo), to_bytes(hi)
            return lambda s, lo=lo_b, hi=hi_b: lo <= s <= hi
        if e.startswith(">="):
            v = to_bytes(e[2:])
            return lambda s, v=v: s >= v
        if e.startswith("<="):
            v = to_bytes(e[2:])
            return lambda s, v=v: s <= v
        if e.startswith(">"):
            v = to_bytes(e[1:])
            return lambda s, v=v: s > v
        if e.startswith("<"):
            v = to_bytes(e[1:])
            return lambda s, v=v: s < v
        v = to_bytes(e)
        return lambda s, v=v: s == v

    parts = [p.strip() for p in expr.split(",")]
    if len(parts) == 1:
        return parse_single(parts[0])

    checks = [parse_single(p) for p in parts]
    return lambda s, fns=checks: any(fn(s) for fn in fns)


def parse_code_filter(expr: str):
    """
    Expresiones soportadas (separadas por comas):
      200          exactamente 200
      200,201,204  lista de códigos
      2xx / 4xx    familia (100-199, 200-299 …)
      200-299      rango
      !404         negación (excluir ese código / familia / rango)
    Ejemplos:
      --fc 2xx              solo respuestas exitosas
      --fc 200,201          solo 200 y 201
      --fc 4xx,5xx          solo errores
      --fc !200             todo excepto 200
      --fc 2xx,!204         exitosas excepto 204
    """
    parts = [p.strip() for p in expr.split(",")]
    checks = []
    negated = []

    for part in parts:
        negate = part.startswith("!")
        p = part.lstrip("!")
        if "-" in p:
            lo, hi = p.split("-", 1)
            lo_i, hi_i = int(lo), int(hi)
            fn = lambda c, lo=lo_i, hi=hi_i: isinstance(c, int) and lo <= c <= hi
        elif p.lower().endswith("xx"):
            base = int(p[0]) * 100
            fn = lambda c, b=base: isinstance(c, int) and b <= c < b + 100
        else:
            v = int(p)
            fn = lambda c, v=v: c == v
        if negate:
            negated.append(fn)
        else:
            checks.append(fn)

    def combined(code, pos=checks, neg=negated):
        for fn in neg:
            if fn(code):        # hit a negation → reject
                return False
        if pos:
            return any(fn(code) for fn in pos)
        return True             # only negations → accept everything not excluded

    return combined


def passes_filters(status, size: int, fc, fs) -> bool:
    if fc is not None and not fc(status):
        return False
    if fs is not None and not fs(size):
        return False
    return True


def status_color(code: int) -> str:
    if 200 <= code < 300:
        return C_2XX
    if 300 <= code < 400:
        return C_3XX
    if 400 <= code < 500:
        return C_4XX
    if 500 <= code < 600:
        return C_5XX
    return C_ERR


# ──────────────────────────────────────────────────────────────────────────────
# Random value generators
# ──────────────────────────────────────────────────────────────────────────────
def rand_string(length: int = 8) -> str:
    return "".join(random.choices(string.ascii_letters, k=length))


def rand_email() -> str:
    return f"{rand_string(6)}@{rand_string(5)}.com"


def rand_rfc() -> str:
    letters = random.choices(string.ascii_uppercase, k=4)
    digits  = random.choices(string.digits, k=6)
    suffix  = random.choices(string.ascii_uppercase + string.digits, k=3)
    return "".join(letters) + "".join(digits) + "".join(suffix)


def rand_phone() -> str:
    return "".join(random.choices(string.digits, k=10))


def rand_postal() -> str:
    return "".join(random.choices(string.digits, k=5))


def rand_number_str() -> str:
    return str(random.randint(1, 999))


def generate_value(prop_name: str, prop_schema: dict) -> object:
    """Genera un valor aleatorio apropiado para un campo del schema."""
    fmt    = prop_schema.get("format", "")
    typ    = prop_schema.get("type", "string")
    patt   = prop_schema.get("pattern", "")
    name_l = prop_name.lower()

    # Binaries → skip (multipart)
    if fmt == "binary":
        return None

    # readOnly → skip
    if prop_schema.get("readOnly"):
        return None

    # Integers
    if typ == "integer":
        min_val = prop_schema.get("minimum", 1)
        return random.randint(max(1, min_val), max(10, min_val + 100))

    # Numbers
    if typ == "number":
        return round(random.uniform(0.1, 99.9), 4)

    # Booleans
    if typ == "boolean":
        return random.choice([True, False])

    # Arrays
    if typ == "array":
        return []

    # Strings — heurísticas por nombre
    if "correo" in name_l or "email" in name_l or "mail" in name_l:
        return rand_email()
    if "rfc" in name_l:
        return rand_rfc()
    if "telefono" in name_l or "phone" in name_l or "tel" in name_l:
        return rand_phone()
    if "postal" in name_l or "cp" in name_l or "zip" in name_l:
        return rand_postal()
    if patt and re_matches_digits(patt):
        return rand_number_str()
    if fmt == "date-time":
        return "2024-01-15T10:30:00-06:00"
    if fmt == "date":
        return "2024-01-15"

    return rand_string(8)


def re_matches_digits(pattern: str) -> bool:
    """Heurística: el patrón sólo acepta dígitos/espacios/guiones."""
    return bool(pattern and all(c in r"^[0-9\s\-+$]" for c in pattern.replace("\\", "")))


# ──────────────────────────────────────────────────────────────────────────────
# Schema resolver
# ──────────────────────────────────────────────────────────────────────────────
def resolve_ref(ref: str, components: dict) -> dict:
    parts = ref.lstrip("#/").split("/")
    obj = {"components": components}
    for p in parts[1:]:  # skip 'components'
        obj = obj.get(p, {})
    return obj


def build_body_from_schema(schema: dict, components: dict, depth: int = 0) -> object:
    if depth > 5:
        return {}

    ref = schema.get("$ref")
    if ref:
        schema = resolve_ref(ref, components)

    typ = schema.get("type")

    if typ == "array":
        items = schema.get("items", {})
        return [build_body_from_schema(items, components, depth + 1)]

    if typ == "object" or "properties" in schema:
        props    = schema.get("properties", {})
        required = set(schema.get("required", []))
        body     = {}
        for pname, pschema in props.items():
            # resolve nested $ref
            if "$ref" in pschema:
                pschema = resolve_ref(pschema["$ref"], components)
            if pschema.get("readOnly"):
                continue
            val = generate_value(pname, pschema)
            if val is not None:
                body[pname] = val
        return body

    return generate_value("field", schema)


# ──────────────────────────────────────────────────────────────────────────────
# HTTP request helper (stdlib only)
# ──────────────────────────────────────────────────────────────────────────────
def do_request(method: str, url: str, headers: dict, body: bytes | None, timeout: int = 15):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    parsed = urllib.parse.urlparse(url)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.netloc, context=ctx if parsed.scheme == "https" else None, timeout=timeout)

    path = parsed.path
    if parsed.query:
        path += "?" + parsed.query

    try:
        # Sanitize header values: http.client encodes them as latin-1 internally
        safe_headers = {k: "".join(c for c in str(v) if ord(c) < 256)
                        for k, v in headers.items()}
        conn.request(method, path, body=body, headers=safe_headers)
        resp = conn.getresponse()
        status = resp.status
        ct     = resp.getheader("Content-Type", "")
        raw    = resp.read()
        return status, len(raw), raw, ct
    except Exception as e:
        return None, 0, str(e).encode(), ""
    finally:
        conn.close()


# ──────────────────────────────────────────────────────────────────────────────
# Print one result line (ffuf style)
# ──────────────────────────────────────────────────────────────────────────────
def print_line(method: str, url: str, status, size: int, snippet: str, elapsed_ms: float,
               ct: str = "", spoof_info: str = ""):
    mc  = METHOD_COLORS.get(method, RESET)
    sc  = status_color(status) if isinstance(status, int) else C_ERR
    sta = str(status) if status else "ERR"

    ct_short = ct.split(";")[0].strip() if ct else "-"
    if "json" in ct_short:
        ct_color = "\033[92m"
    elif "html" in ct_short:
        ct_color = "\033[93m"
    elif "xml" in ct_short:
        ct_color = "\033[96m"
    elif "text" in ct_short:
        ct_color = "\033[97m"
    elif "octet" in ct_short or "binary" in ct_short:
        ct_color = "\033[91m"
    else:
        ct_color = "\033[90m"

    method_f = f"{mc}{BOLD}{method:<22}{RESET}"
    status_f = f"{sc}{BOLD}{sta}{RESET}"
    size_f   = f"{C_SIZE}{size:>8} B{RESET}"
    time_f   = f"{C_TIME}{elapsed_ms:>7.0f}ms{RESET}"
    ct_f     = f"{ct_color}{ct_short:<30}{RESET}"
    spoof_f  = f"{DIM}[{spoof_info}]{RESET} " if spoof_info else ""
    url_f    = f"{C_URL}{url}{RESET}"
    snip_f   = f"{C_SNIP}│ {snippet[:50]}{RESET}" if snippet else ""

    with _print_lock:
        print(f"  {method_f}  {status_f}  {size_f}  {time_f}  {ct_f}  {spoof_f}{url_f}  {snip_f}")


# ──────────────────────────────────────────────────────────────────────────────
# Fetch the OpenAPI JSON
# ──────────────────────────────────────────────────────────────────────────────
def fetch_spec(spec_url: str, cookie: str | None) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    parsed   = urllib.parse.urlparse(spec_url)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn     = conn_cls(parsed.netloc, context=ctx if parsed.scheme == "https" else None, timeout=20)

    path = parsed.path
    if parsed.query:
        path += "?" + parsed.query

    hdrs = {"Accept": "application/json", "User-Agent": "swagger_fuzz/1.0"}
    if cookie:
        # Sanitize cookie value: drop any character outside latin-1 range
        hdrs["Cookie"] = "".join(c for c in cookie if ord(c) < 256)

    try:
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        raw  = resp.read()
        # Decode explicitly as UTF-8; json.loads also accepts bytes in Python 3.6+
        return json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()


# ──────────────────────────────────────────────────────────────────────────────
# Main fuzzer
# ──────────────────────────────────────────────────────────────────────────────
def fuzz(spec: dict, cookie: str | None, extra_methods: bool, delay: float, token: str | None,
         filter_code: str | None = None, filter_size: str | None = None,
         match_code: str | None = None, match_size: str | None = None,
         threads: int = 10, spoof_ip: bool = False):
    servers    = spec.get("servers", [])
    base_url   = servers[0]["url"].rstrip("/") if servers else ""
    paths      = spec.get("paths", {})
    components = spec.get("components", {}).get("schemas", {})

    # ── Compile filters ──────────────────────────────────────────────────────
    fc_hide = parse_code_filter(filter_code) if filter_code else None
    fs_hide = parse_size_filter(filter_size) if filter_size else None
    fc_show = parse_code_filter(match_code)  if match_code  else None
    fs_show = parse_size_filter(match_size)  if match_size  else None

    def should_print(status, size: int) -> bool:
        if fc_show is not None and not fc_show(status): return False
        if fs_show is not None and not fs_show(size):   return False
        if fc_hide is not None and fc_hide(status):     return False
        if fs_hide is not None and fs_hide(size):       return False
        return True

    # ── Active filter summary ────────────────────────────────────────────────
    filter_info = []
    if match_code:  filter_info.append(f"{C_2XX}mc:{match_code}{RESET}")
    if match_size:  filter_info.append(f"{C_2XX}ms:{match_size}{RESET}")
    if filter_code: filter_info.append(f"{C_4XX}fc:{filter_code}{RESET}")
    if filter_size: filter_info.append(f"{C_4XX}fs:{filter_size}{RESET}")
    filter_str = "  │  filtros: " + "  ".join(filter_info) if filter_info else ""
    spoof_str  = f"  │  {C_2XX}spoof-ip: ON{RESET}{C_BANNER}{BOLD}" if spoof_ip else ""

    print(f"\n{C_BANNER}{BOLD}{'─'*80}")
    print(f"  swagger_fuzz  │  {len(paths)} endpoints  │  threads: {threads}  │  base: {base_url}{filter_str}{spoof_str}")
    print(f"{'─'*80}{RESET}\n")
    print(f"  {BOLD}{'METHOD':<22}  {'STATUS'}  {'SIZE':>10}  {'TIME':>9}  {'CONTENT-TYPE':<30}  URL  │ SNIPPET{RESET}")
    print(f"  {'─'*100}")

    # ── Build full task list up-front (main thread only) ─────────────────────
    NO_BODY_METHODS = {
        "GET", "HEAD", "OPTIONS", "CONNECT", "TRACE",
        "PROPFIND", "BPROPFIND", "SEARCH", "REPORT",
        "POLL", "NOTIFY", "SUBSCRIBE", "UNSUBSCRIBE",
        "INDEX", "X-MS-ENUMATTS", "ACL", "LOCK",
    }

    tasks = []
    for path, path_item in paths.items():
        for declared_method, op in path_item.items():
            if declared_method.upper() not in [m.upper() for m in ALL_METHODS]:
                continue
            declared_method = declared_method.upper()

            parameters   = op.get("parameters", [])
            path_params  = {p["name"]: generate_value(p["name"], p.get("schema", {}))
                            for p in parameters if p.get("in") == "path"}
            query_params = {p["name"]: generate_value(p["name"], p.get("schema", {}))
                            for p in parameters if p.get("in") == "query"}

            filled_path = path
            for k, v in path_params.items():
                filled_path = filled_path.replace(f"{{{k}}}", str(v))

            qs       = urllib.parse.urlencode({k: v for k, v in query_params.items() if v is not None})
            full_url = base_url + filled_path + ("?" + qs if qs else "")

            rb           = op.get("requestBody", {})
            content      = rb.get("content", {})
            body_bytes   = None
            content_type = "application/json"

            if "application/json" in content:
                schema       = content["application/json"].get("schema", {})
                body_obj     = build_body_from_schema(schema, components)
                body_bytes   = json.dumps(body_obj).encode()
                content_type = "application/json"
            elif "multipart/form-data" in content:
                boundary     = "----FormBoundary" + rand_string(12)
                schema       = content["multipart/form-data"].get("schema", {})
                body_obj     = build_body_from_schema(schema, components)
                parts        = []
                for k, v in (body_obj.items() if isinstance(body_obj, dict) else {}.items()):
                    if v is None:
                        continue
                    parts.append(
                        f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                    )
                parts.append(f"--{boundary}--\r\n")
                body_bytes   = "".join(parts).encode()
                content_type = f"multipart/form-data; boundary={boundary}"

            methods_to_test = [declared_method]
            if extra_methods:
                methods_to_test = list(dict.fromkeys(
                    [declared_method] + [m for m in ALL_METHODS if m != declared_method]
                ))

            for method in methods_to_test:
                headers = {
                    "Accept":       "*/*",
                    "Content-Type": content_type,
                    "User-Agent":   "swagger_fuzz/1.0",
                }
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                if cookie:
                    headers["Cookie"] = cookie
                use_body = body_bytes if method not in NO_BODY_METHODS else None
                # task tuple: (method, full_url, headers, use_body, spoof_info)
                tasks.append((method, full_url, dict(headers), use_body, ""))

                # ── IP spoofing variants ─────────────────────────────────────
                if spoof_ip:
                    for spoof_hdr in SPOOF_HEADERS:
                        for ip in SPOOF_IPS:
                            spoofed = dict(headers)
                            spoofed[spoof_hdr] = ip
                            label = f"{spoof_hdr}: {ip}"
                            tasks.append((method, full_url, spoofed, use_body, label))

    # ── Dispatch ─────────────────────────────────────────────────────────────
    total_tasks = len(tasks)
    print(f"  {DIM}Requests a realizar: {RESET}{C_BANNER}{BOLD}{total_tasks}{RESET}  "
          f"{DIM}({threads} threads){RESET}\n")

    progress      = ProgressBar(total_tasks)
    counters      = {"total": 0, "hidden": 0}
    counters_lock = threading.Lock()

    def run_task(task):
        method, full_url, headers, use_body, spoof_info = task
        if delay > 0:
            time.sleep(delay)
        t0 = time.time()
        status, size, raw, ct = do_request(method, full_url, headers, use_body)
        elapsed = (time.time() - t0) * 1000

        snippet = ""
        if raw:
            try:
                decoded = raw.decode("utf-8", errors="replace").strip().replace("\n", " ")
                snippet = "".join(c if ord(c) < 256 else "?" for c in decoded)
            except Exception:
                snippet = raw[:50].hex()

        with counters_lock:
            counters["total"] += 1
            if not should_print(status, size):
                counters["hidden"] += 1
            else:
                # Clear progress bar line before printing a result, then redraw
                sys.stderr.write("\r" + " " * 80 + "\r")
                sys.stderr.flush()
                print_line(method, full_url, status, size, snippet, elapsed, ct, spoof_info)
            progress.update()

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(run_task, task): task for task in tasks}
        try:
            for f in as_completed(futures):
                exc = f.exception()
                if exc:
                    with _print_lock:
                        sys.stderr.write("\r" + " " * 80 + "\r")
                        print(f"  {C_ERR}[ERR] {exc}{RESET}")
        except KeyboardInterrupt:
            with _print_lock:
                print(f"\n  {C_4XX}{BOLD}Interrumpido por el usuario{RESET}")
            executor.shutdown(wait=False, cancel_futures=True)

    progress.stop()

    shown = counters["total"] - counters["hidden"]
    print(f"\n  {DIM}{'─'*100}{RESET}")
    print(f"  {C_BANNER}{BOLD}Fuzzing completado — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Total: {counters['total']}  │  Mostradas: {C_2XX}{shown}{C_BANNER}  │  Filtradas: {C_4XX}{counters['hidden']}{C_BANNER}{RESET}\n")


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Swagger API Fuzzer — genera peticiones aleatorias para cada endpoint",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("spec_url",
        nargs="?",
        help="URL del JSON de OpenAPI/Swagger",
    )
    parser.add_argument("--cookie", "-c",
        default=None,
        help="Cookie de sesión (nombre=valor)",
    )
    parser.add_argument("--token", "-t",
        default=None,
        help="Bearer token JWT para Authorization header",
    )
    parser.add_argument("--all-methods", "-a",
        action="store_true",
        help="Probar TODOS los métodos HTTP (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS) por endpoint",
    )
    parser.add_argument("--delay", "-d",
        type=float, default=0.0,
        help="Segundos de espera entre peticiones por thread (default: 0)",
    )
    parser.add_argument("--threads", "-w",
        type=int, default=10,
        help="Número de threads concurrentes (default: 10)",
    )
    parser.add_argument("--spoof-ip", "-s",
        action="store_true",
        help=(
            "Probar cada request con headers de IP spoofing (bypass de controles de acceso).\n"
            "Prueba 12 headers × 22 IPs de rangos privados RFC por cada request.\n"
            "Headers: X-Forwarded-For, X-Real-IP, X-Client-IP, X-Forwarded-Host,\n"
            "         X-Host, Forwarded, X-Original-URL, Origin, X-Original-Host,\n"
            "         X-Forwarded-Proto, X-Forwarded-Server, X-HTTP-Host-Override\n"
            "Rangos:  10/8  100.64/10  127/8  172.16/12  192.0.0/24  198.18/15"
        ),
    )
    parser.add_argument("--local-spec", "-l",
        default=None,
        help="Ruta a un archivo JSON local con el spec (omite el fetch remoto)",
    )
    # ── Filtros ───────────────────────────────────────────────────────────────
    filter_group = parser.add_argument_group(
        "filtros",
        "Controlan qué líneas se muestran.\n"
        "--mc/--ms son MATCH (mostrar solo si coincide).\n"
        "--fc/--fs son FILTER (ocultar si coincide).\n"
        "Ambos pueden combinarse.\n\n"
        "Ejemplos de código : 200  200,201  2xx  4xx,5xx  200-299  !404  2xx,!204\n"
        "Ejemplos de tamaño : >500  <1k  >=2048  <=512  100-500  200  >1m\n"
    )
    filter_group.add_argument("--mc", dest="match_code", default=None,
        metavar="EXPR",
        help="Mostrar SOLO respuestas cuyo código coincida  (ej: 2xx  200,201  !404)",
    )
    filter_group.add_argument("--ms", dest="match_size", default=None,
        metavar="EXPR",
        help="Mostrar SOLO respuestas cuyo tamaño coincida  (ej: >500  100-2000  <1k)",
    )
    filter_group.add_argument("--fc", dest="filter_code", default=None,
        metavar="EXPR",
        help="OCULTAR respuestas cuyo código coincida       (ej: 4xx  404,405  2xx)",
    )
    filter_group.add_argument("--fs", dest="filter_size", default=None,
        metavar="EXPR",
        help="OCULTAR respuestas cuyo tamaño coincida       (ej: <100  0  <=50)",
    )
    args = parser.parse_args()

    if not args.local_spec and not args.spec_url:
        parser.error("Debes indicar spec_url o usar --local-spec")

    # ── Banner ────────────────────────────────────────────────────────────────
    print(f"\n{C_BANNER}{BOLD}")
    print("  ███████╗██╗    ██╗ █████╗  ██████╗  ██████╗ ███████╗██████╗ ")
    print("  ██╔════╝██║    ██║██╔══██╗██╔════╝ ██╔════╝ ██╔════╝██╔══██╗")
    print("  ███████╗██║ █╗ ██║███████║██║  ███╗██║  ███╗█████╗  ██████╔╝")
    print("  ╚════██║██║███╗██║██╔══██║██║   ██║██║   ██║██╔══╝  ██╔══██╗")
    print("  ███████║╚███╔███╔╝██║  ██║╚██████╔╝╚██████╔╝███████╗██║  ██║")
    print("  ╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝")
    print(f"                         swagger_fuzz v1.0{RESET}")

    # ── Load spec ─────────────────────────────────────────────────────────────
    if args.local_spec:
        with open(args.local_spec) as f:
            spec = json.load(f)
        print(f"\n  {DIM}Spec cargado desde: {args.local_spec}{RESET}")
    else:
        print(f"\n  {DIM}Obteniendo spec desde: {args.spec_url}{RESET}")
        try:
            spec = fetch_spec(args.spec_url, args.cookie)
        except Exception as e:
            print(f"\n  {C_ERR}ERROR al obtener el spec: {e}{RESET}\n")
            sys.exit(1)

    fuzz(
        spec          = spec,
        cookie        = args.cookie,
        extra_methods = args.all_methods,
        delay         = args.delay,
        token         = args.token,
        filter_code   = args.filter_code,
        filter_size   = args.filter_size,
        match_code    = args.match_code,
        match_size    = args.match_size,
        threads       = args.threads,
        spoof_ip      = args.spoof_ip,
    )


if __name__ == "__main__":
    main()
