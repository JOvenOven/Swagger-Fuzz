#!/usr/bin/env python3
"""
swagger_fuzz.py — Swagger API Fuzzer estilo ffuf
Obtiene el JSON de un Swagger, genera peticiones con valores aleatorios
y prueba cada endpoint con múltiples métodos HTTP.
"""

import sys
import json
import csv
import re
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
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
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

# Content-Type colors (usadas en print_line)
CT_JSON  = "\033[92m"
CT_HTML  = "\033[93m"
CT_XML   = "\033[96m"
CT_TEXT  = "\033[97m"
CT_BIN   = "\033[91m"
CT_OTHER = "\033[90m"

# Global print lock — prevents interleaved output from concurrent threads
_print_lock = threading.Lock()


def disable_colors():
    """
    Anula todos los códigos ANSI (usado cuando stdout no es una terminal,
    p. ej. al redirigir a un archivo, o cuando el usuario pasa --no-color).
    """
    global RESET, BOLD, DIM
    global C_2XX, C_3XX, C_4XX, C_5XX, C_ERR
    global M_GET, M_POST, M_PUT, M_PATCH, M_DELETE, M_HEAD, M_OPTS
    global C_URL, C_SIZE, C_SNIP, C_LABEL, C_TIME, C_BANNER
    global CT_JSON, CT_HTML, CT_XML, CT_TEXT, CT_BIN, CT_OTHER

    RESET = BOLD = DIM = ""
    C_2XX = C_3XX = C_4XX = C_5XX = C_ERR = ""
    M_GET = M_POST = M_PUT = M_PATCH = M_DELETE = M_HEAD = M_OPTS = ""
    C_URL = C_SIZE = C_SNIP = C_LABEL = C_TIME = C_BANNER = ""
    CT_JSON = CT_HTML = CT_XML = CT_TEXT = CT_BIN = CT_OTHER = ""

    for k in list(METHOD_COLORS.keys()):
        METHOD_COLORS[k] = ""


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
ALL_METHODS_SET = set(ALL_METHODS)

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

# Umbral a partir del cual se pide confirmación antes de disparar el escaneo
CONFIRM_THRESHOLD = 20_000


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


def generate_value(prop_name: str, prop_schema: dict, components: dict | None = None,
                    depth: int = 0) -> object:
    """Genera un valor aleatorio apropiado para un campo del schema."""
    if "$ref" in prop_schema and components is not None:
        prop_schema = resolve_ref(prop_schema["$ref"], components)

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

    # Enum → elegir uno de los valores realmente aceptados por la API
    enum_vals = prop_schema.get("enum")
    if enum_vals:
        return random.choice(enum_vals)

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

    # Arrays — genera elementos reales en vez de una lista vacía inútil
    if typ == "array":
        if depth > 3:
            return []
        items = prop_schema.get("items", {})
        n = random.randint(1, 3)
        return [generate_value(prop_name, items, components, depth + 1) for _ in range(n)]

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


def stringify_scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def stringify(v) -> str:
    """Serializa un valor (posible lista) a un único string, ej. para path/headers."""
    if isinstance(v, list):
        return ",".join(stringify_scalar(x) for x in v)
    return stringify_scalar(v)


def query_value(v):
    """Serializa un valor para urlencode(doseq=True): listas se mantienen como
    listas para que cada elemento genere su propio 'key=valor' repetido."""
    if isinstance(v, list):
        return [stringify_scalar(x) for x in v]
    return stringify_scalar(v)


# ──────────────────────────────────────────────────────────────────────────────
# Schema resolver
# ──────────────────────────────────────────────────────────────────────────────
def build_schema_map(spec: dict) -> dict:
    """
    Une los modelos de OpenAPI 3 (components.schemas) y Swagger 2.0
    (definitions) en un único mapa nombre → schema, para que $ref se pueda
    resolver sin importar la versión del spec.
    """
    return {**spec.get("definitions", {}), **spec.get("components", {}).get("schemas", {})}


def resolve_ref(ref: str, components: dict) -> dict:
    """
    Resuelve '#/components/schemas/X' (OpenAPI 3) y '#/definitions/X'
    (Swagger 2.0) tomando el último segmento del ref como clave en el mapa
    unificado de schemas.
    """
    name = ref.rstrip("/").split("/")[-1]
    return components.get(name, {})


def build_body_from_schema(schema: dict, components: dict, depth: int = 0) -> object:
    if depth > 5:
        return {}

    if "$ref" in schema:
        schema = resolve_ref(schema["$ref"], components)

    # allOf → fusiona las propiedades de todos los subschemas en uno solo
    if "allOf" in schema:
        merged_props = {}
        merged_required = set(schema.get("required", []))
        for sub in schema["allOf"]:
            if "$ref" in sub:
                sub = resolve_ref(sub["$ref"], components)
            merged_props.update(sub.get("properties", {}))
            merged_required.update(sub.get("required", []))
        schema = {"type": "object", "properties": merged_props, "required": list(merged_required)}

    # oneOf/anyOf → elige una de las variantes al azar
    for key in ("oneOf", "anyOf"):
        options = schema.get(key)
        if options:
            return build_body_from_schema(random.choice(options), components, depth + 1)

    typ = schema.get("type")

    if typ == "array":
        items = schema.get("items", {})
        n = random.randint(1, 2)
        return [build_body_from_schema(items, components, depth + 1) for _ in range(n)]

    if typ == "object" or "properties" in schema:
        props = schema.get("properties", {})
        body  = {}
        for pname, pschema in props.items():
            val = generate_value(pname, pschema, components)
            if val is not None:
                body[pname] = val
        return body

    return generate_value("field", schema, components)


# ──────────────────────────────────────────────────────────────────────────────
# HTTP request helper (stdlib only) — con connection pooling por thread
# ──────────────────────────────────────────────────────────────────────────────
_conn_local = threading.local()


def _get_connection(scheme: str, netloc: str, timeout: float, verify_tls: bool):
    conns = getattr(_conn_local, "conns", None)
    if conns is None:
        conns = {}
        _conn_local.conns = conns

    key = (scheme, netloc, verify_tls)
    conn = conns.get(key)
    if conn is None:
        if scheme == "https":
            ctx = ssl.create_default_context()
            if not verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(netloc, context=ctx, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(netloc, timeout=timeout)
        conns[key] = conn
    return conn


def _drop_connection(scheme: str, netloc: str, verify_tls: bool):
    conns = getattr(_conn_local, "conns", None)
    if not conns:
        return
    conn = conns.pop((scheme, netloc, verify_tls), None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def do_request(method: str, url: str, headers: dict, body: bytes | None,
                timeout: float = 15, verify_tls: bool = False):
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc

    if not netloc:
        return None, 0, f"URL invalida (sin host): {url}".encode(), ""

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    # Sanitize header values: http.client encodes them as latin-1 internally
    safe_headers = {k: "".join(c for c in str(v) if ord(c) < 256)
                    for k, v in headers.items()}

    last_err = None
    # Una conexión reciclada (keep-alive) puede haber sido cerrada por el
    # servidor entre requests; si falla, se descarta y se reintenta una vez
    # con una conexión nueva antes de reportar el error.
    for _ in range(2):
        try:
            conn = _get_connection(scheme, netloc, timeout, verify_tls)
            conn.request(method, path, body=body, headers=safe_headers)
            resp = conn.getresponse()
            status = resp.status
            ct     = resp.getheader("Content-Type", "")
            raw    = resp.read()
            return status, len(raw), raw, ct
        except Exception as e:
            last_err = e
            _drop_connection(scheme, netloc, verify_tls)

    return None, 0, str(last_err).encode(), ""


# ──────────────────────────────────────────────────────────────────────────────
# Rate limiting global (no por-thread) para --delay
# ──────────────────────────────────────────────────────────────────────────────
class RateLimiter:
    """
    Impone un intervalo mínimo global entre el inicio de cada petición,
    repartido entre todos los threads (en vez de que cada thread duerma su
    propio delay de forma independiente, lo cual no limita la tasa total).
    """
    def __init__(self, min_interval: float):
        self.min_interval = min_interval
        self._lock        = threading.Lock()
        self._next_slot   = time.time()

    def wait(self):
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.time()
            if self._next_slot < now:
                self._next_slot = now
            wait_time = self._next_slot - now
            self._next_slot += self.min_interval
        if wait_time > 0:
            time.sleep(wait_time)


# ──────────────────────────────────────────────────────────────────────────────
# Result writer (--output)
# ──────────────────────────────────────────────────────────────────────────────
class ResultWriter:
    """Escribe a disco (jsonl o csv) las respuestas que pasan los filtros."""

    def __init__(self, path: str, fmt: str):
        self.fmt   = fmt
        self._lock = threading.Lock()
        self._fh   = open(path, "w", newline="", encoding="utf-8")
        self._csv  = None
        if fmt == "csv":
            self._csv = csv.writer(self._fh)
            self._csv.writerow(
                ["method", "url", "status", "size", "elapsed_ms", "content_type", "spoof", "snippet"]
            )

    def write(self, method, url, status, size, elapsed_ms, ct, spoof_info, snippet):
        with self._lock:
            if self.fmt == "csv":
                self._csv.writerow([
                    method, url, status if status is not None else "ERR",
                    size, round(elapsed_ms, 1), ct, spoof_info, snippet,
                ])
            else:
                json.dump({
                    "method":       method,
                    "url":          url,
                    "status":       status,
                    "size":         size,
                    "elapsed_ms":   round(elapsed_ms, 1),
                    "content_type": ct,
                    "spoof":        spoof_info or None,
                    "snippet":      snippet,
                }, self._fh, ensure_ascii=False)
                self._fh.write("\n")
            self._fh.flush()

    def close(self):
        with self._lock:
            self._fh.close()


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
        ct_color = CT_JSON
    elif "html" in ct_short:
        ct_color = CT_HTML
    elif "xml" in ct_short:
        ct_color = CT_XML
    elif "text" in ct_short:
        ct_color = CT_TEXT
    elif "octet" in ct_short or "binary" in ct_short:
        ct_color = CT_BIN
    else:
        ct_color = CT_OTHER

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
def fetch_spec(spec_url: str, cookie: str | None, timeout: float = 20,
               verify_tls: bool = False) -> dict:
    parsed = urllib.parse.urlparse(spec_url)

    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parsed.netloc, context=ctx, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(parsed.netloc, timeout=timeout)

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


def resolve_base_url(spec: dict, spec_url: str | None) -> str:
    """
    Determina la URL base contra la que se harán las peticiones.
    Prioridad: spec['servers'][0].url (OpenAPI 3, con sustitución de server
    variables) → host/basePath/schemes (Swagger 2.0) → origin de spec_url
    (fallback cuando el spec no declara servers, como indica la spec de
    OpenAPI: default server url == "/").
    """
    parsed_spec = urllib.parse.urlparse(spec_url) if spec_url else None
    origin = f"{parsed_spec.scheme}://{parsed_spec.netloc}" if parsed_spec and parsed_spec.netloc else ""

    servers = spec.get("servers")
    if servers:
        server = servers[0]
        server_url = (server.get("url") or "/").strip()
        for var_name, var_def in (server.get("variables") or {}).items():
            default = str(var_def.get("default", ""))
            server_url = server_url.replace(f"{{{var_name}}}", default)

        if server_url.startswith("http://") or server_url.startswith("https://"):
            return server_url.rstrip("/")
        if origin:
            return (origin + server_url).rstrip("/") if server_url != "/" else origin
        return server_url.rstrip("/")

    if spec.get("host"):
        scheme = (spec.get("schemes") or [parsed_spec.scheme if parsed_spec else "https"])[0]
        return f"{scheme}://{spec['host']}{spec.get('basePath', '')}".rstrip("/")

    return origin


def apply_target_override(base_url: str, target: str) -> str:
    """
    Sustituye el esquema+host (netloc) de base_url por el indicado en
    'target', conservando el path/basePath que ya traiga base_url — así el
    mismo swagger (documentado contra un host) se puede disparar contra
    otro(s) host(s) equivalentes (dev/stage/prod, otros balanceadores, etc.)
    sin tener que editar el spec.

    'target' acepta:
      - solo host                => api.example.com
      - host:puerto               => api.example.com:8443
      - con esquema                => https://api.example.com
      - con esquema, host y path  => https://host/otro-basePath
    """
    parsed_base = urllib.parse.urlparse(base_url)
    t = target.strip()
    if "://" not in t:
        t = "//" + t
    parsed_t = urllib.parse.urlparse(t)

    scheme = parsed_t.scheme or parsed_base.scheme or "https"
    netloc = parsed_t.netloc or parsed_base.netloc
    path   = parsed_t.path if parsed_t.path not in ("", "/") else parsed_base.path

    return f"{scheme}://{netloc}{path}".rstrip("/")


# ──────────────────────────────────────────────────────────────────────────────
# Task counting / generation
# ──────────────────────────────────────────────────────────────────────────────
def count_tasks(paths: dict, extra_methods: bool, spoof_ip: bool) -> int:
    """Cuenta cuántas peticiones se van a disparar sin materializarlas."""
    per_op_multiplier = 1 + (len(SPOOF_HEADERS) * len(SPOOF_IPS) if spoof_ip else 0)
    total = 0
    for path_item in paths.values():
        for declared_method in path_item:
            if declared_method.upper() not in ALL_METHODS_SET:
                continue
            n_methods = len(ALL_METHODS) if extra_methods else 1
            total += n_methods * per_op_multiplier
    return total


NO_BODY_METHODS = {
    "GET", "HEAD", "OPTIONS", "CONNECT", "TRACE",
    "PROPFIND", "BPROPFIND", "SEARCH", "REPORT",
    "POLL", "NOTIFY", "SUBSCRIBE", "UNSUBSCRIBE",
    "INDEX", "X-MS-ENUMATTS", "ACL", "LOCK",
}


def gen_tasks(paths: dict, components: dict, base_url: str, extra_methods: bool,
              spoof_ip: bool, token: str | None, cookie: str | None, custom_headers: dict):
    """
    Generador perezoso de tareas (method, url, headers, body, spoof_info).
    No materializa la lista completa en memoria: útil cuando --all-methods
    y/o --spoof-ip multiplican el número de peticiones a cientos de miles.
    """
    for path, path_item in paths.items():
        for declared_method, op in path_item.items():
            if declared_method.upper() not in ALL_METHODS_SET:
                continue
            declared_method = declared_method.upper()

            parameters    = op.get("parameters", [])
            path_params   = {p["name"]: generate_value(p["name"], p.get("schema", {}), components)
                             for p in parameters if p.get("in") == "path"}
            query_params  = {p["name"]: generate_value(p["name"], p.get("schema", {}), components)
                             for p in parameters if p.get("in") == "query"}
            header_params = {p["name"]: generate_value(p["name"], p.get("schema", {}), components)
                             for p in parameters if p.get("in") == "header"}

            filled_path = path
            for k, v in path_params.items():
                if v is None:
                    continue
                filled_path = filled_path.replace(f"{{{k}}}", urllib.parse.quote(stringify(v), safe=""))

            qdict    = {k: query_value(v) for k, v in query_params.items() if v is not None}
            qs       = urllib.parse.urlencode(qdict, doseq=True)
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
                for hk, hv in header_params.items():
                    if hv is not None:
                        headers[hk] = stringify(hv)
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                if cookie:
                    headers["Cookie"] = cookie
                # Los headers custom del usuario siempre ganan: si el swagger
                # declara ese header como parámetro requerido (ej. un token de
                # auth propio de la API), no se inventa un valor para él — se
                # usa siempre el valor exacto que dio el usuario con -H.
                headers.update(custom_headers)
                use_body = body_bytes if method not in NO_BODY_METHODS else None

                yield (method, full_url, dict(headers), use_body, "")

                if spoof_ip:
                    for spoof_hdr in SPOOF_HEADERS:
                        for ip in SPOOF_IPS:
                            spoofed = dict(headers)
                            spoofed[spoof_hdr] = ip
                            label = f"{spoof_hdr}: {ip}"
                            yield (method, full_url, spoofed, use_body, label)


# ──────────────────────────────────────────────────────────────────────────────
# Main fuzzer
# ──────────────────────────────────────────────────────────────────────────────
def fuzz(spec: dict, cookie: str | None, extra_methods: bool, delay: float, token: str | None,
         filter_code: str | None = None, filter_size: str | None = None,
         match_code: str | None = None, match_size: str | None = None,
         threads: int = 10, spoof_ip: bool = False, spec_url: str | None = None,
         custom_headers: dict | None = None, timeout: float = 15.0,
         verify_tls: bool = False, output_path: str | None = None,
         output_format: str = "jsonl", assume_yes: bool = False,
         target_host: str | None = None):
    base_url       = resolve_base_url(spec, spec_url)
    if target_host:
        base_url = apply_target_override(base_url, target_host)
    paths          = spec.get("paths", {})
    components     = build_schema_map(spec)
    custom_headers = custom_headers or {}

    if not urllib.parse.urlparse(base_url).netloc:
        print(f"\n  {C_ERR}{BOLD}ERROR: no se pudo determinar la URL base del API.{RESET}")
        print(f"  {DIM}El spec no declara 'servers' (OpenAPI 3) ni 'host' (Swagger 2.0),"
              f" y no hay spec_url del que inferir el origen.{RESET}")
        print(f"  {DIM}Sugerencia: pasa también la URL remota original junto con"
              f" --local-spec, o agrega 'servers'/'host' al JSON.{RESET}\n")
        return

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
    filter_str  = "  │  filtros: " + "  ".join(filter_info) if filter_info else ""
    spoof_str   = f"  │  {C_2XX}spoof-ip: ON{RESET}{C_BANNER}{BOLD}" if spoof_ip else ""
    headers_str = f"  │  {C_2XX}headers custom: {len(custom_headers)}{RESET}{C_BANNER}{BOLD}" if custom_headers else ""

    print(f"\n{C_BANNER}{BOLD}{'─'*80}")
    print(f"  swagger_fuzz  │  {len(paths)} endpoints  │  threads: {threads}  │  base: {base_url}{filter_str}{spoof_str}{headers_str}")
    print(f"{'─'*80}{RESET}\n")
    print(f"  {BOLD}{'METHOD':<22}  {'STATUS'}  {'SIZE':>10}  {'TIME':>9}  {'CONTENT-TYPE':<30}  URL  │ SNIPPET{RESET}")
    print(f"  {'─'*100}")

    # ── Contar tareas sin materializarlas y frenar escaneos gigantes ─────────
    total_tasks = count_tasks(paths, extra_methods, spoof_ip)

    if total_tasks > CONFIRM_THRESHOLD and not assume_yes:
        print(f"  {C_4XX}{BOLD}ADVERTENCIA:{RESET} esta configuración va a disparar "
              f"{C_ERR}{BOLD}{total_tasks}{RESET} peticiones contra {base_url}.")
        if sys.stdin.isatty():
            resp = input(f"  ¿Continuar de todas formas? [y/N] ").strip().lower()
            if resp not in ("y", "yes", "s", "si", "sí"):
                print(f"\n  {C_4XX}Cancelado por el usuario.{RESET}\n")
                return
        else:
            print(f"  {C_ERR}Entrada no interactiva: vuelve a ejecutar con --yes/-y "
                  f"para confirmar y continuar.{RESET}\n")
            return

    print(f"  {DIM}Requests a realizar: {RESET}{C_BANNER}{BOLD}{total_tasks}{RESET}  "
          f"{DIM}({threads} threads){RESET}\n")

    writer = ResultWriter(output_path, output_format) if output_path else None

    progress      = ProgressBar(total_tasks)
    counters      = {"total": 0, "hidden": 0}
    counters_lock = threading.Lock()
    rate_limiter  = RateLimiter(delay)

    def run_task(task):
        method, full_url, headers, use_body, spoof_info = task
        rate_limiter.wait()
        t0 = time.time()
        status, size, raw, ct = do_request(method, full_url, headers, use_body,
                                            timeout=timeout, verify_tls=verify_tls)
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
                if writer:
                    writer.write(method, full_url, status, size, elapsed, ct, spoof_info, snippet)
            progress.update()

    # ── Dispatch con backpressure: no se materializan todas las tasks/futures
    #    de una — se mantiene una ventana acotada de peticiones en vuelo ─────
    task_iter = gen_tasks(paths, components, base_url, extra_methods, spoof_ip,
                          token, cookie, custom_headers)
    window = max(threads * 4, 20)

    with ThreadPoolExecutor(max_workers=threads) as executor:
        in_flight = set()

        def submit_next():
            try:
                t = next(task_iter)
            except StopIteration:
                return None
            return executor.submit(run_task, t)

        try:
            for _ in range(window):
                fut = submit_next()
                if fut is None:
                    break
                in_flight.add(fut)

            while in_flight:
                done, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
                for f in done:
                    exc = f.exception()
                    if exc:
                        with _print_lock:
                            sys.stderr.write("\r" + " " * 80 + "\r")
                            print(f"  {C_ERR}[ERR] {exc}{RESET}")
                    fut = submit_next()
                    if fut is not None:
                        in_flight.add(fut)
        except KeyboardInterrupt:
            with _print_lock:
                print(f"\n  {C_4XX}{BOLD}Interrumpido por el usuario{RESET}")
            executor.shutdown(wait=False, cancel_futures=True)

    progress.stop()

    if writer:
        writer.close()

    shown = counters["total"] - counters["hidden"]
    print(f"\n  {DIM}{'─'*100}{RESET}")
    print(f"  {C_BANNER}{BOLD}Fuzzing completado — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Total: {counters['total']}  │  Mostradas: {C_2XX}{shown}{C_BANNER}  │  Filtradas: {C_4XX}{counters['hidden']}{C_BANNER}{RESET}")
    if output_path:
        print(f"  {DIM}Resultados mostrados guardados en: {RESET}{output_path}")
    print()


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
    parser.add_argument("--header", "-H",
        dest="headers", action="append", default=None,
        metavar="'Nombre: Valor'",
        help=(
            "Header custom a añadir en todas las peticiones (repetible).\n"
            "Ej: -H 'X-Api-Key: abc123' -H 'X-Tenant-Id: 1'\n"
            "Si el swagger declara ese header como parámetro (ej. un token de auth\n"
            "propio de la API), no se inventa un valor para él: siempre se usa el\n"
            "valor exacto dado aquí, en todos los endpoints."
        ),
    )
    parser.add_argument("--all-methods", "-a",
        action="store_true",
        help="Probar TODOS los métodos HTTP (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS) por endpoint",
    )
    parser.add_argument("--delay", "-d",
        type=float, default=0.0,
        help="Intervalo mínimo global en segundos entre peticiones, repartido\n"
             "entre todos los threads (rate limit real, no por-thread) (default: 0)",
    )
    parser.add_argument("--threads", "-w",
        type=int, default=10,
        help="Número de threads concurrentes (default: 10)",
    )
    parser.add_argument("--timeout",
        type=float, default=15.0,
        help="Timeout en segundos por petición (default: 15)",
    )
    parser.add_argument("--verify-tls",
        action="store_true",
        help="Verificar certificados TLS (default: deshabilitado, útil contra\n"
             "ambientes de prueba con certificados self-signed)",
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
    parser.add_argument("--target", "-T",
        dest="targets", action="append", default=None,
        metavar="HOST",
        help=(
            "Host(s) alternativo(s) contra los que probar el mismo swagger, en\n"
            "vez del host que declara el spec (útil cuando el mismo API vive en\n"
            "varios ambientes/dominios: dev, stage, prod, otro balanceador, etc.).\n"
            "Repetible: se corre el fuzzing completo una vez por cada --target.\n"
            "Acepta solo host ('api.example.com'), host:puerto, o URL completa\n"
            "con esquema/basePath ('https://host/otro-basePath'). Si no se indica\n"
            "esquema, se usa el mismo que el spec original; si no se indica path,\n"
            "se conserva el basePath del spec.\n"
            "Ej: -T api.example.com -T api-stage.example.com"
        ),
    )
    parser.add_argument("--local-spec", "-l",
        default=None,
        help="Ruta a un archivo JSON local con el spec (omite el fetch remoto).\n"
             "Se puede combinar con spec_url (aunque no se descargue) para que\n"
             "swagger_fuzz pueda inferir la URL base si el spec no trae 'servers'.",
    )
    parser.add_argument("--output", "-o",
        default=None, metavar="ARCHIVO",
        help="Guarda en un archivo las respuestas que pasan los filtros (ver --format)",
    )
    parser.add_argument("--format",
        choices=["jsonl", "csv"], default="jsonl",
        help="Formato del archivo de --output (default: jsonl)",
    )
    parser.add_argument("--no-color",
        action="store_true",
        help="Desactiva colores ANSI (se desactivan solos si la salida no es una terminal)",
    )
    parser.add_argument("--yes", "-y",
        action="store_true",
        help="No pedir confirmación aunque el escaneo vaya a generar muchas peticiones",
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

    if args.no_color or not sys.stdout.isatty():
        disable_colors()

    if not args.local_spec and not args.spec_url:
        parser.error("Debes indicar spec_url o usar --local-spec")

    custom_headers = {}
    if args.headers:
        for h in args.headers:
            if ":" not in h:
                parser.error(f"Header inválido (formato esperado 'Nombre: Valor'): {h}")
            name, _, value = h.partition(":")
            name = name.strip()
            if not name:
                parser.error(f"Header inválido (nombre vacío): {h}")
            custom_headers[name] = value.strip()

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
            spec = fetch_spec(args.spec_url, args.cookie, timeout=args.timeout,
                               verify_tls=args.verify_tls)
        except Exception as e:
            print(f"\n  {C_ERR}ERROR al obtener el spec: {e}{RESET}\n")
            sys.exit(1)

    targets = args.targets or [None]

    for i, target in enumerate(targets):
        if target:
            print(f"\n{C_BANNER}{BOLD}{'='*80}")
            print(f"  TARGET: {target}")
            print(f"{'='*80}{RESET}")

        output_path = args.output
        if output_path and target and len(targets) > 1:
            safe_target = re.sub(r"[^A-Za-z0-9.-]+", "_", target)
            if "." in output_path:
                base, ext = output_path.rsplit(".", 1)
                output_path = f"{base}.{safe_target}.{ext}"
            else:
                output_path = f"{output_path}.{safe_target}"

        fuzz(
            spec           = spec,
            cookie         = args.cookie,
            extra_methods  = args.all_methods,
            delay          = args.delay,
            token          = args.token,
            filter_code    = args.filter_code,
            filter_size    = args.filter_size,
            match_code     = args.match_code,
            match_size     = args.match_size,
            threads        = args.threads,
            spoof_ip       = args.spoof_ip,
            spec_url       = args.spec_url,
            custom_headers = custom_headers,
            timeout        = args.timeout,
            verify_tls     = args.verify_tls,
            output_path    = output_path,
            output_format  = args.format,
            assume_yes     = args.yes,
            target_host    = target,
        )


if __name__ == "__main__":
    main()
