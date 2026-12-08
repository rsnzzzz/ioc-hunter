"""Extracción de Indicadores de Compromiso (IOCs) desde texto libre.

Soporta IOCs "defanged" (hxxp://, example[.]com, 1.2.3[.]4, user[@]mail.com),
los normaliza, valida y elimina duplicados.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# --- Refang -----------------------------------------------------------------

_REFANG_RULES = [
    (re.compile(r"h[xX]{2}p(s?)", re.I), r"http\1"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[\s*@\s*\]|\(\s*@\s*\)|\[at\]|\(at\)", re.I), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]


def refang(text: str) -> str:
    """Convierte IOCs desactivados (defanged) a su forma original."""
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    """Desactiva un IOC para poder compartirlo de forma segura en reportes."""
    m = re.match(r"^(https?)://([^/:?#]+)(.*)$", value, flags=re.I)
    if m:  # URL: neutraliza esquema y todos los puntos del host
        scheme = m.group(1).lower().replace("http", "hxxp")
        return f"{scheme}://{m.group(2).replace('.', '[.]')}{m.group(3)}"
    return value.replace("@", "[@]").replace(".", "[.]")


# --- Patrones -----------------------------------------------------------------

# TLDs comunes; evita falsos positivos como "archivo.py" o "config.json".
_TLDS = (
    "com|net|org|info|biz|io|co|ru|cn|xyz|top|online|site|club|shop|app|dev|"
    "me|us|uk|de|fr|es|it|nl|br|mx|ar|cl|pe|ve|ec|gov|edu|mil|int|tk|ml|ga|cf|gq|"
    "su|ir|kp|in|jp|kr|tw|hk|sg|au|ca|ch|se|no|pl|ua|by|kz|onion|live|cloud|link|"
    "pw|cc|ws|biz|lat|bet|vip|icu|buzz|work|zip|mov"
)

PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>\]\)]+", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
    ),
    "domain": re.compile(
        rf"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+(?:{_TLDS})\b", re.I
    ),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "mitre_technique": re.compile(r"\bT1\d{3}(?:\.\d{3})?\b"),
}

IOC_TYPES = tuple(PATTERNS)


@dataclass
class ExtractionResult:
    """Resultado de una extracción, agrupado por tipo de IOC."""

    iocs: dict[str, list[str]] = field(default_factory=lambda: {t: [] for t in IOC_TYPES})

    def total(self) -> int:
        return sum(len(v) for v in self.iocs.values())

    def to_dict(self) -> dict[str, list[str]]:
        return {k: v for k, v in self.iocs.items() if v}


def _is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
                or ip.is_link_local or ip.is_unspecified)


def extract(text: str, include_private: bool = False) -> ExtractionResult:
    """Extrae IOCs de un texto.

    Args:
        text: contenido del reporte (puede venir defanged).
        include_private: si es True conserva IPs privadas/reservadas.
    """
    clean = refang(text)
    result = ExtractionResult()
    seen: set[str] = set()

    def add(kind: str, value: str) -> None:
        key = f"{kind}:{value.lower()}"
        if key not in seen:
            seen.add(key)
            result.iocs[kind].append(value)

    # URLs primero, para no contar sus dominios/IPs dos veces como sueltos
    urls = [u.rstrip(".,;:") for u in PATTERNS["url"].findall(clean)]
    for u in urls:
        add("url", u)
    without_urls = PATTERNS["url"].sub(" ", clean)

    emails = PATTERNS["email"].findall(without_urls)
    for e in emails:
        add("email", e.lower())
    rest = PATTERNS["email"].sub(" ", without_urls)

    for ip in PATTERNS["ipv4"].findall(rest):
        if include_private or _is_public_ip(ip):
            add("ipv4", ip)

    for d in PATTERNS["domain"].findall(rest):
        add("domain", d.lower())

    # Hashes de mayor a menor longitud para evitar solapamientos
    remaining = rest
    for kind in ("sha256", "sha1", "md5"):
        for h in PATTERNS[kind].findall(remaining):
            add(kind, h.lower())
        remaining = PATTERNS[kind].sub(" ", remaining)

    for c in PATTERNS["cve"].findall(rest):
        add("cve", c.upper())
    for t in PATTERNS["mitre_technique"].findall(rest):
        add("mitre_technique", t)

    return result
