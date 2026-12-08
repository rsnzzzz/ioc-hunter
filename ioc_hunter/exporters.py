"""Exportadores de IOCs: JSON, CSV, Markdown y STIX 2.1 (sin dependencias)."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from .extractor import ExtractionResult, defang

# Namespace fijo para que el mismo IOC genere siempre el mismo ID STIX
_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

_STIX_PATTERNS = {
    "ipv4": "[ipv4-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "url": "[url:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "md5": "[file:hashes.MD5 = '{v}']",
    "sha1": "[file:hashes.'SHA-1' = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def to_json(result: ExtractionResult) -> str:
    return json.dumps(
        {"total": result.total(), "iocs": result.to_dict()}, indent=2, ensure_ascii=False
    )


def to_csv(result: ExtractionResult, defanged: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["type", "value"])
    for kind, values in result.to_dict().items():
        for v in values:
            writer.writerow([kind, defang(v) if defanged and kind in ("url", "domain", "ipv4", "email") else v])
    return buf.getvalue()


def to_markdown(result: ExtractionResult) -> str:
    """Tabla lista para pegar en un informe de inteligencia (valores defanged)."""
    lines = [f"## IOCs extraídos ({result.total()})", "", "| Tipo | Valor |", "|---|---|"]
    for kind, values in result.to_dict().items():
        for v in values:
            shown = defang(v) if kind in ("url", "domain", "ipv4", "email") else v
            lines.append(f"| {kind} | `{shown}` |")
    return "\n".join(lines) + "\n"


def to_stix(result: ExtractionResult, source: str = "ioc-hunter") -> str:
    """Genera un bundle STIX 2.1 con un Indicator por cada IOC observable
    y objetos Vulnerability / Attack-Pattern para CVEs y técnicas MITRE."""
    now = _now()
    identity_id = f"identity--{uuid.uuid5(_NS, source)}"
    objects: list[dict] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": now, "modified": now, "name": source, "identity_class": "system",
    }]

    for kind, values in result.to_dict().items():
        for v in values:
            if kind in _STIX_PATTERNS:
                safe = v.replace("\\", "\\\\").replace("'", "\\'")
                objects.append({
                    "type": "indicator", "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid5(_NS, kind + ':' + v)}",
                    "created": now, "modified": now, "created_by_ref": identity_id,
                    "name": f"{kind}: {v}",
                    "indicator_types": ["malicious-activity"],
                    "pattern": _STIX_PATTERNS[kind].format(v=safe),
                    "pattern_type": "stix", "valid_from": now,
                })
            elif kind == "cve":
                objects.append({
                    "type": "vulnerability", "spec_version": "2.1",
                    "id": f"vulnerability--{uuid.uuid5(_NS, v)}",
                    "created": now, "modified": now, "name": v,
                    "external_references": [{"source_name": "cve", "external_id": v}],
                })
            elif kind == "mitre_technique":
                objects.append({
                    "type": "attack-pattern", "spec_version": "2.1",
                    "id": f"attack-pattern--{uuid.uuid5(_NS, v)}",
                    "created": now, "modified": now, "name": v,
                    "external_references": [{
                        "source_name": "mitre-attack", "external_id": v,
                        "url": f"https://attack.mitre.org/techniques/{v.replace('.', '/')}/",
                    }],
                })

    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    return json.dumps(bundle, indent=2, ensure_ascii=False)


EXPORTERS = {"json": to_json, "csv": to_csv, "md": to_markdown, "stix": to_stix}
