"""Interfaz de línea de comandos.

Ejemplos:
    python -m ioc_hunter samples/reporte_apt.txt
    python -m ioc_hunter samples/reporte_apt.txt -f stix -o iocs.json
    type reporte.txt | python -m ioc_hunter -f md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .exporters import EXPORTERS
from .extractor import extract


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ioc-hunter",
        description="Extrae IOCs (IPs, dominios, URLs, hashes, CVEs, técnicas MITRE) "
                    "de reportes de amenazas y los exporta a JSON, CSV, Markdown o STIX 2.1.",
    )
    p.add_argument("input", nargs="?", help="Archivo de texto a analizar (por defecto: stdin)")
    p.add_argument("-f", "--format", choices=sorted(EXPORTERS), default="json",
                   help="Formato de salida (default: json)")
    p.add_argument("-o", "--output", help="Archivo de salida (por defecto: pantalla)")
    p.add_argument("--include-private", action="store_true",
                   help="Incluir IPs privadas/reservadas (10.x, 192.168.x, etc.)")
    p.add_argument("--summary", action="store_true", help="Mostrar resumen por tipo en stderr")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.input:
        path = Path(args.input)
        if not path.is_file():
            print(f"[!] No existe el archivo: {path}", file=sys.stderr)
            return 1
        text = path.read_text(encoding="utf-8", errors="ignore")
    else:
        text = sys.stdin.read()

    result = extract(text, include_private=args.include_private)
    output = EXPORTERS[args.format](result)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"[+] {result.total()} IOCs guardados en {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(output)

    if args.summary:
        for kind, values in result.to_dict().items():
            print(f"    {kind:<16} {len(values)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
