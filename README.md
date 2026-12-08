# 🔎 IOC Hunter

![CI](https://github.com/rsnzzzz/ioc-hunter/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![STIX](https://img.shields.io/badge/STIX-2.1-orange)

Herramienta de **Cyber Threat Intelligence (CTI)** que extrae automáticamente **Indicadores de Compromiso (IOCs)** de reportes de amenazas, correos de phishing o logs, y los exporta en formatos listos para compartir o cargar en un SIEM / TIP (MISP, OpenCTI).

> Sin dependencias externas: solo librería estándar de Python.

## ✨ Funcionalidades

| IOC | Ejemplo |
|---|---|
| URLs | `hxxps://dian-pagos[.]xyz/factura.zip` → `https://dian-pagos.xyz/factura.zip` |
| IPv4 públicas | `45.137.21[.]9` (filtra privadas/reservadas por defecto) |
| Dominios | `update-checker[.]online` |
| Correos | `facturacion[@]dian-pagos[.]xyz` |
| Hashes | MD5, SHA-1, SHA-256 (sin solapamientos) |
| Vulnerabilidades | `CVE-2023-23397` |
| Técnicas MITRE ATT&CK | `T1566.001` |

- **Refang automático**: entiende IOCs desactivados (`hxxp`, `[.]`, `(.)`, `[@]`, `[dot]`).
- **Deduplicación** y normalización.
- **Exportación**: `json`, `csv`, `md` (tabla defanged para informes) y **`stix`** (bundle STIX 2.1 con Indicators, Vulnerabilities y Attack-Patterns).

## 🚀 Uso

```bash
git clone https://github.com/rsnzzzz/ioc-hunter.git
cd ioc-hunter

# JSON en pantalla
python -m ioc_hunter samples/reporte_apt.txt

# Bundle STIX 2.1 a archivo + resumen
python -m ioc_hunter samples/reporte_apt.txt -f stix -o iocs_stix.json --summary

# Tabla Markdown para pegar en un informe
python -m ioc_hunter samples/reporte_apt.txt -f md
```

Salida (`-f md`):

| Tipo | Valor |
|---|---|
| url | `hxxps://dian-pagos[.]xyz/descarga/factura.zip` |
| ipv4 | `45[.]137[.]21[.]9` |
| domain | `update-checker[.]online` |
| cve | `CVE-2023-23397` |
| mitre_technique | `T1566.001` |

También como librería:

```python
from ioc_hunter import extract
result = extract(open("reporte.txt").read())
print(result.to_dict())
```

## 🧪 Tests

```bash
python -m unittest -v
```

Se ejecutan automáticamente con **GitHub Actions** en Python 3.10 – 3.13.

## 🗂️ Estructura

```
ioc_hunter/
├── extractor.py   # regex, refang/defang, validación y deduplicación
├── exporters.py   # JSON, CSV, Markdown, STIX 2.1
└── cli.py         # interfaz de línea de comandos
samples/           # reporte de ejemplo (ficticio)
tests/             # pruebas unitarias
```

## 🛣️ Próximas mejoras

- Enriquecimiento opcional con AbuseIPDB / VirusTotal (API keys por variables de entorno).
- Soporte IPv6 y extracción desde PDF.
- Exportación directa a MISP.

## 👤 Autor

**Miguel Reyes Sánchez** — Analista de Ciberinteligencia (CTI / OSINT / SOC)
[LinkedIn](https://www.linkedin.com/in/miguel-reyes-sanchez) · [GitHub](https://github.com/rsnzzzz) · Ver también: [Motor de Ciberinteligencia (TFM)](https://github.com/rsnzzzz/motor-ciberinteligencia-tfm)

Licencia MIT.
