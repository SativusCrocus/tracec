<div align="center">
  <img src="docs/assets/tracec-banner.svg" alt="Tracec — traceability, validation, evidence" width="100%">

  # Tracec

  **From shipping notices to traceable evidence.**

  Local-first FSMA 204 recordkeeping and retail ASN validation compiler.

  ![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
  ![Version](https://img.shields.io/badge/version-0.1.0-0D9488)
  ![Storage](https://img.shields.io/badge/storage-Parquet%20%2B%20DuckDB-334155)
  ![License](https://img.shields.io/badge/license-MIT-blue)

  [Architecture](docs/ARCHITECTURE.md) · [Quickstart](#quickstart) · [Evidence packet](#evidence-packet) · [Security](#security-and-limitations)
</div>

> **Repository bootstrap:** this public repository contains the browser inspector, documentation and architecture assets. The original Python source tree must be imported before the CLI installation commands below can run.

## Browser workspace

A modern, dependency-free browser inspector is now included in [docs/index.html](docs/index.html). It offers dark/light themes, animated system architecture, EDI/GS1 sample inspection, file drop, searchable findings, local report export and a hypothetical deduction scenario calculator.

```bash
python3 -m http.server 8000 --directory docs
```

Open http://localhost:8000. No package install is required. See [frontend operation and limitations](docs/web/README.md). The browser is a selected-rule linter, not the Python evidence compiler. Payment and automation integrations are not active.

## Why Tracec?

Food traceability records often arrive as EDI 856 advance ship notices (ASNs), barcode scans and bills of lading. Tracec is designed to turn those inputs into structured Critical Tracking Events (CTEs), preserve upstream Traceability Lot Codes (TLCs), flag selected ASN defects and assemble evidence for a traceability request — without requiring a separate database server.

| Capability | Implementation |
| --- | --- |
| Pre-dispatch validation | ANSI X12 EDI 856 linting; GS1-128 and PTI Voice Pick Code checks |
| Document routing | Local PDF text extraction; optional external OCR fallback |
| Traceability guardrails | FTL classification, transporter checks, TLC preservation, source resolution and transformation links |
| Evidence storage | SHA-256 raw proof archive, partitioned Parquet, SQLite source cache |
| Lineage and export | Embedded DuckDB graph traversal; XLSX, CSV, plan snapshots and hash manifest |

## Architecture

<img src="docs/assets/workflow.svg" alt="Animated pipeline: EDI and barcode inputs or PDF, validation and routing, guardrails, local evidence storage, DuckDB lineage, evidence ZIP" width="100%">

The diagram illustrates the implemented design, not a live execution trace. See the [technical architecture](docs/ARCHITECTURE.md) for module boundaries and the OCR trust boundary.

## Quickstart

After importing the source, use an isolated Python environment (macOS/Linux):

```bash
git clone https://github.com/SativusCrocus/tracec.git
cd tracec
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
tracec --help
```

The editable installation retains access to the repository's curated FTL data.

### Four-command walkthrough

```bash
tracec init --dir ./demo_ws --plan fixtures/traceability_plan.yaml

tracec lint fixtures/sample_bad_mixed_pallet_856.edi

tracec ingest fixtures/sample_walmart_856.edi --dir ./demo_ws --wms-lot LPN-DC1-5501

tracec export --dir ./demo_ws --tlc ROM20260315A --from 2026-03-01 --to 2026-03-31 --out ./demo_ws/fda_24h_packet.zip
```

The deliberately defective ASN is expected to return exit code 1. Run the commands separately; do not chain that lint command with `&&`. A clean ASN can be checked with `tracec lint fixtures/sample_walmart_856.edi`.

The linter includes finding codes such as `SHIPMENT_LEVEL_LOT_BUG`, `CHARGEBACK_RISK_MISSING_LOT` and `CHARGEBACK_RISK_MISSING_SSCC`. These are risk indicators, not guaranteed retailer deductions.

## Evidence packet

The supplied example export contains one receiving record and one unique raw proof; its transformation and shipping sheets are empty. Actual results depend on ingested records, lot and date range.

```text
fda_24h_packet.zip
├── fsma204_sortable_spreadsheet.xlsx
├── csv/
│   ├── receiving.csv
│   ├── transformation.csv
│   └── shipping.csv
├── plans/
│   ├── traceability_plan.yaml
│   └── traceability_plan.pdf
├── proofs/
│   └── <content-addressed evidence>
├── proof_manifest.json
└── proof_manifest.sha256
```

The supplied packet is not published. Verify exported records and hashes before disclosure to regulators or trading partners.

## Command reference

| Command | Purpose |
| --- | --- |
| `init` | Initialize workspace and seed TLC source cache |
| `lint` | Check an EDI 856 or GS1-128 scan |
| `ingest` | Archive raw input and record supported CTEs |
| `transform` | Link input lots to a new output TLC |
| `export` | Compile lot/date-filtered evidence packet |
| `plan-update` | Update a plan and archive the preceding version |

## Development

```bash
python -m pytest -q
```

The source includes tests for EDI and GS1 parsing, FTL classification, transporter exclusion, TLC handling, PDF routing and end-to-end export. Passing tests are not claimed until executed in a complete environment.

## Security and limitations

- Default EDI, barcode and born-digital PDF paths are local; scanned PDFs may be sent to a configured external OCR provider. Review provider terms and authorization before use.
- Hashes support integrity checking, not authentication or tamper-proof storage. Protect local storage, caches and backups with access controls and retention policies.
- Curated rules, sample fixtures and retailer lint checks require independent review against applicable law, guidance and trading-partner specifications.
- Tracec supports evidence preparation; it is not an FDA certification, legal opinion, complete compliance determination or guarantee against chargebacks.
- Never commit real shipment records, credentials, generated workspaces or evidence exports.

## License

MIT is declared in the supplied project metadata. See the source license when imported.
