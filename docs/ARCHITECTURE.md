# Tracec technical architecture

This document describes the supplied v0.1.0 source design. The public repository is being bootstrapped; it is not a deployment certification.

![Animated workflow](assets/workflow.svg)

## Module boundaries

| Module | Responsibility |
|---|---|
| `tracec/cli.py` | Typer command orchestration |
| `tracec/edi_gs1.py` | X12 856 parser, GS1 decoder and lint findings |
| `tracec/pdf_router.py` | pdfplumber text extraction and OCR backend interface |
| `tracec/guardrails.py` | Curated FTL rules, transporter exclusion, TLC source cache and transformation links |
| `tracec/models.py` | Pydantic CTE, location, lot and proof models |
| `tracec/storage.py` | Raw proof archive, partitioned Parquet, DuckDB traversal and plan snapshots |
| `tracec/exporter.py` | XLSX, CSV, PDF plan and ZIP generation |

## Ingest sequence

```mermaid
sequenceDiagram
    actor O as Operator
    participant C as CLI
    participant S as Local store
    participant P as Parser/router
    participant G as Guardrails
    O->>C: ingest file
    C->>S: Archive raw bytes / SHA-256
    C->>P: Parse supported document
    opt Scanned PDF
        P->>P: External OCR backend (configured)
    end
    P-->>C: Extracted records
    C->>G: Classify and resolve traceability data
    alt Validation succeeds
        G-->>C: CTE records
        C->>S: Append events
    else Validation fails
        G-->>C: Error
        C-->>O: Inspect and remediate
    end
```

## Lot lineage and evidence

```mermaid
flowchart LR
    A[Receiving TLC] --> B[Transformation CTE]
    B --> C[Output TLC]
    C --> D[Shipping CTE]
    E[(Parquet events)] --> F[DuckDB recursive query]
    F --> G[Export compiler]
    H[Raw proof archive] --> G
    I[Traceability plans] --> G
    G --> J[Evidence ZIP]
```

The sequence is illustrative; individual ingest paths differ. A raw file can remain archived even if validation fails. The lint command is an independent pre-dispatch check; it should not be treated as a universal ingestion gate.

## Trust boundaries

Local storage is not inherently immutable against a privileged user. SHA-256 fingerprints identify bytes but do not establish provenance or author identity. The local SQLite cache is mutable operational state. Configure restricted access, backups and independent verification before production deployment.

The PDF router defaults to a Mistral OCR backend for low-text PDFs. AWS Textract is another backend interface. External OCR is a data disclosure boundary: review configuration, provider retention, access and authorization before sending real documents.

## Known release considerations

- Validate the curated FTL classification and retail rules with qualified specialists.
- The source-relative FTL JSON lookup requires packaging review before publishing a standalone wheel.
- Run tests on supported Python environments and review dependencies before a release.
- Do not publish actual FDA requests, evidence exports, shipment records or credentials.
