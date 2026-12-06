"""Partition Auditor — read-only, AI-assisted audit of an old Windows partition before deletion.

See FINAL_PLAN.md for the design. Package layout (one module per service in §4.1):

    cli.py          Scan Controller
    scanner.py      Filesystem Scanner
    ntfs.py         NTFS Metadata Collector
    registry_map.py Registry App-Map Builder
    detector.py     File Type Detector
    extractor.py    Metadata + Content Extractor
    duplicates.py   Duplicate & Similarity Analyzer
    classifier.py   AI Classifier
    engine.py       Rules & Decision Engine
    report.py       Report Generator
    db.py           SQLite storage (WAL, FTS5)
"""

__version__ = "0.1.0"
