# Hybrid Regex–NER Framework for Network Private Information Protection

## Overview

This repository provides the core implementation of a Hybrid Regex–NER pseudonymization framework designed to protect Network Private Information (NPI) in LLM-assisted network log analysis.

The framework integrates context-aware regular expressions with a domain-specific Named Entity Recognition (NER) model to detect and pseudonymize sensitive network information while preserving log structure and cross-record correlations.

## Framework Components

- Context-aware Regex-based detection
- Domain-specific NER-based username detection
- Priority-based conflict resolution
- Deterministic HMAC-SHA256 pseudonymization
- Structure-preserving log sanitization

## Supported NPI Categories

- HOST — Hostnames
- IPV4 — IPv4 addresses
- IPV6 — IPv6 addresses
- USER — Usernames
- MAC — MAC addresses
- URL — Uniform Resource Locators
- TOKEN — Sensitive tokens
- PORT — Network port numbers

Detection performance varies across log formats and entity categories.

## Experimental Evaluation

The framework was evaluated using:

- OpenSSH_2k for preliminary evaluation
- HDFS, Thunderbird, and ZooKeeper for independent evaluation
- Firewall, IDS, VPN, DNS, and Router logs for cross-environment evaluation
- Ablation and sensitivity analysis
- Pseudonymization and privacy evaluation
- Runtime and scalability analysis
- Diagnostic utility assessment

## Environment

- Python 3.12.3
- spaCy 3.8.18

The complete local implementation also passed a functional smoke test using Python 3.13.18.

## Installation

Install the required dependencies:

    python -m pip install -r requirements.txt

## Model Availability

The trained NER model is currently excluded from the public repository pending privacy and redistribution review.

A compatible trained model is required in the following directory:

    NPI_Hybrid_V5_Frozen/ner_model/

After providing the model, execute the functional test:

    python smoke_test.py

## Security and Privacy

The framework uses HMAC-SHA256 with a secret key to generate deterministic pseudonyms. Secret keys must be securely generated and must not be publicly disclosed.

Deterministic pseudonymization preserves identifier consistency within a defined scope but does not eliminate all re-identification risks.

## Reproducibility

This repository provides the core implementation associated with the revised manuscript. The functional test verifies basic system operation but does not reproduce all reported experimental results.

Raw participant records and evaluation datasets are not included in this release.

## Citation

If you use this framework in your research, please cite the associated manuscript:

**Preventing Network Private Information (NPI) Leakage in LLM-Assisted Log Analysis via a Hybrid Regex-NER Pseudonymization Framework**
