# Hybrid Regex–NER NPI framework — local review draft

This is a private staging bundle, not a publication-ready release. The frozen detector and trained model are copied from the supplied experiment archive. The pseudonymization class and function are extracted from benchmark_real_logs.py without changing their implementation. The smoke test is newly written and uses synthetic data. No participant records or raw evaluation logs are included. The trained model vocabulary and its redistribution rights still require review before publication. The requirements file is the original Ubuntu experiment environment snapshot; installation compatibility on Colab has not been verified.

Run from the extracted folder using a compatible environment (original benchmark Python 3.12.3):

```sh
python -m pip install -r requirements.txt
python smoke_test.py
```

A smoke test is not a reproduction of the reported evaluation. Evaluation scripts, public dataset reconstruction, statistical analyses, and documentation remain to be assembled separately. No production security guarantee is asserted.
