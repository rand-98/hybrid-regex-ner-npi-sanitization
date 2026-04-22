
# Hybrid Regex-NER NPI Sanitization for Unstructured Network Logs

This repository contains the implementation artifacts for a hybrid Regex-NER framework for detecting and pseudonymizing Network Private Information (NPI) in unstructured network logs.

## Dataset

The experiments use three public LogHub datasets:

- OpenSSH_2k.log
- Linux_2k.log
- Apache_2k.log

Each dataset contains 2,000 log records. The notebook downloads these files directly from the official LogHub repository.

## Data Split

The experimental split follows the paper setup:

- Training + Development pool: Linux_2k + Apache_2k = 4,000 records
- Train split: 3,400 records
- Dev split: 600 records
- Test split: OpenSSH_2k = 2,000 records

The OpenSSH_2k dataset is used as an out-of-domain test set.

## How to Run

1. Open the notebook.
2. Install the required dependencies.
3. Run the cells in order from top to bottom.
4. The notebook will:
   - download the LogHub datasets
   - prepare the train/dev/test split
   - build silver labels
   - train the lightweight spaCy NER model
   - evaluate the regex-only, spaCy off-the-shelf, and hybrid methods
   - report runtime and correlation-preservation metrics
   - generate an illustrative sanitization example

## Notes on Reported Results

The official reference results are the ones reported in the paper.  
This repository provides the implementation pipeline and reproducibility artifacts for the reported framework. Minor numerical differences may appear across re-runs depending on environment details, package versions, and execution conditions.

## Repository Contents

- `main_experiment.ipynb` — main experimental notebook
- `requirements.txt` — required Python packages
- `README.md` — repository description and usage instructions
 ## Citation

If you use this repository, please cite the associated paper.



