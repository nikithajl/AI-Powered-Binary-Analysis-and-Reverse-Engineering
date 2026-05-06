# AI Powered Binary Analysis

AI Powered Binary Analysis is a hybrid malware analysis project for Windows executables that combines:

- static analysis using Control Flow Graphs (CFGs)
- graph-based malware classification using a Graph Convolutional Network (GCN)
- dynamic sandbox analysis using CAPEv2
- reverse engineering support through pseudo-code generation

The goal of the project is to improve malware detection reliability for obfuscated or previously unseen samples by correlating structural and behavioral evidence instead of relying on only one analysis method.

## Highlights

- Extracts CFG-style graph data from PE files using Radare2 and `r2pipe`
- Builds graph inputs for a GCN model using PyTorch Geometric
- Runs suspicious files in a CAPEv2 sandbox on a Windows VM for behavioral analysis
- Produces static and dynamic analysis outputs that can be combined in a hybrid workflow
- Includes a lightweight FastAPI service and frontend templates for interactive analysis
- Uses reverse engineering outputs to improve interpretability

## Project Architecture

The overall workflow described by this project is:

1. A Windows executable is submitted for analysis.
2. The static pipeline analyzes the file with Radare2 and extracts function, basic block, and API information.
3. The extracted JSON is converted into a graph and classified by a GCN model.
4. The same sample is executed inside CAPEv2 for dynamic behavior monitoring.
5. Dynamic results such as malware score, process activity, and runtime behavior are collected.
6. Static and dynamic evidence are used to produce a final malicious or benign assessment.

## Repository Structure

```text
AI Powered Binary Analysis/
|-- Dynamic Analysis/
|   |-- fast.py
|   |-- pipeline.py
|   |-- analyzer/
|   |   |-- cape_client.py
|   |   |-- capa_runner.py
|   |   |-- scoring.py
|   |   `-- verdict.py
|   `-- templates/
|
|-- Static Analysis/
|   |-- main.py
|   |-- predictor.py
|   |-- radar2_converter.py
|   |-- requirements.txt
|   |-- model/
|   |   `-- gnn_model.pth.zip
|   `-- sample_inputs/
|
`-- README.md
```

## Static Analysis Pipeline

The static analysis module is centered around three files:

- `Static Analysis/radar2_converter.py`
- `Static Analysis/predictor.py`
- `Static Analysis/main.py`

### What it does

- Opens a PE executable with Radare2 through `r2pipe`
- Runs analysis passes such as `aaa`, `aac`, `aar`, `aap`, and `aaft`
- Extracts:
  - functions
  - basic blocks
  - control-flow edges
  - call edges
  - imported API groups
- Stores the extracted structure in JSON format
- Converts that JSON into a PyTorch Geometric graph
- Runs a GCN model to predict whether the sample is benign or malware-like

### Node features used by the GCN

For each graph node, the current pipeline builds a feature vector from:

- instruction count
- cyclomatic complexity
- hashed pseudo/disassembly token embedding
- grouped API features:
  - process
  - file
  - memory
  - network
  - registry

### Model stack

- Python
- PyTorch
- PyTorch Geometric
- Graph Convolutional Network (GCN)
- Radare2
- `r2pipe`
- JSON graph representation

## Dynamic Analysis Pipeline

The dynamic analysis module is centered around:

- `Dynamic Analysis/fast.py`
- `Dynamic Analysis/pipeline.py`
- `Dynamic Analysis/analyzer/cape_client.py`

### What it does

- Accepts uploaded files through a FastAPI endpoint
- Submits samples to CAPEv2 through its local API
- Polls CAPE until analysis is complete
- Fetches and stores the CAPE report
- Reads the CAPE malware score (`malscore`)
- Returns a dynamic verdict such as:
  - Benign Behaviour
  - Suspicious Behaviour
  - Malicious Behaviour

### Dynamic analysis environment

The project workflow is designed around:

- CAPEv2 sandbox
- Windows 10 virtual machine
- runtime monitoring of:
  - API calls
  - process activity
  - file system changes
  - registry changes
  - network communication

## Reverse Engineering Support

The project design also includes pseudo-code generation using Ghidra to improve interpretability and help analysts understand suspicious logic beyond simple classification outputs.

## Reported Performance

Based on the project evaluation notes, the static GCN model achieved approximately **96% accuracy** in the reported experimental setup.

## Tech Stack

### Core

- Python
- JSON

### Static analysis and ML

- Radare2
- `r2pipe`
- PyTorch
- PyTorch Geometric
- GCN

### Dynamic analysis

- CAPEv2
- CAPA
- Windows 10 VM

### Backend and UI

- FastAPI
- Uvicorn
- HTML
- CSS
- JavaScript

### Reverse engineering

- Ghidra

## Installation

### 1. Clone the repository

```bash
git clone <your-repo-url>
cd "AI Powered Binary Analysis"
```

### 2. Install static analysis dependencies

```bash
cd "Static Analysis"
pip install -r requirements.txt
```

### 3. Install dynamic analysis dependencies

The dynamic service currently uses:

- FastAPI
- Uvicorn
- Requests

Install them with:

```bash
cd "..\Dynamic Analysis"
pip install fastapi uvicorn requests
```

### 4. External tools required

You will also need:

- Radare2
- CAPEv2
- a configured Windows VM for CAPE
- Ghidra if you want pseudo-code generation outside the current repo contents

## Usage

### Run static analysis

```bash
cd "Static Analysis"
python main.py sample_inputs/loadtest64.exe
```

Expected flow:

1. Extract CFG JSON from the executable
2. Convert JSON to graph
3. Run GCN prediction
4. Save a text report in the `output/` directory

### Run dynamic analysis service

```bash
cd "Dynamic Analysis"
uvicorn fast:app --host 127.0.0.1 --port 8888 --reload
```

The frontend templates are mounted by the FastAPI app and the service expects CAPEv2 to be reachable through its local API endpoint.

## Notes

- The static model artifact is stored as `Static Analysis/model/gnn_model.pth.zip`.
- The dynamic workflow expects a running CAPE environment.
- The current repository captures the main project modules and analysis flow described in the project work.

## Future Improvements

- Add a single unified inference API for static, dynamic, and pseudo-code modules
- Add explicit weighted fusion of static and dynamic scores in the service layer
- Add a dedicated requirements file for the dynamic analysis service
- Add model training scripts and dataset preparation utilities as standalone modules
- Add screenshots, sample reports, and architecture diagrams

## Why This Project Matters

Commercial antivirus products are designed for real-time protection at scale. This project is valuable because it focuses on hybrid malware analysis, structural graph learning, runtime behavior correlation, and explainability. It is useful for research, education, and deeper binary inspection workflows where understanding why a file is suspicious matters as much as the final label.
