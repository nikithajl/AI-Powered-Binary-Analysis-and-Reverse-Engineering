import json
import torch
import torch.nn.functional as F
from torch_geometric.data import Data
from torch_geometric.nn import GCNConv, global_mean_pool
import torch.nn as nn
import re
import hashlib
from datetime import datetime

# -------------------------
# PSEUDO CODE EMBEDDING
# -------------------------
def pseudo_to_vec(text, dim=64):
    vec = torch.zeros(dim)
    if not text:
        return vec
    tokens = re.findall(r"[a-zA-Z_]+", text.lower())
    for t in tokens:
        h = int(hashlib.md5(t.encode()).hexdigest(), 16)
        vec[h % dim] += 1.0
    if vec.sum() > 0:
        vec = vec / vec.sum()
    return vec

# -------------------------
# JSON → GRAPH
# -------------------------
def json_to_graph(json_path):
    with open(json_path) as f:
        cfg = json.load(f)

    nodes = cfg["nodes"]
    edges = cfg["edges"]
    api = cfg.get("api_features", {})

    node_map = {n["id"]: i for i, n in enumerate(nodes)}

    api_vec = torch.tensor([
        int(api.get("process", False)),
        int(api.get("file", False)),
        int(api.get("memory", False)),
        int(api.get("network", False)),
        int(api.get("registry", False)),
    ], dtype=torch.float)

    x = []
    for n in nodes:
        instr = n.get("instruction_count", 0)
        cc = n.get("cyclomatic_complexity", 1)
        pseudo_vec = pseudo_to_vec(n.get("pseudo_code", ""))
        node_feat = torch.cat([
            torch.tensor([instr, cc], dtype=torch.float),
            pseudo_vec,
            api_vec
        ])
        x.append(node_feat)

    edge_index = [[], []]
    for e in edges:
        if e["source"] in node_map and e["target"] in node_map:
            edge_index[0].append(node_map[e["source"]])
            edge_index[1].append(node_map[e["target"]])

    if len(x) == 0 or len(edge_index[0]) == 0:
        raise ValueError("Empty graph")

    return Data(
        x=torch.stack(x),
        edge_index=torch.tensor(edge_index, dtype=torch.long)
    )

# -------------------------
# GNN MODEL
# -------------------------
class GNN(nn.Module):
    def __init__(self, in_dim, hidden_dim=64, num_classes=2):
        super().__init__()
        self.conv1 = GCNConv(in_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, hidden_dim)
        self.lin1 = nn.Linear(hidden_dim, 32)
        self.lin2 = nn.Linear(32, num_classes)

    def forward(self, x, edge_index, batch):
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = self.conv2(x, edge_index)
        x = F.relu(x)
        x = global_mean_pool(x, batch)
        x = self.lin1(x)
        x = F.relu(x)
        return self.lin2(x)

# -------------------------
# MAIN PREDICTION FUNCTION
# -------------------------
def predict_json(json_file, model_path="model/gnn_model.pth"):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    sample_graph = json_to_graph(json_file)
    input_dim = sample_graph.x.shape[1]

    model = GNN(input_dim).to(device)
    model.load_state_dict(torch.load(model_path, map_location=device))
    model.eval()

    graph = sample_graph.to(device)
    graph.batch = torch.zeros(graph.x.size(0), dtype=torch.long).to(device)

    with torch.no_grad():
        logits = model(graph.x, graph.edge_index, graph.batch)
        probs = F.softmax(logits, dim=1).cpu().numpy()[0]
        pred = probs.argmax()

    # -------------------------
    # REPORT
    # -------------------------
    label_map = {0: "BENIGN", 1: "MALWARE-LIKE"}

    report = []
    report.append("\n" + "="*55)
    report.append("        MALWARE ANALYSIS REPORT (GNN)")
    report.append("="*55)
    report.append(f"File Analyzed        : {json_file}")
    report.append(f"Analysis Time        : {datetime.now()}")
    report.append(f"Total CFG Nodes      : {graph.x.size(0)}")
    report.append(f"Total CFG Edges      : {graph.edge_index.size(1)}")
    report.append("-"*55)
    report.append(f"Prediction Result    : {label_map[pred]}")
    report.append("Confidence Scores:")
    report.append(f"  - Benign           : {probs[0]*100:.2f}%")
    report.append(f"  - Malware-Like     : {probs[1]*100:.2f}%")
    report.append("-"*55)

    if pred == 1:
        report.append("⚠️ Verdict: The file shows malware-like behavior patterns.")
    else:
        report.append("✅ Verdict: The file appears benign.")

    report.append("="*55)

    final_report = "\n".join(report)
    print(final_report)

    return {
        "prediction": label_map[pred],
        "confidence_benign": float(probs[0]),
        "confidence_malware": float(probs[1]),
        "report_text": final_report
    }