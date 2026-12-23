#!/usr/bin/env python3
"""Verify Dify DSL YAML syntax, graph referential integrity, and GLM-5.4 configuration."""
import glob
import os
import sys
import yaml

WORKFLOW_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "dify-workflows")

def verify_workflow(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        doc = yaml.safe_load(f)

    assert isinstance(doc, dict), f"{path}: top-level YAML must be a mapping"
    assert doc.get("kind") == "app", f"{path}: kind must be 'app'"
    assert "app" in doc and "workflow" in doc, f"{path}: missing 'app' or 'workflow'"
    graph = doc["workflow"]["graph"]
    nodes = graph["nodes"]
    edges = graph["edges"]

    node_ids = {n["id"] for n in nodes}
    assert len(node_ids) == len(nodes), f"{path}: duplicate node IDs"
    assert len(nodes) >= 5, f"{path}: expected at least 5 workflow nodes"

    for edge in edges:
        assert edge["source"] in node_ids, f"{path}: edge {edge['id']} references unknown source {edge['source']}"
        assert edge["target"] in node_ids, f"{path}: edge {edge['id']} references unknown target {edge['target']}"

    glm_nodes = [
        n["id"]
        for n in nodes
        if isinstance(n.get("data", {}).get("model"), dict)
        and n["data"]["model"].get("name") == "glm-5.4"
    ]
    assert len(glm_nodes) >= 1, f"{path}: must configure at least one glm-5.4 model node"

    # Ensure no real secrets leaked
    raw_text = open(path, "r", encoding="utf-8").read()
    for forbidden in ("sk-live-", "ghp_", "xoxb-"):
        assert forbidden not in raw_text, f"{path}: suspicious secret pattern detected"

    return {
        "file": os.path.basename(path),
        "mode": doc["app"]["mode"],
        "nodes": len(nodes),
        "edges": len(edges),
        "glm54_nodes": glm_nodes,
    }

def main() -> int:
    paths = sorted(glob.glob(os.path.join(WORKFLOW_DIR, "*.yml")))
    if len(paths) != 3:
        print(f"ERROR: Expected 3 YAML files in {WORKFLOW_DIR}, found {len(paths)}", file=sys.stderr)
        return 1
    results = []
    for p in paths:
        results.append(verify_workflow(p))
    for r in results:
        print(f"PASS {r['file']} | mode={r['mode']} | nodes={r['nodes']} | edges={r['edges']} | glm-5.4={','.join(r['glm54_nodes'])}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
