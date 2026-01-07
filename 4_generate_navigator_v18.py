import pandas as pd
import json
from pathlib import Path

df = pd.read_csv(Path("vault") / 'one_hot_matrix.csv')

technique_cols = [col for col in df.columns if col.startswith(
    'T1')]# and not col.startswith('TA')]

all_technique_counts = df[technique_cols].sum().to_dict()

techniques_list = []
for tech_id, count in all_technique_counts.items():
    if count > 0:
        techniques_list.append({
            "techniqueID": tech_id,
            "score": int(count),
            "comment": f"Observed in {int(count)} samples ({int(count/len(df)*100)}%)"
        })

# Updated layer structure for v18
layer = {
    "name": "Malware Behavior Analysis - 8 Families",
    "versions": {
        "attack": "18",  # UPDATED TO v18
        "navigator": "5.1",  # Latest Navigator version
        "layer": "4.5"
    },
    "domain": "enterprise-attack",
    "description": "ATT&CK techniques mapped from VirusTotal behavioral analysis across AgentTesla, Dridex, Emotet, FormBook, LokiBot, QakBot, RedLineStealer, and TrickBot families. Dataset: 301 samples analyzed via public VirusTotal API and MalwareBazaar hashes. Analysis conducted November 2025.",
    "techniques": techniques_list,
    "gradient": {
        "colors": ["#ffffff", "#ff6666"],
        "minValue": 0,
        "maxValue": int(max(all_technique_counts.values()))
    },
    "legendItems": [],
    "showTacticRowBackground": True,
    "tacticRowBackground": "#dddddd",
    "selectTechniquesAcrossTactics": True
}

# Save the updated layer
with open(Path("ATT&CK Navigator") / 'attack_navigator_layer_v18.json', 'w') as f:
    json.dump(layer, f, indent=2)
