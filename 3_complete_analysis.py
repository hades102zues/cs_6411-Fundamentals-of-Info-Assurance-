import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
import json
from scipy.spatial.distance import jaccard
from pathlib import Path


print("Loading one_hot_matrix.csv...")
df = pd.read_csv(Path("vault") / 'one_hot_matrix.csv')
print(f" Loaded {df.shape[0]} samples with {df.shape[1]} columns\n")

family_cols = ['AgentTesla', 'Dridex', 'Emotet', 'FormBook',
               'LokiBot', 'QakBot', 'RedLineStealer', 'TrickBot']
technique_cols = [col for col in df.columns if col.startswith(
    'T1')]# and not col.startswith('TA')]
tactic_cols = [col for col in df.columns if col.startswith('TA')]

print(f"Families: {len(family_cols)}")
print(f"Techniques: {len(technique_cols)}")
print(f"Tactics: {len(tactic_cols)}\n")

# ANALYSIS 1: Overall Technique Frequency

print("="*60)
print("ANALYSIS 1: Overall Technique Frequency")
print("="*60)

technique_counts = df[technique_cols].sum().sort_values(ascending=False)
print("\nTop 20 techniques across all samples:")
print(technique_counts.head(20))

# Save to CSV
technique_counts.to_csv(
    Path("Analysis") / 'output_technique_frequency.csv', header=['Count'])
print("\n Saved: output_technique_frequency.csv")

# Create bar chart
plt.figure(figsize=(12, 8))
technique_counts.head(20).plot(kind='barh', color='steelblue')
plt.xlabel('Frequency (Number of Samples)', fontsize=12)
plt.ylabel('ATT&CK Technique', fontsize=12)
plt.title('Top 20 ATT&CK Techniques Across All Malware Samples',
          fontsize=14, fontweight='bold')
plt.tight_layout()
plt.savefig(Path("Analysis") / 'figure1_top_techniques.png',
            dpi=300, bbox_inches='tight')
plt.close()
print(" Saved: figure1_top_techniques.png\n")

# ANALYSIS 2: Per-Family Technique Profiles
print("="*60)
print("ANALYSIS 2: Per-Family Technique Profiles")
print("="*60)

family_profiles = {}
for family in family_cols:
    family_samples = df[df[family] == 1]
    technique_counts_family = family_samples[technique_cols].sum()
    top5 = technique_counts_family.sort_values(ascending=False).head(5)
    family_profiles[family] = top5
    print(f"\n{family} (n={len(family_samples)} samples):")
    print(top5)

# Save to CSV
profiles_df = pd.DataFrame(family_profiles).T
profiles_df.to_csv(Path("Analysis") / 'output_family_profiles.csv')
print("\n Saved: output_family_profiles.csv\n")

# ANALYSIS 3: Family vs Technique Heatmap

print("="*60)
print("ANALYSIS 3: Creating Family vs Technique Heatmap")
print("="*60)

# Get top 20 techniques overall
top20_techniques = df[technique_cols].sum().sort_values(
    ascending=False).head(20).index

# Build matrix: rows=families, columns=top20 techniques
family_tech_matrix = []
for family in family_cols:
    family_samples = df[df[family] == 1]
    family_tech_matrix.append(family_samples[top20_techniques].sum())

heatmap_df = pd.DataFrame(
    family_tech_matrix, index=family_cols, columns=top20_techniques)

# Create heatmap
plt.figure(figsize=(16, 10))
sns.heatmap(heatmap_df, annot=True, fmt='d', cmap='YlOrRd', linewidths=0.5)
plt.title('Technique Frequency by Malware Family (Top 20 Techniques)',
          fontsize=16, fontweight='bold')
plt.xlabel('ATT&CK Techniques', fontsize=12)
plt.ylabel('Malware Families', fontsize=12)
plt.tight_layout()
plt.savefig(Path("Analysis") / 'figure2_family_heatmap.png',
            dpi=300, bbox_inches='tight')
plt.close()
print(" Saved: figure2_family_heatmap.png\n")

# ANALYSIS 4: Tactic Coverage
print("="*60)
print("ANALYSIS 4: Tactic Coverage Analysis")
print("="*60)

tactic_counts = df[tactic_cols].sum()
tactic_percentages = (tactic_counts / len(df)) * 100

# Map tactic IDs to names
tactic_names = {
    'TA0001': 'Initial Access',
    'TA0002': 'Execution',
    'TA0003': 'Persistence',
    'TA0004': 'Privilege Escalation',
    'TA0005': 'Defense Evasion',
    'TA0006': 'Credential Access',
    'TA0007': 'Discovery',
    'TA0008': 'Lateral Movement',
    'TA0009': 'Collection',
    'TA0010': 'Exfiltration',
    'TA0011': 'Command and Control',
    'TA0040': 'Impact',
    'TA0030': 'Collection'  # Alternative ID
}

tactic_results = pd.DataFrame({
    'Tactic_ID': tactic_counts.index,
    'Count': tactic_counts.values,
    'Percentage': tactic_percentages.values
})
tactic_results['Tactic_Name'] = tactic_results['Tactic_ID'].map(tactic_names)
tactic_results = tactic_results.sort_values('Percentage', ascending=False)

print("\nTactic Coverage:")
print(tactic_results.to_string(index=False))

tactic_results.to_csv(
    Path("Analysis") / 'output_tactic_coverage.csv', index=False)
print("\n Saved: output_tactic_coverage.csv\n")

# ANALYSIS 5: Jaccard Similarity
print("="*60)
print("ANALYSIS 5: Jaccard Similarity Between Families")
print("="*60)

# Create binary technique presence per family
family_vectors = {}
for family in family_cols:
    family_samples = df[df[family] == 1]
    # 1 if technique appears in any sample, 0 otherwise
    family_vectors[family] = (
        family_samples[technique_cols].sum() > 0).astype(int)

# Compute pairwise Jaccard similarity
similarity_matrix = []
for fam1 in family_cols:
    row = []
    for fam2 in family_cols:
        vec1 = family_vectors[fam1].values
        vec2 = family_vectors[fam2].values
        intersection = np.sum(vec1 & vec2)
        union = np.sum(vec1 | vec2)
        jaccard_sim = intersection / union if union > 0 else 0
        row.append(jaccard_sim)
    similarity_matrix.append(row)

similarity_df = pd.DataFrame(
    similarity_matrix, index=family_cols, columns=family_cols)

print("\nJaccard Similarity Matrix:")
print(similarity_df.round(3))

similarity_df.to_csv(Path("Analysis") / 'output_jaccard_similarity.csv')
print("\n Saved: output_jaccard_similarity.csv")

# Create similarity heatmap
plt.figure(figsize=(12, 10))
sns.heatmap(similarity_df, annot=True, fmt='.3f', cmap='Blues',
            xticklabels=family_cols, yticklabels=family_cols,
            vmin=0, vmax=1, linewidths=0.5)
plt.title('Jaccard Similarity Between Malware Families\n(Based on Shared Techniques)',
          fontsize=16, fontweight='bold')
plt.xlabel('Malware Family', fontsize=12)
plt.ylabel('Malware Family', fontsize=12)
plt.tight_layout()
plt.savefig(Path("Analysis") / 'figure3_jaccard_similarity.png',
            dpi=300, bbox_inches='tight')
plt.close()
print(" Saved: figure3_jaccard_similarity.png\n")

# ANALYSIS 6: ATT&CK Navigator Layer

print("="*60)
print("ANALYSIS 6: Generating ATT&CK Navigator Layer")
print("="*60)

# Get all technique counts including sub-techniques
all_technique_counts = df[technique_cols].sum().to_dict()

# Build Navigator layer
techniques_list = []
for tech_id, count in all_technique_counts.items():
    if count > 0:
        techniques_list.append({
            "techniqueID": tech_id,
            "score": int(count),
            "comment": f"Observed in {int(count)} samples ({int(count/len(df)*100)}%)"
        })

layer = {
    "name": "Malware Behavior Analysis - 8 Families (228 Samples)",
    "versions": {
        "attack": "14",
        "navigator": "4.9",
        "layer": "4.5"
    },
    "domain": "enterprise-attack",
    "description": "ATT&CK techniques mapped from VirusTotal behavioral analysis across AgentTesla, Dridex, Emotet, FormBook, LokiBot, QakBot, RedLineStealer, and TrickBot families",
    "techniques": techniques_list,
    "gradient": {
        "colors": ["#ffffff", "#ff6666"],
        "minValue": 0,
        "maxValue": int(max(all_technique_counts.values()))
    },
    "legendItems": [],
    "showTacticRowBackground": True,
    "tacticRowBackground": "#dddddd"
}

with open(Path("ATT&CK Navigator") / 'attack_navigator_layer.json', 'w') as f:
    json.dump(layer, f, indent=2)

print(f" Navigator layer created with {len(techniques_list)} techniques!")
print(" Saved: attack_navigator_layer.json")

# SUMMARY
print("\nGenerated files:")
print("  CSV Files:")
print("    - output_technique_frequency.csv")
print("    - output_family_profiles.csv")
print("    - output_tactic_coverage.csv")
print("    - output_jaccard_similarity.csv")
print("\n  Figures:")
print("    - figure1_top_techniques.png")
print("    - figure2_family_heatmap.png")
print("    - figure3_jaccard_similarity.png")
print("\n  Navigator:")
print("    - attack_navigator_layer.json")
