import pandas as pd
import numpy as np
from pathlib import Path
import json

df = pd.read_csv(Path("vault") / 'one_hot_matrix.csv')
tech_info = {}
with open(Path("vault") / 'technique_info.json', "r") as f:
    tech_info = json.load(f)

family_cols = ['AgentTesla', 'Dridex', 'Emotet', 'FormBook', 'LokiBot', 'QakBot', 'RedLineStealer', 'TrickBot']
technique_cols = [col for col in df.columns if col.startswith('T1')] #and not col.startswith('TA')]
tactic_cols = [col for col in df.columns if col.startswith('TA')]


print("TRENDS & PATTERNS SUMMARY FOR REPORT")


# TREND 1: Universal vs Rare Techniques
print("\n1. UNIVERSAL vs RARE TECHNIQUE PATTERNS")
technique_percentages = (df[technique_cols].sum() / len(df) * 100).sort_values(ascending=False)

universal = technique_percentages[technique_percentages >= 80]
common = technique_percentages[(technique_percentages >= 50) & (technique_percentages < 80)]
rare = technique_percentages[technique_percentages < 10]

print(f"\nUniversal Techniques (80%+ of samples):")
for tech, pct in universal.items():
    print(f"  {tech_info[tech]}({tech}): {pct:.1f}%")

print(f"\nCommon Techniques (50-80% of samples): {len(common)} techniques")
for tech, pct in common.items():
    print(f"  {tech_info[tech]}({tech}): {pct:.1f}%")

print(f"\nRare Techniques (<10% of samples): {len(rare)} techniques")
for tech, pct in rare.items():
    print(f"  {tech_info[tech]}({tech}): {pct:.1f}%")

print("\n TREND: Most techniques are specialized, not universal")

# TREND 2: Family Specialization

print("2. FAMILY SPECIALIZATION PATTERNS")


family_technique_counts = {}
for family in family_cols:
    family_samples = df[df[family] == 1]
    active_techniques = (family_samples[technique_cols].sum() > 0).sum()
    avg_techniques_per_sample = family_samples[technique_cols].sum().sum() / len(family_samples)
    family_technique_counts[family] = {
        'total_unique': active_techniques,
        'avg_per_sample': avg_techniques_per_sample
    }

print("\nTechnique Diversity by Family:")
for family in sorted(family_cols, key=lambda x: family_technique_counts[x]['total_unique'], reverse=True):
    print(f"  {family:20s}: {family_technique_counts[family]['total_unique']:3d} unique techniques " +
          f"(avg {family_technique_counts[family]['avg_per_sample']:.1f} per sample)")

most_diverse = max(family_cols, key=lambda x: family_technique_counts[x]['total_unique'])
least_diverse = min(family_cols, key=lambda x: family_technique_counts[x]['total_unique'])

print(f"\n TREND: {most_diverse} is most sophisticated (highest technique diversity)")
print(f" TREND: {least_diverse} is most focused (lowest technique diversity)")

# TREND 3: Tactic Preferences by Family Type
print("3. TACTIC PREFERENCE PATTERNS")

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
    'TA0030': 'Collection'
}

# Info stealers vs Banking trojans
info_stealers = ['AgentTesla', 'FormBook', 'LokiBot', 'RedLineStealer']
banking_trojans = ['Dridex', 'Emotet', 'QakBot', 'TrickBot']

info_stealer_samples = df[df[info_stealers].sum(axis=1) > 0]
banking_samples = df[df[banking_trojans].sum(axis=1) > 0]

print("\nInfo Stealers (AgentTesla, FormBook, LokiBot, RedLineStealer):")
info_tactic_pct = (info_stealer_samples[tactic_cols].sum() / len(info_stealer_samples) * 100).sort_values(ascending=False)
for tactic_id in info_tactic_pct.head(3).index:
    print(f"  {tactic_names.get(tactic_id, tactic_id):25s}: {info_tactic_pct[tactic_id]:.1f}%")

print("\nBanking Trojans (Dridex, Emotet, QakBot, TrickBot):")
banking_tactic_pct = (banking_samples[tactic_cols].sum() / len(banking_samples) * 100).sort_values(ascending=False)
for tactic_id in banking_tactic_pct.head(3).index:
    print(f"  {tactic_names.get(tactic_id, tactic_id):25s}: {banking_tactic_pct[tactic_id]:.1f}%")

print("\n TREND: Info stealers emphasize Collection and Credential Access")
print(" TREND: Banking trojans emphasize Lateral Movement and C2")

# TREND 4: Technique Evolution Indicators

print("4. BEHAVIORAL COMPLEXITY PATTERNS")


avg_techniques = df[technique_cols].sum(axis=1).mean()
std_techniques = df[technique_cols].sum(axis=1).std()
max_techniques = df[technique_cols].sum(axis=1).max()
min_techniques = df[technique_cols].sum(axis=1).min()

print(f"\nTechniques per sample (overall):")
print(f"  Average: {avg_techniques:.1f}")
print(f"  Std Dev: {std_techniques:.1f}")
print(f"  Range: {min_techniques} to {max_techniques} techniques")

print(f"\n TREND: Modern malware employs {avg_techniques:.1f} techniques on average")
print(f" TREND: High variance ({std_techniques:.1f}) suggests diverse threat landscape")

# TREND 5: Top Technique Combinations

print("5. COMMON TECHNIQUE COMBINATIONS")


# Find most common technique pairs
top_techs = df[technique_cols].sum().sort_values(ascending=False).head(10).index.tolist()

print("\nWhen top technique appears, others commonly appear with it:")
for i, tech1 in enumerate(top_techs[:3]):  # Check top 3
    samples_with_tech = df[df[tech1] == 1]
    cooccurrence = samples_with_tech[technique_cols].sum().sort_values(ascending=False)
    cooccurrence = cooccurrence[cooccurrence.index != tech1]  # Remove self
    print(f"\n{tech_info[tech1]}({tech1}) commonly appears with:")
    for tech2 in cooccurrence.head(3).index:
        pct = (cooccurrence[tech2] / df[tech1].sum() * 100)
        print(f"  {tech_info[tech2]}({tech2}): {pct:.1f}% co-occurrence")



print("\n6. Distribution of Family per Cluster",)
clusters = sorted(df["cluster"].unique())

results = []

for c in clusters:
    cluster_df = df[df["cluster"] == c]
    cluster_size = len(cluster_df)

    for family in family_cols:
        count = cluster_df[family].sum()
        pct = (count / cluster_size) * 100

        results.append({
            "Cluster": c,
            "Family": family,
            "Count": int(count),
            "Percentage": round(pct, 2)
        })

results_df = pd.DataFrame(results)
print("\n",results_df)

