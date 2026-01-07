"""
Enhanced t-SNE Visualization with Better Clarity
Makes cluster boundaries and patterns more visible
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.manifold import TSNE
from sklearn.metrics import pairwise_distances
from matplotlib.patches import Ellipse
import matplotlib.patches as mpatches
from pathlib import Path

sns.set_style("whitegrid")


def load_data(csv_file):
    """Load the pre-clustered data."""
    df = pd.read_csv(csv_file)
    
    feature_cols = [col for col in df.columns 
                   if col.startswith('T') and col not in ['TrickBot']]
    
    X = df[feature_cols].values
    cluster_labels = df['cluster'].values
    
    family_labels = []
    family_cols = ['AgentTesla', 'Dridex', 'Emotet', 'FormBook', 
                   'LokiBot', 'QakBot', 'RedLineStealer', 'TrickBot']
    for idx, row in df.iterrows():
        for family in family_cols:
            if row[family] == 1:
                family_labels.append(family)
                break
    
    return X, cluster_labels, family_labels, df


def plot_enhanced_tsne_cluster_view(X, cluster_labels, df, output_dir):
    """Create enhanced t-SNE with cluster boundaries and labels."""
    print("\nGenerating t-SNE coordinates...")
    tsne = TSNE(n_components=2, random_state=42, perplexity=30, metric='jaccard')
    X_2d = tsne.fit_transform(X)
    
    fig, ax = plt.subplots(figsize=(16, 12))
    
    cluster_colors = {0: '#3498db', 1: '#e74c3c', 2: '#e91e63', 3: '#00bcd4'}
    cluster_names_map = {}
    for cluster_id in sorted(np.unique(cluster_labels)):
        cluster_rows = df[df['cluster'] == cluster_id]
        if len(cluster_rows) > 0:
            cluster_names_map[cluster_id] = cluster_rows['cluster_name'].iloc[0]
        else:
            cluster_names_map[cluster_id] = f"Cluster {cluster_id}"
    
    for cluster_id in sorted(np.unique(cluster_labels)):
        mask = cluster_labels == cluster_id
        cluster_points = X_2d[mask]
        
        ax.scatter(cluster_points[:, 0], cluster_points[:, 1],
                  c=cluster_colors[cluster_id], s=150, alpha=0.6,
                  edgecolors='black', linewidth=1,
                  label=f'C{cluster_id}: {cluster_names_map[cluster_id][:30]}...')
        
        centroid = cluster_points.mean(axis=0)
        
        cov_matrix = np.cov(cluster_points.T)
        eigenvalues, eigenvectors = np.linalg.eig(cov_matrix)
        angle = np.degrees(np.arctan2(eigenvectors[1, 0], eigenvectors[0, 0]))
        width, height = 2 * 2 * np.sqrt(eigenvalues)
        
        ellipse = Ellipse(centroid, width, height, angle=angle,
                         facecolor=cluster_colors[cluster_id], alpha=0.15,
                         edgecolor=cluster_colors[cluster_id], linewidth=2, linestyle='--')
        ax.add_patch(ellipse)
        
        ax.scatter(centroid[0], centroid[1], c='red', s=600, marker='X',
                  edgecolors='black', linewidths=3, zorder=10)
        
        ax.annotate(f'Cluster {cluster_id}\n({mask.sum()} samples)',
                   xy=centroid, xytext=(10, 10), textcoords='offset points',
                   fontsize=12, fontweight='bold',
                   bbox=dict(boxstyle='round,pad=0.5', facecolor=cluster_colors[cluster_id], alpha=0.7),
                   arrowprops=dict(arrowstyle='->', connectionstyle='arc3,rad=0', lw=2))
    
    ax.set_xlabel('t-SNE Dimension 1', fontsize=16, fontweight='bold')
    ax.set_ylabel('t-SNE Dimension 2', fontsize=16, fontweight='bold')
    ax.set_title('Malware Behavioral Clusters (t-SNE Projection)\nShaded regions show cluster boundaries',
                fontsize=18, fontweight='bold', pad=20)
    
    ax.legend(loc='upper left', fontsize=11, framealpha=0.9, title='Clusters', title_fontsize=12)
    ax.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f'{output_dir}/tsne_enhanced_clusters.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    print(f"Enhanced cluster view saved to {output_dir}/tsne_enhanced_clusters.png")


def plot_enhanced_tsne_family_view(X, family_labels, output_dir):
    """Create enhanced t-SNE colored by family with better visibility."""
    print("\nGenerating family-colored t-SNE...")
    tsne = TSNE(n_components=2, random_state=42, perplexity=30, metric='jaccard')
    X_2d = tsne.fit_transform(X)
    
    fig, ax = plt.subplots(figsize=(16, 12))
    
    unique_families = sorted(set(family_labels))
    family_colors = plt.cm.Set1(np.linspace(0, 1, len(unique_families)))
    family_to_color = {family: color for family, color in zip(unique_families, family_colors)}
    
    for family in unique_families:
        mask = np.array([f == family for f in family_labels])
        family_points = X_2d[mask]
        
        ax.scatter(family_points[:, 0], family_points[:, 1],
                  c=[family_to_color[family]], s=150, alpha=0.7,
                  edgecolors='black', linewidth=1, label=family)
    
    ax.set_xlabel('t-SNE Dimension 1', fontsize=16, fontweight='bold')
    ax.set_ylabel('t-SNE Dimension 2', fontsize=16, fontweight='bold')
    ax.set_title('Malware Family Distribution (t-SNE Projection)\nColored by actual malware family',
                fontsize=18, fontweight='bold', pad=20)
    
    ax.legend(loc='upper right', fontsize=12, framealpha=0.9, title='Malware Family',
             title_fontsize=13, ncol=2)
    ax.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f'{output_dir}/tsne_enhanced_families.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    print(f"Enhanced family view saved to {output_dir}/tsne_enhanced_families.png")


def plot_cluster_comparison_grid(X, cluster_labels, family_labels, df, output_dir):
    """Create 4-panel comparison showing each cluster separately."""
    print("\nGenerating cluster comparison grid...")
    tsne = TSNE(n_components=2, random_state=42, perplexity=30, metric='jaccard')
    X_2d = tsne.fit_transform(X)
    
    fig, axes = plt.subplots(2, 2, figsize=(20, 16))
    axes = axes.flatten()
    
    cluster_colors = {0: '#3498db', 1: '#e74c3c', 2: '#e91e63', 3: '#00bcd4'}
    
    for idx, cluster_id in enumerate(sorted(np.unique(cluster_labels))):
        ax = axes[idx]
        
        mask = cluster_labels == cluster_id
        
        ax.scatter(X_2d[~mask, 0], X_2d[~mask, 1], c='lightgray', s=50,
                  alpha=0.3, edgecolors='none', label='Other clusters')
        
        cluster_points = X_2d[mask]
        ax.scatter(cluster_points[:, 0], cluster_points[:, 1],
                  c=cluster_colors[cluster_id], s=200, alpha=0.8,
                  edgecolors='black', linewidth=1.5,
                  label=f'Cluster {cluster_id} (n={mask.sum()})')
        
        centroid = cluster_points.mean(axis=0)
        ax.scatter(centroid[0], centroid[1], c='red', s=800, marker='X',
                  edgecolors='black', linewidths=3, zorder=10, label='Centroid')
        
        cluster_rows = df[df['cluster'] == cluster_id]
        if len(cluster_rows) > 0:
            cluster_name = cluster_rows['cluster_name'].iloc[0]
        else:
            cluster_name = f"Cluster {cluster_id}"
        
        ax.set_title(f'Cluster {cluster_id}: {cluster_name}\n({mask.sum()} samples)',
                    fontsize=14, fontweight='bold')
        ax.set_xlabel('t-SNE Dimension 1', fontsize=12)
        ax.set_ylabel('t-SNE Dimension 2', fontsize=12)
        ax.legend(loc='best', fontsize=10)
        ax.grid(True, alpha=0.3)
    
    plt.suptitle('Individual Cluster Views', fontsize=18, fontweight='bold', y=0.995)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/tsne_cluster_grid.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    print(f"Cluster grid view saved to {output_dir}/tsne_cluster_grid.png")


def create_cluster_statistics_table(df, cluster_labels, family_labels, output_dir):
    """Create detailed statistics table."""
    stats_data = []
    
    family_cols = ['AgentTesla', 'Dridex', 'Emotet', 'FormBook', 
                   'LokiBot', 'QakBot', 'RedLineStealer', 'TrickBot']
    
    for cluster_id in sorted(np.unique(cluster_labels)):
        mask = cluster_labels == cluster_id
        cluster_df = df[mask]
        
        cluster_name = cluster_df['cluster_name'].iloc[0] if len(cluster_df) > 0 else f"Cluster {cluster_id}"
        
        family_counts = {family: cluster_df[family].sum() for family in family_cols}
        top_family = max(family_counts, key=family_counts.get)
        top_family_pct = (family_counts[top_family] / mask.sum() * 100)
        
        stats_data.append({
            'Cluster ID': cluster_id,
            'Name': cluster_name,
            'Total Samples': int(mask.sum()),
            'Dominant Family': top_family,
            'Dominant %': f"{top_family_pct:.1f}%",
            'Family Diversity': len([f for f in family_counts.values() if f > 0])
        })
    
    stats_df = pd.DataFrame(stats_data)
    stats_df.to_csv(f'{output_dir}/cluster_statistics.csv', index=False)
    
    print("\nCluster Statistics:")
    print(stats_df.to_string(index=False))
    print(f"\nStatistics saved to {output_dir}/cluster_statistics.csv")


def main():
    output_dir = "Clustering"
    
    print("="*70)
    print("Enhanced t-SNE Visualization Generator")
    print("="*70)
    
    print("\nLoading data...")
    X, cluster_labels, family_labels, df = load_data(Path("vault") / 'one_hot_matrix.csv')
    
    print(f"Loaded {len(X)} samples")
    print(f"Number of clusters: {len(np.unique(cluster_labels))}")
    print(f"Number of families: {len(set(family_labels))}")
    
    plot_enhanced_tsne_cluster_view(X, cluster_labels, df, output_dir)
    plot_enhanced_tsne_family_view(X, family_labels, output_dir)
    plot_cluster_comparison_grid(X, cluster_labels, family_labels, df, output_dir)
    create_cluster_statistics_table(df, cluster_labels, family_labels, output_dir)
    
    print("\n" + "="*70)
    print("Visualization Complete")
    print("="*70)
    print("\nGenerated files:")
    print("  - tsne_enhanced_clusters.png  (clusters with boundaries)")
    print("  - tsne_enhanced_families.png  (colored by family)")
    print("  - tsne_cluster_grid.png       (4-panel individual views)")
    print("  - cluster_statistics.csv      (detailed stats)")


if __name__ == "__main__":
    main()
