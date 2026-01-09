"""
Network Traffic Analysis - Main Script
Authors: Farid Valiyev and Toghrul Mardiyev

Demonstrates programmatic usage of the analysis utilities.
Run: python src/main.py
"""

import pandas as pd
from pathlib import Path

# Import utilities from same directory
from utils import (
    preprocess_data,
    create_network_graph,
    calculate_graph_metrics,
    visualize_network_graph,
    plot_degree_distribution,
    analyze_port_distribution,
    get_attack_summary,
    print_graph_summary
)


def main():
    """Main analysis pipeline"""

    print("=" * 70)
    print("NETWORK TRAFFIC ANALYSIS - DoS ATTACK DETECTION")
    print("=" * 70)
    print()

    # 1. Load data
    print("Step 1: Loading data...")
    data_path = Path('../data/network_traffic.csv')

    if not data_path.exists():
        print(f"❌ Data file not found: {data_path}")
        print("   Place your CSV in data/network_traffic.csv")
        return

    try:
        df = pd.read_csv(data_path)
        print(f"✅ Loaded: {df.shape}")
        print(f"   Columns: {list(df.columns)[:5]}...")
    except Exception as e:
        print(f"❌ Error: {e}")
        return

    # 2. Preprocess
    print("\nStep 2: Preprocessing...")
    df = preprocess_data(df)
    print(f"✅ Preprocessed: {df.shape}")

    # 3. Basic stats
    print("\nStep 3: Basic statistics...")
    print(f"  Total records: {len(df):,}")
    if 'proto' in df.columns:
        print(f"  Protocols: {df['proto'].value_counts().to_dict()}")

    # 4. Port analysis
    if 'dport' in df.columns:
        print("\nStep 4: Port analysis...")
        port_counts = analyze_port_distribution(df, focus_port=80)

    # 5. Create graph
    print("\nStep 5: Creating network graph...")
    G = create_network_graph(df, sample_size=5000, directed=True)
    print_graph_summary(G)

    # 6. Graph metrics
    print("\nStep 6: Calculating metrics...")
    metrics = calculate_graph_metrics(G)

    print("\nTop 5 Targeted IPs:")
    for ip, deg in metrics['top_targets'][:5]:
        print(f"  {ip:20s} - {deg:4d} connections")

    print("\nTop 5 Active Sources:")
    for ip, deg in metrics['top_sources'][:5]:
        print(f"  {ip:20s} - {deg:4d} connections")

    # 7. Visualizations
    print("\nStep 7: Creating visualizations...")
    if G.number_of_nodes() > 100:
        print("  Visualizing top 50 nodes...")
        degrees = dict(G.degree())
        top_nodes = sorted(degrees.items(), key=lambda x: x[1], reverse=True)[:50]
        G_viz = G.subgraph([n for n, _ in top_nodes])
        visualize_network_graph(G_viz, layout='spring')
    else:
        visualize_network_graph(G, layout='spring')

    plot_degree_distribution(G)

    # 8. Attack summary
    if 'category' in df.columns or 'subcategory' in df.columns:
        print("\nStep 8: Attack summary...")
        summary = get_attack_summary(df)
        if 'category_counts' in summary:
            print("\nCategories:")
            for cat, count in summary['category_counts'].items():
                print(f"  {cat}: {count:,}")

    print("\n" + "=" * 70)
    print("ANALYSIS COMPLETE!")
    print("=" * 70)


if __name__ == "__main__":
    main()
