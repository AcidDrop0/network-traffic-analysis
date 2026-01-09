"""
Network Traffic Analysis Utilities
Authors: Farid Valiyev and Toghrul Mardiyev

Reusable functions for network traffic analysis and DoS attack detection.
"""

import pandas as pd
import numpy as np
import networkx as nx
import matplotlib.pyplot as plt
import seaborn as sns


def preprocess_data(df):
    """
    Preprocess network traffic dataset.

    Parameters:
    -----------
    df : pandas.DataFrame
        Raw network traffic data

    Returns:
    --------
    pandas.DataFrame
        Preprocessed data
    """
    df_clean = df.copy()

    # Convert ports to numeric
    if 'sport' in df_clean.columns:
        df_clean['sport'] = pd.to_numeric(df_clean['sport'], errors='coerce')
    if 'dport' in df_clean.columns:
        df_clean['dport'] = pd.to_numeric(df_clean['dport'], errors='coerce')

    # Ensure protocol is string
    if 'proto' in df_clean.columns:
        df_clean['proto'] = df_clean['proto'].astype(str)

    # Remove rows with missing critical data
    if 'saddr' in df_clean.columns and 'daddr' in df_clean.columns:
        df_clean = df_clean.dropna(subset=['saddr', 'daddr'])

    return df_clean


def create_network_graph(df, sample_size=None, directed=True):
    """
    Create network graph from traffic data.

    Parameters:
    -----------
    df : pandas.DataFrame
        Network traffic data with 'saddr' and 'daddr'
    sample_size : int, optional
        Number of rows to sample
    directed : bool, default=True
        Create directed graph

    Returns:
    --------
    networkx.Graph or networkx.DiGraph
        Network graph
    """
    # Sample if specified
    if sample_size and sample_size < len(df):
        df_sample = df.sample(n=sample_size, random_state=42)
        print(f"Using sample of {sample_size:,} connections")
    else:
        df_sample = df
        print(f"Using all {len(df):,} connections")

    # Create graph
    G = nx.DiGraph() if directed else nx.Graph()

    # Add edges
    for _, row in df_sample.iterrows():
        attrs = {}
        if 'proto' in row:
            attrs['proto'] = row['proto']
        if 'sport' in row:
            attrs['sport'] = row['sport']
        if 'dport' in row:
            attrs['dport'] = row['dport']

        G.add_edge(row['saddr'], row['daddr'], **attrs)

    return G


def calculate_graph_metrics(G):
    """
    Calculate key network graph metrics.

    Parameters:
    -----------
    G : networkx.Graph or networkx.DiGraph
        Network graph

    Returns:
    --------
    dict
        Dictionary with graph metrics
    """
    metrics = {}

    metrics['num_nodes'] = G.number_of_nodes()
    metrics['num_edges'] = G.number_of_edges()
    metrics['density'] = nx.density(G)

    if G.is_directed():
        in_deg = dict(G.in_degree())
        out_deg = dict(G.out_degree())

        metrics['top_targets'] = sorted(in_deg.items(), 
                                       key=lambda x: x[1], reverse=True)[:10]
        metrics['top_sources'] = sorted(out_deg.items(), 
                                       key=lambda x: x[1], reverse=True)[:10]
        metrics['avg_in_degree'] = np.mean(list(in_deg.values()))
        metrics['avg_out_degree'] = np.mean(list(out_deg.values()))
    else:
        deg = dict(G.degree())
        metrics['top_nodes'] = sorted(deg.items(), 
                                      key=lambda x: x[1], reverse=True)[:10]
        metrics['avg_degree'] = np.mean(list(deg.values()))

    if G.is_directed():
        metrics['num_weakly_connected'] = nx.number_weakly_connected_components(G)
        metrics['num_strongly_connected'] = nx.number_strongly_connected_components(G)
    else:
        metrics['num_connected'] = nx.number_connected_components(G)

    return metrics


def visualize_network_graph(G, layout='spring', node_size_factor=50,
                            figsize=(16, 12), title=None, label_threshold=10):
    """
    Visualize network graph.

    Parameters:
    -----------
    G : networkx.Graph or networkx.DiGraph
        Network graph
    layout : str
        Layout algorithm ('spring', 'circular', 'kamada_kawai')
    node_size_factor : int
        Node size scaling factor
    figsize : tuple
        Figure size
    title : str, optional
        Plot title
    label_threshold : int
        Only label nodes with degree > threshold
    """
    plt.figure(figsize=figsize)

    # Choose layout
    if layout == 'spring':
        pos = nx.spring_layout(G, k=0.5, iterations=50, seed=42)
    elif layout == 'circular':
        pos = nx.circular_layout(G)
    elif layout == 'kamada_kawai':
        pos = nx.kamada_kawai_layout(G)
    else:
        pos = nx.spring_layout(G, seed=42)

    # Node sizes based on degree
    node_degrees = dict(G.degree())
    node_sizes = [node_degrees[node] * node_size_factor for node in G.nodes()]

    # Draw nodes
    nx.draw_networkx_nodes(G, pos, node_size=node_sizes,
                          node_color='lightblue', alpha=0.7,
                          edgecolors='black', linewidths=0.5)

    # Draw edges
    if G.is_directed():
        nx.draw_networkx_edges(G, pos, alpha=0.2, arrows=True,
                              arrowsize=10, edge_color='gray', width=0.5)
    else:
        nx.draw_networkx_edges(G, pos, alpha=0.2,
                              edge_color='gray', width=0.5)

    # Label high-degree nodes only
    high_degree = {n: n for n, d in node_degrees.items() if d > label_threshold}
    nx.draw_networkx_labels(G, pos, labels=high_degree,
                           font_size=8, font_weight='bold')

    if title is None:
        title = 'Network Traffic Graph (IP Addresses as Nodes)'
    plt.title(title, fontsize=16, fontweight='bold', pad=20)

    plt.axis('off')
    plt.tight_layout()
    plt.show()


def plot_degree_distribution(G, figsize=(18, 5)):
    """
    Plot degree distribution.

    Parameters:
    -----------
    G : networkx.Graph or networkx.DiGraph
        Network graph
    figsize : tuple
        Figure size
    """
    if G.is_directed():
        fig, axes = plt.subplots(1, 3, figsize=figsize)

        degrees = [G.degree(n) for n in G.nodes()]
        in_degrees = [G.in_degree(n) for n in G.nodes()]
        out_degrees = [G.out_degree(n) for n in G.nodes()]

        # Total degree
        axes[0].hist(degrees, bins=50, color='steelblue', 
                    edgecolor='black', alpha=0.7)
        axes[0].set_xlabel('Degree')
        axes[0].set_ylabel('Frequency (log)')
        axes[0].set_title('Total Degree', fontweight='bold')
        axes[0].set_yscale('log')
        axes[0].grid(axis='y', alpha=0.5)

        # In-degree
        axes[1].hist(in_degrees, bins=50, color='lightcoral',
                    edgecolor='black', alpha=0.7)
        axes[1].set_xlabel('In-Degree')
        axes[1].set_ylabel('Frequency (log)')
        axes[1].set_title('In-Degree', fontweight='bold')
        axes[1].set_yscale('log')
        axes[1].grid(axis='y', alpha=0.5)

        # Out-degree
        axes[2].hist(out_degrees, bins=50, color='lightgreen',
                    edgecolor='black', alpha=0.7)
        axes[2].set_xlabel('Out-Degree')
        axes[2].set_ylabel('Frequency (log)')
        axes[2].set_title('Out-Degree', fontweight='bold')
        axes[2].set_yscale('log')
        axes[2].grid(axis='y', alpha=0.5)
    else:
        fig, ax = plt.subplots(1, 1, figsize=(8, 5))
        degrees = [G.degree(n) for n in G.nodes()]

        ax.hist(degrees, bins=50, color='steelblue',
               edgecolor='black', alpha=0.7)
        ax.set_xlabel('Degree')
        ax.set_ylabel('Frequency (log)')
        ax.set_title('Degree Distribution', fontweight='bold')
        ax.set_yscale('log')
        ax.grid(axis='y', alpha=0.5)

    plt.tight_layout()
    plt.show()


def analyze_port_distribution(df, port_column='dport', focus_port=80, figsize=(10, 8)):
    """
    Analyze and visualize port distribution.

    Parameters:
    -----------
    df : pandas.DataFrame
        Network traffic data
    port_column : str
        Column with port numbers
    focus_port : int
        Port to highlight
    figsize : tuple
        Figure size

    Returns:
    --------
    pandas.Series
        Port counts
    """
    port_counts = df[port_column].value_counts()

    focus_count = port_counts.get(focus_port, 0)
    other_count = port_counts.sum() - focus_count

    # Pie chart
    plt.figure(figsize=figsize)
    labels = [f'Port {focus_port}', 'Other Ports']
    sizes = [focus_count, other_count]
    colors = ['#ff9999', '#66b3ff']
    explode = (0.05, 0)

    plt.pie(sizes, labels=labels, autopct='%1.2f%%', startangle=90,
            colors=colors, explode=explode, shadow=True)
    plt.title(f'Port Usage: Port {focus_port} vs All Others',
              fontsize=14, fontweight='bold', pad=20)
    plt.axis('equal')
    plt.tight_layout()
    plt.show()

    total = port_counts.sum()
    print(f"Port {focus_port}: {focus_count:,} ({focus_count/total*100:.2f}%)")
    print(f"Other ports: {other_count:,} ({other_count/total*100:.2f}%)")

    return port_counts


def get_attack_summary(df):
    """
    Generate attack summary.

    Parameters:
    -----------
    df : pandas.DataFrame
        Network traffic data

    Returns:
    --------
    dict
        Attack statistics
    """
    summary = {}

    if 'category' in df.columns:
        summary['category_counts'] = df['category'].value_counts()

    if 'subcategory' in df.columns:
        summary['subcategory_counts'] = df['subcategory'].value_counts()

    if 'attack' in df.columns:
        summary['attack_counts'] = df['attack'].value_counts()

    return summary


def print_graph_summary(G):
    """
    Print comprehensive graph summary.

    Parameters:
    -----------
    G : networkx.Graph or networkx.DiGraph
        Network graph
    """
    print("=" * 70)
    print("NETWORK GRAPH SUMMARY")
    print("=" * 70)
    print(f"Graph Type: {'Directed' if G.is_directed() else 'Undirected'}")
    print(f"Nodes (IPs): {G.number_of_nodes():,}")
    print(f"Edges (Connections): {G.number_of_edges():,}")
    print(f"Density: {nx.density(G):.6f}")

    if G.is_directed():
        print(f"Weakly Connected: {nx.number_weakly_connected_components(G)}")
        print(f"Strongly Connected: {nx.number_strongly_connected_components(G)}")
    else:
        print(f"Connected Components: {nx.number_connected_components(G)}")

    print("=" * 70)
