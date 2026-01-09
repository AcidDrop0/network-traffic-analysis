# Network Traffic Analysis: DoS Attack Detection

**Course:** Network Algorithms - Final Project

## 📋 Overview

This project analyzes network traffic data to identify and visualize Denial-of-Service (DoS) attacks using statistical analysis, visualization, and graph-based network modeling.

## 📁 Project Structure

```
network-traffic-analysis/
├── data/
│   ├── .gitkeep                 # Preserves directory in Git
│   └── network_traffic.csv      # Place your CSV here
│
├── notebooks/
│   └── analysis.ipynb           # Interactive Jupyter analysis
│
├── src/
│   ├── __init__.py              # Package initialization
│   ├── utils.py                 # Reusable utility functions
│   └── main.py                  # Automated analysis script
│
├── requirements.txt             # Python dependencies
├── README.md                    # Documentation
└── .gitignore                   # Git ignore rules
```

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- pip package manager

### Installation

```bash
# Navigate to project directory
cd network-traffic-analysis

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate          # Mac/Linux
venv\Scripts\activate             # Windows

# Install dependencies
pip install -r requirements.txt

# Add your data
cp /path/to/your/data.csv data/network_traffic.csv
```

### Running the Analysis

**Option 1: Jupyter Notebook (Recommended)**
```bash
jupyter notebook
# Navigate to: notebooks/analysis.ipynb
# Click: Cell → Run All
```

**Option 2: Python Script**
```bash
cd src
python main.py
```

**Option 3: Import as Module**
```python
import pandas as pd
from src.utils import preprocess_data, create_network_graph

df = pd.read_csv('data/network_traffic.csv')
df = preprocess_data(df)
G = create_network_graph(df, sample_size=5000)
```

## 📊 Data Requirements

This project requires network traffic data with the following columns:

### Required Columns
- `saddr` - Source IP address
- `daddr` - Destination IP address
- `sport` - Source port number
- `dport` - Destination port number
- `proto` - Network protocol (TCP/UDP)

### Optional Columns (for attack analysis)
- `category` - Attack category (e.g., "DOS")
- `subcategory` - Attack type (e.g., "UDP flood", "TCP SYN flood")

### Compatible Datasets
- CIC-DoS2017
- CICIDS2017
- Custom network traffic captures with similar structure

## 🔍 Available Functions

All utilities are in `src/utils.py`:

### Data Processing
- `preprocess_data(df)` - Clean and prepare dataset

### Graph Analysis
- `create_network_graph(df, sample_size, directed)` - Build network graph from traffic
- `calculate_graph_metrics(G)` - Compute centrality, density, degree metrics
- `print_graph_summary(G)` - Display comprehensive graph statistics

### Visualization
- `visualize_network_graph(G, layout)` - Generate network topology visualization
- `plot_degree_distribution(G)` - Plot in-degree and out-degree distributions
- `analyze_port_distribution(df, port_column, focus_port)` - Analyze port usage patterns

### Attack Analysis
- `get_attack_summary(df)` - Generate attack statistics and breakdowns

## 📈 Example Usage

```python
import pandas as pd
from src.utils import (
    preprocess_data,
    create_network_graph,
    calculate_graph_metrics,
    visualize_network_graph
)

# Load and preprocess data
df = pd.read_csv('data/network_traffic.csv')
df = preprocess_data(df)

# Create directed graph (5000 connection sample)
G = create_network_graph(df, sample_size=5000, directed=True)

# Calculate metrics
metrics = calculate_graph_metrics(G)
print(f"Network Nodes: {metrics['num_nodes']}")
print(f"Network Edges: {metrics['num_edges']}")
print(f"Average Degree: {metrics['avg_degree']:.2f}")

# Visualize network topology
visualize_network_graph(G, layout='spring')

# Analyze top targets
for ip, degree in metrics['top_targets'][:5]:
    print(f"Target {ip}: {degree} incoming connections")
```

## 🎯 Key Features

### DoS Attack Detection
- **Connection patterns**: Identifies abnormal traffic concentration
- **Port analysis**: Detects targeted services (HTTP port 80, HTTPS port 443)
- **Protocol distribution**: Compares TCP vs UDP flood patterns
- **Graph metrics**: Uses centrality to identify attack sources and targets

### Visualizations
- Protocol distribution charts
- Port usage pie charts
- Attack category breakdowns
- Network topology graphs
- Degree distribution histograms

### Network Graph Analysis
- Directed/undirected graph construction
- Centrality measures (degree, betweenness, closeness)
- Network density and clustering
- Top attackers and targets identification

## 🛠️ Customization

### Adjust Sample Size
```python
# Larger sample for detailed analysis (slower)
G = create_network_graph(df, sample_size=10000)

# Smaller sample for quick testing (faster)
G = create_network_graph(df, sample_size=1000)
```

### Change Graph Layout
```python
visualize_network_graph(G, layout='kamada_kawai')  # Force-directed
visualize_network_graph(G, layout='circular')      # Circular layout
visualize_network_graph(G, layout='spring')        # Spring layout (default)
```

### Analyze Different Ports
```python
analyze_port_distribution(df, focus_port=443)  # HTTPS
analyze_port_distribution(df, focus_port=22)   # SSH
analyze_port_distribution(df, focus_port=53)   # DNS
```

### Create Undirected Graph
```python
G = create_network_graph(df, directed=False)  # Treat all edges as bidirectional
```

## 🐛 Troubleshooting

**"No module named src"**
- Make sure you're in the project root directory
- Check: `pwd` should show `.../network-traffic-analysis`

**"FileNotFoundError: network_traffic.csv"**
- Verify file exists: `ls data/`
- Check exact filename (case-sensitive)
- Must be: `network_traffic.csv`

**"externally-managed-environment" error**
- Create virtual environment: `python3 -m venv venv`
- Activate it: `source venv/bin/activate`
- Then install: `pip install -r requirements.txt`

**Import errors in VS Code**
- Select correct interpreter: Ctrl+Shift+P → "Python: Select Interpreter"
- Choose: `./venv/bin/python`
- Reload window: Ctrl+Shift+P → "Developer: Reload Window"

## 📦 Dependencies

- pandas >= 1.3.0
- numpy >= 1.21.0
- matplotlib >= 3.4.0
- seaborn >= 0.11.0
- networkx >= 2.6.0
- jupyter (for notebooks)

Install all: `pip install -r requirements.txt`

## 📝 License

Educational purposes - Network Algorithms course project.

---

**Note:** This repository includes a sample `network_traffic.csv` file in the `data/` folder. To analyze your own data, simply rename your CSV file to `network_traffic.csv` and replace the existing file in the `data/` folder. Ensure your data includes the required columns listed above.