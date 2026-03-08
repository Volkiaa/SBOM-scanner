#!/bin/bash
# SBOM Scanner - Environment Setup
# This script is idempotent - safe to run multiple times

set -e

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install --upgrade pip
pip install -e ".[dev]"

# Create cache directory
mkdir -p ~/.sbom

echo "Setup complete. Activate environment with: source venv/bin/activate"
