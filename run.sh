#!/bin/bash
echo "Installing dependencies..."
pip install -r requirements.txt
echo ""
echo "Starting Cytrusst GRC Dashboard..."
streamlit run app.py --server.port 8501
