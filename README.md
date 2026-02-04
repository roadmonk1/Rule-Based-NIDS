# Rule-Based Network Intrusion Detection System (NIDS)

This project implements a rule-based IDS that monitors network traffic, detects suspicious behavior like port scanning and DoS attacks, logs alerts, and visualizes them using a dashboard.

## Features
- Packet monitoring
- Port scan detection
- DoS detection
- Alert logging
- IP blacklisting
- Live monitoring dashboard

## Setup
pip install -r requirements.txt

Install Npcap (Windows) for packet capture.

## Run IDS
python packet_sniffer.py

## Run Dashboard
python -m streamlit run dashboard.py
