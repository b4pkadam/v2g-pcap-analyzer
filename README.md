# ⚡ V2G PCAP Signal & Protocol Analyzer

An interactive, browser-based analysis tool for Electric Vehicle (EV) charging communication captures, designed to simplify debugging, protocol verification, and validation of Vehicle-to-Grid (V2G) communication.

**Live Demo:** https://b4pkadam.github.io/v2g-pcap-analyzer/

## 🚀 Overview

The V2G PCAP Analyzer enables engineers to inspect, decode, visualize, and troubleshoot EV charging communication directly in their browser.

It supports DIN SPEC 70121 EXI, ISO 15118-2 EXI message decoding, and ISO 15118-3 SLAC (HomePlug Green PHY) analysis, helping engineers understand communication between the Electric Vehicle Communication Controller (EVCC) and Supply Equipment Communication Controller (SECC).

The application uses a fully client-side architecture, requiring no backend server or virtual machine.

## ✨ Key Features

### 1. PCAP / PCAPNG Analysis
- Upload PCAP and PCAPNG capture files.
- Analyze captured V2G communication frames.
- Inspect frame timestamps, directions, headers, and payloads.
- Examine complete frame hex data.

### 2. DIN 70121 & ISO 15118-2 Protocol Decoding
- DIN SPEC 70121 (`urn:din:70121:2012:MsgDef`) and ISO 15118-2 EXI message decoding using EXIficient.js (`grammars/din70121.grs.json`, `grammars/iso2.grs.json`, `grammars/sap.grs.json`).
- Decoded XML and structured parameter tree.
- Message identification and parameter inspection.
- EVCC-to-SECC communication analysis.

### 3. Protocol Message Timeline
- Chronological communication sequence.
- Message filtering and searching.
- Protocol stage identification.
- Request-response analysis.
- Response latency inspection.

### 4. Interactive Protocol Ladder Diagram
- Visualize EVCC and SECC communication.
- Understand request-response sequences.
- Inspect protocol message flow.
- Identify communication sequence issues.

### 5. Signal & Waveform Visualization
- Voltage and current waveform visualization.
- Interactive signal selection.
- Zoom, pan, and cursor inspection.
- Signal synchronization.
- Automatic Y-axis scaling.

### 6. Automated Diagnostics
- ISO 15118-2 protocol diagnostics.
- Fault and anomaly identification.
- Severity-based diagnostic reporting.
- Protocol sequence inspection.

### 7. Analysis Reports & Export
- Executive analysis report.
- HTML report export.
- JSON data export.
- Signal CSV export.
- Print or save reports as PDF.

## 🛠 Technology

- JavaScript
- HTML5
- CSS3
- EXIficient.js
- PCAP / PCAPNG processing
- DIN SPEC 70121
- ISO 15118-2
- ISO 15118-3 / SLAC
- Interactive data visualization

## 🎯 Intended Use Cases

- EVCC and SECC communication debugging.
- ISO 15118 protocol verification.
- EV charging interoperability analysis.
- SLAC communication troubleshooting.
- V2G communication sequence validation.
- Engineering investigation and test reporting.
- Automotive EV charging V&V activities.

## 🔒 Architecture

The application is designed to operate entirely within the browser.

- No backend server required.
- No virtual machine required.
- Local PCAP/PCAPNG file processing.
- Client-side protocol decoding.
- Browser-based visualization and reporting.

## 🌐 Try the Application

**Live application:** https://b4pkadam.github.io/v2g-pcap-analyzer/

Load a PCAP/PCAPNG capture or use the built-in demo session to explore the analyzer.

---

Developed as an engineering tool to make EV charging communication analysis more accessible, visual, and efficient.
