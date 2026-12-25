# ⚡ V2G PCAP Signal & Protocol Analyzer

An interactive, browser-based analysis tool for Electric Vehicle (EV) charging communication captures, designed to simplify debugging, protocol verification, and validation of Vehicle-to-Grid (V2G) communication.

**Live Demo:** https://b4pkadam.github.io/v2g-pcap-analyzer/

## 🚀 Overview

The V2G PCAP Analyzer enables engineers to inspect, decode, visualize, and troubleshoot EV charging communication directly in their browser.

It supports DIN SPEC 70121 EXI, ISO 15118-2 EXI, **ISO 15118-20 EXI** (CommonMessages, DC, AC), **TLS 1.2 / 1.3** handshake inspection & browser-side decryption, and ISO 15118-3 SLAC (HomePlug Green PHY) analysis, helping engineers understand communication between the Electric Vehicle Communication Controller (EVCC) and Supply Equipment Communication Controller (SECC).

The application uses a fully client-side architecture, requiring no backend server or virtual machine — PCAP files and TLS key logs never leave your browser.

## ✨ Key Features

### 1. PCAP / PCAPNG Analysis
- Upload PCAP and PCAPNG capture files (including embedded PCAPNG Decryption Secrets Blocks / DSB `TLSK`).
- Analyze captured V2G communication frames across Ethernet II, VLAN, Linux SLL, and Loopback (`DLT_NULL`) captures.
- Inspect frame timestamps, directions, headers, and payloads.
- Examine complete frame hex data with a **drag-resizable hex pane** (persists height; double-click handle to reset) and byte-range hover highlighting.

### 2. DIN 70121, ISO 15118-2 & ISO 15118-20 Protocol Decoding
- DIN SPEC 70121 (`urn:din:70121:2012:MsgDef`), ISO 15118-2 (`urn:iso:15118:2:2013:MsgDef`), and **ISO 15118-20** (`CommonMessages`, `DC`, `AC`) EXI decoding using EXIficient.js (`grammars/sap.grs.json`, `grammars/din70121.grs.json`, `grammars/iso2.grs.json`, `grammars/iso20_common.grs.json`, `grammars/iso20_dc.grs.json`, `grammars/iso20_ac.grs.json`).
- Decoded XML (including XML attributes such as `Parameter Name="..."`) and full structured parameter tree.
- Physical/rational values display scaled readings **and** preserve raw `Exponent` / `Multiplier`, `Value`, and `Unit` child nodes verbatim (with `xs:short` range overflow diagnostics).
- **Wireshark-style protocol stack layers** (`Frame`, `Ethernet II` / `Null/Loopback` / `Linux SLL`, `IPv4`/`IPv6`, `TCP`/`UDP`, optional `TLS`, `V2G Transfer Protocol`, and decoded message body) unified in one collapsible tree for all capture types.
- Message identification, compact inspector header, and EVCC-to-SECC communication analysis.

### 3. TLS 1.2 / 1.3 Inspection & Decryption (100% Client-Side)
- **Plaintext handshake & alert inspection (no keys required):** parses `ClientHello`, `ServerHello`, `ChangeCipherSpec`, and plaintext `Alert` records with full cipher suites, extensions (`supported_versions`, `supported_groups`, `signature_algorithms`, `key_share` incl. `X25519MLKEM768`, `SNI`, `ALPN`, etc.), and byte-range highlighting.
- **Browser-side decryption via Web Crypto (`crypto.subtle`):**
  - Load an NSS **`SSLKEYLOGFILE`** using **🔑 Load TLS Keys** (or drop PCAP + key file together), or embed secrets in a **PCAPNG DSB** block.
  - **TLS 1.3:** `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` (including decrypted `EncryptedExtensions`, `CertificateRequest`, `Certificate`, `CertificateVerify`, `Finished`, `NewSessionTicket`, `KeyUpdate`, and `Alert`).
  - **TLS 1.2:** `AES-128/256-GCM-SHA256/384` and `AES-128/256-CBC-SHA/SHA256/SHA384` (both MAC-then-Encrypt and Encrypt-then-MAC).
- **Built-in X.509 certificate parser:** inspects certificate chains (`Version`, `SerialNumber`, `Issuer`, `Subject`, `Validity`, `SubjectPublicKeyInfo`, and extensions like `basicConstraints` / `subjectAltName`).
- Decrypted V2GTP frames flow seamlessly into the timeline, ladder diagram, waveforms, diagnostics, and reports.

> **Note:** Web Crypto (`crypto.subtle`) requires a secure context (`https://` such as GitHub Pages, or `http://localhost` / `http://127.0.0.1`).

### 4. Protocol Message Timeline
- Chronological communication sequence.
- Message filtering and searching.
- Protocol stage identification.
- Request-response analysis.
- Response latency inspection.

### 5. Interactive Protocol Ladder Diagram
- Visualize EVCC and SECC communication.
- Understand request-response sequences.
- Inspect protocol message flow.
- Identify communication sequence issues.

### 6. Signal & Waveform Visualization
- Voltage and current waveform visualization.
- Interactive signal selection.
- Zoom, pan, and cursor inspection.
- Signal synchronization.
- Automatic Y-axis scaling.

### 7. Automated Diagnostics
- ISO 15118-2 & ISO 15118-20 protocol diagnostics.
- Fault and anomaly identification (latency, timeouts, `ResponseCode` failures, `xs:short` range overflows, sequence checks).
- Severity-based diagnostic reporting.
- Protocol sequence inspection.

### 8. Analysis Reports & Export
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
- Web Crypto API (`crypto.subtle`) — TLS 1.2 / 1.3 decryption
- Pure-JS ASN.1 DER X.509 certificate parser
- PCAP / PCAPNG processing (incl. DSB `TLSK` blocks)
- DIN SPEC 70121
- ISO 15118-2
- ISO 15118-20 (CommonMessages, DC, AC)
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
- Local TLS key log (`SSLKEYLOGFILE` / PCAPNG DSB) processing — keys never leave your browser.
- Client-side protocol decoding.
- Browser-based visualization and reporting.

## 🌐 Try the Application

**Live application:** https://b4pkadam.github.io/v2g-pcap-analyzer/

Load a PCAP/PCAPNG capture (optionally alongside an `SSLKEYLOGFILE` for TLS-encrypted sessions) or use the built-in demo session to explore the analyzer.

---

Developed by Balasaheb Kadam as an engineering tool to make EV charging communication analysis more accessible, visual, and efficient.
