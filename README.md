# V2G Static PCAP Analyzer (GitHub Pages Edition)

A **100% browser-static** ISO 15118-2 & HomePlug GreenPHY SLAC PCAP analyzer with **no Python backend, no VM, and no Wireshark binary required at runtime**.

## Architecture
- **PCAP / PCAPNG Reader (`src/pcapParser.js`)** — parses `.pcap` (microsecond/nanosecond) and `.pcapng` directly from `File.arrayBuffer()`.
- **Network & TCP Stream Parser (`src/netV2gtp.js`)** — handles Ethernet / 802.1Q VLAN / Linux SLL, routes EtherType `0x88E1` to SLAC, and reassembles IPv4/IPv6 TCP streams into 8-byte V2GTP + EXI PDUs.
- **HomePlug GreenPHY SLAC Decoder (`src/slacDecoder.js`)** — decodes `CM_SLAC_PARM`, `CM_START_ATTEN_CHAR`, `CM_MNBC_SOUND`, `CM_ATTEN_PROFILE`, `CM_ATTEN_CHAR`, `CM_VALIDATE`, `CM_SLAC_MATCH`, and `CM_SET_KEY` with carrier `AAG[]` dB attenuation and exact MME-relative hex byte ranges.
- **Schema-Informed EXI Decoder (`src/v2gExiDecoder.js` + `src/vendor/exificient-esm.js`)** — uses **EXIficient.js** with static JSON grammars (`grammars/sap.grs.json` and `grammars/iso2.grs.json`) generated from official `.xsd` schemas via `Grammars2JSON`.
- **Interactive UI (`index.html`, `css/styles.css`, `js/app.js`)** — waveforms, Fit-to-Screen message watermarks, A/B cursors, messages timeline, ladder diagram, parameter tree with byte-range hex hover highlighting, and PNG/HTML export.

## Local Preview
ES modules require serving over HTTP (not `file://`):
```bash
python3 -m http.server 8000
# Open http://localhost:8000
```

## Run Tests
```bash
node --test tests/*.test.mjs
```

## Deploy on GitHub Pages
1. Initialize this folder as a separate Git repository (or push its contents to GitHub).
2. Enable **Settings → Pages → GitHub Actions** (uses `.github/workflows/pages.yml`), or deploy directly from the root branch.
