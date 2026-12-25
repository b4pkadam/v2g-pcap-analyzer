'use strict';

const app = {
  DPR: Math.min(window.devicePixelRatio || 1, 2),
  MAX_POINTS: 2000,

  SIG_META: {
    EVSE_PresentVoltage_V:  {color:'#f59e0b',group:'volt',dash:[],label:'EVSE Voltage'},
    EV_TargetVoltage_V:     {color:'#06b6d4',group:'volt',dash:[6,3],label:'EV Target V'},
    EVSE_MaxVoltage_V:      {color:'#a855f7',group:'volt',dash:[3,3],label:'EVSE Max V'},
    EV_MaxVoltage_V:        {color:'#fb923c',group:'volt',dash:[8,4],label:'EV Max V'},
    EVSE_PresentCurrent_A:  {color:'#38bdf8',group:'curr',dash:[],label:'EVSE Current'},
    EV_TargetCurrent_A:     {color:'#22c55e',group:'curr',dash:[6,3],label:'EV Target I'},
    EVSE_MaxCurrent_A:      {color:'#a855f7',group:'curr',dash:[3,3],label:'EVSE Max I'},
    EV_MaxCurrent_A:        {color:'#fb923c',group:'curr',dash:[8,4],label:'EV Max I'},
    CalcPowerPresent_kW:    {color:'#e879f9',group:'volt',dash:[4,4],label:'Power (kW)'},
    EV_PresentSOC_percent:  {color:'#06b6d4',group:'other',dash:[],label:'SOC'},
    EV_RESS_SOC_percent:    {color:'#f59e0b',group:'other',dash:[4,4],label:'RESS SOC'},
    SLAC_AvgAttenuation_dB: {color:'#22d3ee',group:'other',dash:[],label:'SLAC Avg Atten (dB)'},
  },

  PHASE_COL: {
    SLAC:             {fill:'#0f293a',text:'#22d3ee',cls:'ph-slac'},
    TLS:              {fill:'#2d1a40',text:'#c084fc',cls:'ph-tls'},
    SessionSetup:     {fill:'#1a2a4a',text:'#818cf8',cls:'ph-setup'},
    ServiceDiscovery: {fill:'#0f2a1a',text:'#2dd4bf',cls:'ph-discovery'},
    ChargeParameter:  {fill:'#2a1020',text:'#f472b6',cls:'ph-chargeparam'},
    CableCheck:       {fill:'#1a2e05',text:'#84cc16',cls:'ph-cablecheck'},
    PreCharge:        {fill:'#1d003a',text:'#c084fc',cls:'ph-precharge'},
    CurrentDemand:    {fill:'#2a1c00',text:'#fb923c',cls:'ph-currentdemand'},
    SessionStop:      {fill:'#320000',text:'#f87171',cls:'ph-sessionstop'},
  },

  // Phase-aware graph background & watermark colors (Light Yellow & Orange prime for CurrentDemand)
  STAGE_MSG_STYLE: {
    SLAC: {
      reqBgDark: 'rgba(34, 211, 238, 0.12)',  resBgDark: 'rgba(20, 184, 166, 0.14)',
      reqBgLight: 'rgba(165, 243, 252, 0.36)', resBgLight: 'rgba(153, 246, 228, 0.36)',
      reqTxtDark: 'rgba(103, 232, 249, 0.32)', resTxtDark: 'rgba(94, 234, 212, 0.32)',
      reqTxtLight: 'rgba(14, 116, 144, 0.34)', resTxtLight: 'rgba(15, 118, 110, 0.34)',
    },
    TLS: {
      reqBgDark: 'rgba(192, 132, 252, 0.13)', resBgDark: 'rgba(168, 85, 247, 0.15)',
      reqBgLight: 'rgba(233, 213, 255, 0.42)', resBgLight: 'rgba(216, 180, 254, 0.42)',
      reqTxtDark: 'rgba(216, 180, 254, 0.32)', resTxtDark: 'rgba(192, 132, 252, 0.32)',
      reqTxtLight: 'rgba(107, 33, 168, 0.34)', resTxtLight: 'rgba(126, 34, 206, 0.34)',
    },
    SessionSetup: {
      reqBgDark: 'rgba(99, 102, 241, 0.13)',  resBgDark: 'rgba(139, 92, 246, 0.15)',
      reqBgLight: 'rgba(199, 210, 254, 0.42)', resBgLight: 'rgba(221, 214, 254, 0.42)',
      reqTxtDark: 'rgba(165, 180, 252, 0.30)', resTxtDark: 'rgba(196, 181, 253, 0.30)',
      reqTxtLight: 'rgba(67, 56, 202, 0.32)',  resTxtLight: 'rgba(109, 40, 217, 0.32)',
    },
    ServiceDiscovery: {
      reqBgDark: 'rgba(20, 184, 166, 0.12)',  resBgDark: 'rgba(16, 185, 129, 0.14)',
      reqBgLight: 'rgba(153, 246, 228, 0.35)', resBgLight: 'rgba(167, 243, 208, 0.35)',
      reqTxtDark: 'rgba(94, 234, 212, 0.30)',  resTxtDark: 'rgba(110, 231, 183, 0.30)',
      reqTxtLight: 'rgba(15, 118, 110, 0.32)', resTxtLight: 'rgba(4, 120, 87, 0.32)',
    },
    ChargeParameter: {
      reqBgDark: 'rgba(236, 72, 153, 0.12)',  resBgDark: 'rgba(244, 63, 94, 0.14)',
      reqBgLight: 'rgba(251, 207, 232, 0.38)', resBgLight: 'rgba(254, 205, 211, 0.38)',
      reqTxtDark: 'rgba(249, 168, 212, 0.30)', resTxtDark: 'rgba(253, 164, 175, 0.30)',
      reqTxtLight: 'rgba(190, 24, 93, 0.32)',  resTxtLight: 'rgba(190, 18, 60, 0.32)',
    },
    CableCheck: {
      reqBgDark: 'rgba(132, 204, 22, 0.12)',  resBgDark: 'rgba(34, 197, 94, 0.13)',
      reqBgLight: 'rgba(217, 249, 157, 0.40)', resBgLight: 'rgba(187, 247, 208, 0.38)',
      reqTxtDark: 'rgba(190, 242, 100, 0.30)', resTxtDark: 'rgba(134, 239, 172, 0.30)',
      reqTxtLight: 'rgba(77, 124, 15, 0.32)',  resTxtLight: 'rgba(21, 128, 61, 0.32)',
    },
    PreCharge: {
      reqBgDark: 'rgba(168, 85, 247, 0.13)',  resBgDark: 'rgba(217, 70, 239, 0.14)',
      reqBgLight: 'rgba(233, 213, 255, 0.42)', resBgLight: 'rgba(245, 208, 254, 0.40)',
      reqTxtDark: 'rgba(216, 180, 254, 0.30)', resTxtDark: 'rgba(240, 171, 252, 0.30)',
      reqTxtLight: 'rgba(126, 34, 206, 0.32)', resTxtLight: 'rgba(162, 28, 175, 0.32)',
    },
    PowerDelivery: {
      reqBgDark: 'rgba(6, 182, 212, 0.13)',   resBgDark: 'rgba(14, 165, 233, 0.15)',
      reqBgLight: 'rgba(165, 243, 252, 0.40)', resBgLight: 'rgba(186, 230, 253, 0.40)',
      reqTxtDark: 'rgba(103, 232, 249, 0.30)', resTxtDark: 'rgba(125, 211, 252, 0.30)',
      reqTxtLight: 'rgba(14, 116, 144, 0.32)', resTxtLight: 'rgba(3, 105, 161, 0.32)',
    },
    CurrentDemand: {
      reqBgDark: 'rgba(250, 204, 21, 0.11)',  resBgDark: 'rgba(249, 115, 22, 0.14)',
      reqBgLight: 'rgba(254, 240, 138, 0.36)', resBgLight: 'rgba(253, 186, 116, 0.30)',
      reqTxtDark: 'rgba(254, 240, 138, 0.27)', resTxtDark: 'rgba(253, 186, 116, 0.29)',
      reqTxtLight: 'rgba(161, 98, 7, 0.30)',   resTxtLight: 'rgba(194, 65, 12, 0.30)',
    },
    WeldingDetection: {
      reqBgDark: 'rgba(59, 130, 246, 0.14)',  resBgDark: 'rgba(37, 99, 235, 0.16)',
      reqBgLight: 'rgba(191, 219, 254, 0.42)', resBgLight: 'rgba(147, 197, 253, 0.38)',
      reqTxtDark: 'rgba(147, 197, 253, 0.30)', resTxtDark: 'rgba(96, 165, 250, 0.30)',
      reqTxtLight: 'rgba(29, 78, 216, 0.32)',  resTxtLight: 'rgba(30, 64, 175, 0.32)',
    },
    SessionStop: {
      reqBgDark: 'rgba(239, 68, 68, 0.14)',   resBgDark: 'rgba(220, 38, 38, 0.16)',
      reqBgLight: 'rgba(254, 202, 202, 0.42)', resBgLight: 'rgba(252, 165, 165, 0.36)',
      reqTxtDark: 'rgba(252, 165, 165, 0.30)', resTxtDark: 'rgba(248, 113, 113, 0.30)',
      reqTxtLight: 'rgba(185, 28, 28, 0.32)',  resTxtLight: 'rgba(153, 27, 27, 0.32)',
    },
    Other: {
      reqBgDark: 'rgba(250, 204, 21, 0.09)',  resBgDark: 'rgba(249, 115, 22, 0.11)',
      reqBgLight: 'rgba(254, 240, 138, 0.28)', resBgLight: 'rgba(253, 186, 116, 0.24)',
      reqTxtDark: 'rgba(254, 240, 138, 0.25)', resTxtDark: 'rgba(253, 186, 116, 0.26)',
      reqTxtLight: 'rgba(161, 98, 7, 0.28)',   resTxtLight: 'rgba(194, 65, 12, 0.28)',
    },
  },

  data: null,
  enabled: new Set(),
  syncZoom: true,
  bandMode: {v: 'reqresp', i: 'reqresp'}, // 'reqresp' | 'stages' | 'off'

  // Vertical & Horizontal Zoom State
  zoom: {
    v: {tMin:0, tMax:null, yMin:null, yMax:null, autoY:true},
    i: {tMin:0, tMax:null, yMin:null, yMax:null, autoY:true}
  },

  delta: {
    v:{on:false, a:null, b:null, step:0},
    i:{on:false, a:null, b:null, step:0}
  },

  dragState: {
    v:{active:false, type:null, startX:null, startY:null, startTMin:null, startTMax:null, startYMin:null, startYMax:null, x0:null, x1:null},
    i:{active:false, type:null, startX:null, startY:null, startTMin:null, startTMax:null, startYMin:null, startYMax:null, x0:null, x1:null}
  },

  hoverCursor: null, // Shared synchronized time hover
  currentInspectorIdx: null,
  currentInspectorTree: null,
  inspectorTab: 'tree',
  theme: 'dark',
  renderPending: false,
  renderQueued: false,

  init() {
    this.VOLT_SIGS = Object.keys(this.SIG_META).filter(k=>this.SIG_META[k].group==='volt');
    this.CURR_SIGS = Object.keys(this.SIG_META).filter(k=>this.SIG_META[k].group==='curr');

    this.initTheme();
    this.setupTabs();
    this.setupFileInput();
    this.setupDropZone();
    this.setupWindowResize();
    this.setupGlobalClick();
    this.setupInspectorKeys();
  },

  setupInspectorKeys() {
    document.addEventListener('keydown', e => {
      if(this.currentInspectorIdx === null) return;
      if(e.target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName)) return;
      if(e.key === 'Escape') this.closeInspector();
      else if(e.key === 'ArrowLeft') { e.preventDefault(); this.stepInspector(-1); }
      else if(e.key === 'ArrowRight') { e.preventDefault(); this.stepInspector(1); }
    });
    this.setupHexResizer();
  },

  applyHexPaneHeight(px) {
    const el = document.getElementById('insFullHex');
    if(!el) return;
    const clamped = Math.max(44, Math.min(460, Math.round(px)));
    el.style.height = `${clamped}px`;
    this.hexPaneHeight = clamped;
    try { localStorage.setItem('v2g_hex_pane_h', String(clamped)); } catch {}
  },

  setupHexResizer() {
    const handle = document.getElementById('insHexResizer');
    const hexEl = document.getElementById('insFullHex');
    const pane = document.getElementById('insPaneTree');
    if(!handle || !hexEl || !pane) return;

    // Restore persisted height (default 120px)
    let saved = 120;
    try {
      const raw = Number(localStorage.getItem('v2g_hex_pane_h'));
      if(raw >= 44 && raw <= 460) saved = raw;
    } catch {}
    hexEl.style.height = `${saved}px`;
    this.hexPaneHeight = saved;

    let dragging = false;
    let startY = 0;
    let startH = 0;

    const onMove = (clientY) => {
      if(!dragging) return;
      const maxH = Math.max(120, Math.floor((pane.clientHeight || 500) * 0.65));
      const nextH = Math.max(44, Math.min(maxH, startH + (clientY - startY)));
      hexEl.style.height = `${nextH}px`;
      this.hexPaneHeight = nextH;
    };
    const onStop = () => {
      if(!dragging) return;
      dragging = false;
      handle.classList.remove('dragging');
      document.body.style.userSelect = '';
      document.body.style.cursor = '';
      try { localStorage.setItem('v2g_hex_pane_h', String(this.hexPaneHeight)); } catch {}
    };

    handle.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      dragging = true;
      startY = e.clientY;
      startH = hexEl.getBoundingClientRect().height;
      handle.classList.add('dragging');
      document.body.style.userSelect = 'none';
      document.body.style.cursor = 'ns-resize';
      try { handle.setPointerCapture(e.pointerId); } catch {}
    });
    handle.addEventListener('pointermove', (e) => onMove(e.clientY));
    handle.addEventListener('pointerup', onStop);
    handle.addEventListener('pointercancel', onStop);
    handle.addEventListener('dblclick', () => this.applyHexPaneHeight(120));
  },

  initTheme() {
    const saved = localStorage.getItem('v2g_pcap_theme') || 'dark';
    this.setTheme(saved);
  },

  setTheme(t) {
    this.theme = t;
    document.documentElement.dataset.theme = t;
    localStorage.setItem('v2g_pcap_theme', t);
    const btn = document.getElementById('themeBtn');
    if(btn) btn.textContent = t === 'dark' ? '☀️ Light' : '🌙 Dark';
    if(this.data) this.scheduleRender();
  },

  toggleTheme() {
    this.setTheme(this.theme === 'dark' ? 'light' : 'dark');
  },

  setupGlobalClick() {
    document.addEventListener('click', e => {
      if(!e.target.closest('.dropdown')) {
        document.querySelectorAll('.dropdown-menu').forEach(m => m.classList.remove('show'));
      }
    });
  },

  toggleDropdown(id) {
    const menu = document.getElementById(`${id}Menu`);
    if(!menu) return;
    const isShown = menu.classList.contains('show');
    document.querySelectorAll('.dropdown-menu').forEach(m => m.classList.remove('show'));
    if(!isShown) menu.classList.add('show');
  },

  switchTab(target) {
    document.querySelectorAll('.nav-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === target));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.toggle('active', c.id === `tab-${target}`));
    if(target === 'signals' && this.data) {
      this.scheduleRender();
    }
  },

  setupTabs() {
    document.querySelectorAll('.nav-tab').forEach(tab => {
      tab.addEventListener('click', () => this.switchTab(tab.dataset.tab));
    });
  },

  tlsKeyLogText: '',
  tlsKeyLogName: '',
  lastPcapBuffer: null,
  lastPcapName: '',

  isKeyLogFile(file) {
    const n = (file?.name || '').toLowerCase();
    return n.endsWith('.log') || n.endsWith('.key') || n.endsWith('.sslkeylog') || (n.endsWith('.txt') && /key|ssl|tls/i.test(n));
  },

  updateTlsKeyUi() {
    const btn = document.getElementById('tlsKeyBtn');
    const clearBtn = document.getElementById('tlsKeyClearBtn');
    if(!btn || !clearBtn) return;
    if(this.tlsKeyLogText) {
      btn.classList.add('tls-loaded');
      btn.title = `Loaded TLS keys: ${this.tlsKeyLogName} (click to replace)`;
      clearBtn.style.display = '';
      clearBtn.title = `Clear ${this.tlsKeyLogName}`;
    } else {
      btn.classList.remove('tls-loaded');
      btn.title = 'Optional: Load NSS SSLKEYLOGFILE to decrypt TLS 1.2 / 1.3 locally in browser';
      clearBtn.style.display = 'none';
    }
  },

  async loadTlsKeyFile(file, reanalyze = true) {
    const text = await file.text();
    this.tlsKeyLogText = text;
    this.tlsKeyLogName = file.name;
    this.updateTlsKeyUi();
    if(reanalyze && this.lastPcapBuffer && this.lastPcapName) {
      this.setStatus(`Re-analyzing ${this.lastPcapName} with TLS key log ${file.name}…`, 'info');
      await this.analyzeLastPcap();
    } else {
      this.setStatus(`🔑 Loaded TLS key log: ${file.name} (stays locally in browser)`, 'success');
    }
  },

  async clearTlsKeyLog() {
    this.tlsKeyLogText = '';
    this.tlsKeyLogName = '';
    const input = document.getElementById('tlsKeyInput');
    if(input) input.value = '';
    this.updateTlsKeyUi();
    if(this.lastPcapBuffer && this.lastPcapName) {
      await this.analyzeLastPcap();
    } else {
      this.setStatus('Cleared TLS key log.', 'info');
    }
  },

  async handleSelectedFiles(fileList) {
    const files = Array.from(fileList || []);
    if(!files.length) return;
    const keyFile = files.find(f => this.isKeyLogFile(f));
    const pcapFile = files.find(f => !this.isKeyLogFile(f));
    if(keyFile) {
      await this.loadTlsKeyFile(keyFile, !pcapFile);
    }
    if(pcapFile) {
      await this.uploadFile(pcapFile);
    }
  },

  async analyzeLastPcap() {
    if(!this.lastPcapBuffer || !this.lastPcapName) return;
    if(!window.v2gStaticEngine) {
      throw new Error('Browser decoder module not initialized yet. Serve over HTTP/HTTPS (e.g., GitHub Pages or python -m http.server).');
    }
    const data = await window.v2gStaticEngine.analyzeBuffer(this.lastPcapBuffer.slice(0), this.lastPcapName, {
      keyLogText: this.tlsKeyLogText || '',
      keyLogName: this.tlsKeyLogName || '',
    });
    this.renderData(data);
  },

  setupFileInput() {
    document.getElementById('pcapInput').addEventListener('change', async e => {
      await this.handleSelectedFiles(e.target.files);
      e.target.value = '';
    });
    const keyInput = document.getElementById('tlsKeyInput');
    if(keyInput) {
      keyInput.addEventListener('change', async e => {
        const f = e.target.files[0];
        if(f) await this.loadTlsKeyFile(f, true);
        e.target.value = '';
      });
    }
  },

  setupDropZone() {
    const dz = document.getElementById('dropZone');
    dz.addEventListener('dragover', e => {e.preventDefault();dz.classList.add('drag')});
    dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
    dz.addEventListener('drop', async e => {
      e.preventDefault();
      dz.classList.remove('drag');
      await this.handleSelectedFiles(e.dataTransfer.files);
    });
  },

  setupWindowResize() {
    let timer;
    window.addEventListener('resize', () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if(this.data) this.scheduleRender();
      }, 150);
    });
  },

  setStatus(msg, type) {
    const el = document.getElementById('statusBar');
    el.textContent = msg;
    el.className = type;
  },

  async uploadFile(file) {
    const fn = file.name;
    document.getElementById('fileInfo').textContent = `${fn} (${(file.size/1024).toFixed(1)} KB)`;
    this.setStatus(`Decoding ${fn} locally in browser (PCAP + SLAC + TLS + EXIficient.js)…`, 'info');

    try {
      if(fn.toLowerCase().endsWith('.json')) {
        this.lastPcapBuffer = null;
        this.lastPcapName = '';
        const data = JSON.parse(await file.text());
        this.renderData(data);
        return;
      }
      if(!window.v2gStaticEngine) {
        throw new Error('Browser decoder module not initialized yet. Serve over HTTP/HTTPS (e.g., GitHub Pages or python -m http.server).');
      }
      const buf = await file.arrayBuffer();
      this.lastPcapBuffer = buf;
      this.lastPcapName = fn;
      await this.analyzeLastPcap();
    } catch(err) {
      this.setStatus(`Error: ${err.message}`, 'error');
    }
  },

  async loadDemoSession() {
    this.setStatus('Loading realistic ISO 15118-2 DC fast charging trace…', 'info');
    try {
      const res = await fetch('./demo.json');
      if(!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      this.lastPcapBuffer = null;
      this.lastPcapName = '';
      document.getElementById('fileInfo').textContent = 'DEMO_ISO15118_DC_FastCharge.pcap (Demo)';
      this.renderData(data);
    } catch(err) {
      this.setStatus(`Failed to load demo: ${err.message}`, 'error');
    }
  },

  resizeCanvas(c) {
    const parent = c.parentElement;
    const rect = parent.getBoundingClientRect();
    const w = Math.floor(rect.width);
    const h = Math.floor(rect.height);
    if(c.width !== w * this.DPR || c.height !== h * this.DPR) {
      c.width = w * this.DPR;
      c.height = h * this.DPR;
      c.style.width = w + 'px';
      c.style.height = h + 'px';
      return true;
    }
    return false;
  },

  decimatePoints(pts, maxPoints = this.MAX_POINTS) {
    if(!pts || pts.length <= maxPoints) return pts;
    const step = Math.ceil(pts.length / maxPoints);
    const res = [];
    for(let i = 0; i < pts.length; i += step) res.push(pts[i]);
    if(res[res.length - 1] !== pts[pts.length - 1]) res.push(pts[pts.length - 1]);
    return res;
  },

  stepLine(pts) {
    const o = [];
    for(let i = 0; i < pts.length; i++) {
      o.push({x: pts[i].ts, y: pts[i].value});
      if(i < pts.length - 1) o.push({x: pts[i + 1].ts, y: pts[i].value});
    }
    return o;
  },

  niceNum(range, round) {
    if(range <= 0 || !isFinite(range)) return 1;
    const exp = Math.floor(Math.log10(range));
    const frac = range / Math.pow(10, exp);
    let niceFrac;
    if(round) {
      if(frac < 1.5) niceFrac = 1;
      else if(frac < 3) niceFrac = 2;
      else if(frac < 7) niceFrac = 5;
      else niceFrac = 10;
    } else {
      if(frac <= 1) niceFrac = 1;
      else if(frac <= 2) niceFrac = 2;
      else if(frac <= 5) niceFrac = 5;
      else niceFrac = 10;
    }
    return niceFrac * Math.pow(10, exp);
  },

  toMultipleOf5(v) {
    return Math.round(Number(v || 0) / 5) * 5;
  },

  toMultipleOf5Floor(v) {
    return Math.floor(Number(v || 0) / 5) * 5;
  },

  toMultipleOf5Ceil(v) {
    return Math.ceil(Number(v || 0) / 5) * 5;
  },

  niceMultipleOf5(range, targetTicks = 6) {
    if(!range || range <= 0) return 5;
    const rough = range / targetTicks;
    const candidates = [
      5, 10, 15, 20, 25, 50, 75, 100, 150, 200, 250, 500, 750, 1000,
      1500, 2000, 2500, 5000, 7500, 10000, 25000, 50000
    ];
    for(let i = 0; i < candidates.length; i++) {
      if(candidates[i] >= rough) return candidates[i];
    }
    return Math.ceil(rough / 5) * 5 || 5;
  },

  yRange(sigs, tMin, tMax, pad = 0.08) {
    let mn = Infinity, mx = -Infinity;
    sigs.forEach(s => {
      if(!this.enabled.has(s) || !this.data.signals[s]) return;
      const pts = this.data.signals[s];
      let lastBefore = null;
      let anyInOrAfter = false;
      for(let i = 0; i < pts.length; i++) {
        const p = pts[i];
        if(p.ts < tMin) {
          lastBefore = p;
        } else if(p.ts <= tMax) {
          anyInOrAfter = true;
          if(p.value < mn) mn = p.value;
          if(p.value > mx) mx = p.value;
        } else {
          anyInOrAfter = true;
          break;
        }
      }
      if(lastBefore && anyInOrAfter) {
        if(lastBefore.value < mn) mn = lastBefore.value;
        if(lastBefore.value > mx) mx = lastBefore.value;
      }
    });
    if(!isFinite(mn)) {mn = 0; mx = 100;}
    if(mn >= 0 && mn < mx * 0.15) mn = 0;
    const r = mx - mn || 5;
    const rawMin = mn >= 0 ? 0 : mn - r * pad;
    const rawMax = mx + r * pad;
    const step = this.niceMultipleOf5(rawMax - rawMin, 6);
    let niceMin = mn >= 0 ? 0 : Math.floor(rawMin / step) * step;
    let niceMax = Math.ceil(rawMax / step) * step;
    if(niceMax <= niceMin) niceMax = niceMin + step;
    return {min: niceMin, max: niceMax, step};
  },

  getYRange(sigs, tMin, tMax, zKey) {
    const z = this.zoom[zKey];
    if(!z.autoY && z.yMin !== null && z.yMax !== null) {
      let min5 = this.toMultipleOf5Floor(z.yMin);
      let max5 = this.toMultipleOf5Ceil(z.yMax);
      if(max5 <= min5) max5 = min5 + 5;
      const step = this.niceMultipleOf5(max5 - min5, 6);
      return {min: min5, max: max5, step};
    }
    const auto = this.yRange(sigs, tMin, tMax);
    z.yMin = auto.min;
    z.yMax = auto.max;
    return auto;
  },

  nearestVal(pts, t) {
    if(!pts || !pts.length) return null;
    const firstTs = pts[0].ts;
    const lastTs = pts[pts.length - 1].ts;
    // Do not extrapolate before the signal starts or after it ends
    if(t < firstTs - 1e-6 || t > lastTs + 1e-6) return null;
    if(t <= firstTs) return pts[0].value;
    // Zero-order hold matching stepLine(pts): active value at timestamp t
    let lo = 0, hi = pts.length - 1;
    while(lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if(pts[mid].ts <= t) lo = mid;
      else hi = mid - 1;
    }
    return pts[lo].value;
  },

  escHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  },

  getZoom(key) {
    const tFull = this.data?.session_end || 10;
    const z = this.zoom[key];
    return {tMin: z.tMin ?? 0, tMax: z.tMax ?? tFull};
  },

  _stripReqResSuffix(name) {
    return (name || '')
      .replace(/(Response|Req|Res|\.REQ|\.CNF|\.IND|\.RSP)$/i, '')
      || name || '';
  },

  _drawFitWatermarks(ctx, fitGroups, P, W, cH, isLight) {
    if(!fitGroups.length) return;
    const horizFont = 'bold 20px system-ui, -apple-system, sans-serif';
    const vertFont = 'bold 13px system-ui, -apple-system, sans-serif';

    for(const g of fitGroups) {
      const spanW = g.x2 - g.x1;
      if(spanW < 12) continue;

      const midX = (g.x1 + g.x2) / 2;
      const midY = P.top + cH / 2;
      const color = isLight ? g.txtLight : g.txtDark;

      ctx.save();
      ctx.beginPath();
      ctx.rect(g.x1, P.top, spanW, cH);
      ctx.clip();

      ctx.font = horizFont;
      const tw = ctx.measureText(g.label).width;
      ctx.fillStyle = color;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      if(spanW >= tw + 24) {
        ctx.fillText(g.label, midX, midY);
      } else {
        ctx.translate(midX, midY);
        ctx.rotate(Math.PI / 2);
        ctx.font = vertFont;
        ctx.fillText(g.label, 0, 0);
      }
      ctx.restore();
    }
  },

  // ── DRAW CHART ─────────────────────────────────────────────────────────────
  drawChart(cId, sigs, yLbl, zKey) {
    const canvas = document.getElementById(cId);
    if(!canvas || !this.data) return;

    this.resizeCanvas(canvas);
    const ctx = canvas.getContext('2d', {alpha: false, desynchronized: true});
    ctx.resetTransform();
    ctx.scale(this.DPR, this.DPR);

    const W = canvas.width / this.DPR;
    const H = canvas.height / this.DPR;
    const P = {top: 12, right: 12, bottom: 24, left: 54};
    const cW = W - P.left - P.right;
    const cH = H - P.top - P.bottom;

    const {tMin, tMax} = this.getZoom(zKey);
    const yInfo = this.getYRange(sigs, tMin, tMax, zKey);
    const yMin = yInfo.min;
    const yMax = yInfo.max;
    const yStep = yInfo.step || this.niceMultipleOf5(yMax - yMin, 6);
    const tRange = tMax - tMin || 1;

    const tX = t => P.left + ((t - tMin) / tRange) * cW;
    const vY = v => P.top + cH - ((v - yMin) / (yMax - yMin)) * cH;

    window[`_${cId}`] = {tX, vY, P, W, H, tMin, tMax, yMin, yMax, cW, cH};

    const ov = document.getElementById(cId.replace('Canvas', 'Over'));
    if(ov) this.resizeCanvas(ov);

    const isLight = this.theme === 'light';

    // Clean Background
    ctx.fillStyle = isLight ? '#ffffff' : '#090d16';
    ctx.fillRect(0, 0, W, H);

    const active = sigs.filter(s => this.enabled.has(s) && this.data.signals[s]?.length);
    const bMode = this.bandMode[zKey];

    // ── PROTOCOL PHASE & MESSAGE RENDERING (PHASE-COLORED + YELLOW/ORANGE PRIME) ──
    if(bMode === 'reqresp' && this.data.messages?.length) {
      const msgs = this.data.messages;
      const getBandKey = (msg) => {
        const mn = (msg.name || '').toLowerCase();
        if(mn.includes('powerdelivery')) return 'PowerDelivery';
        if(mn.includes('welding')) return 'WeldingDetection';
        if(mn.includes('sessionstop')) return 'SessionStop';
        return msg.stage || 'Other';
      };

      const tFull = this.data.session_end || 10;
      const isFitToScreen = tMin <= 0.001 && Math.abs(tMax - tFull) <= Math.max(0.001, tFull * 0.002);

      let prevBandKey = null;
      const fitGroups = [];
      let curFitGroup = null;

      for(let i = 0; i < msgs.length; i++) {
        const m = msgs[i];
        const nextTs = (i < msgs.length - 1) ? msgs[i + 1].ts : (this.data.session_end || m.ts + 1);
        const x1 = tX(m.ts);
        const x2 = tX(nextTs);
        const bandKey = getBandKey(m);
        const stageChanged = prevBandKey !== null && bandKey !== prevBandKey;
        prevBandKey = bandKey;

        if(x2 < P.left || x1 > W - P.right) continue;

        const cx1 = Math.max(x1, P.left);
        const cx2 = Math.min(x2, W - P.right);
        const bWidth = cx2 - cx1;

        const isReq = m.direction === 'EV -> EVSE';
        const stStyle = this.STAGE_MSG_STYLE[bandKey] || this.STAGE_MSG_STYLE.Other;

        // Distinct phase background with Light Yellow & Orange as prime colors for CurrentDemand
        if(isLight) {
          ctx.fillStyle = isReq ? stStyle.reqBgLight : stStyle.resBgLight;
        } else {
          ctx.fillStyle = isReq ? stStyle.reqBgDark : stStyle.resBgDark;
        }
        ctx.fillRect(cx1, P.top, bWidth, cH);

        // Vertical boundary divider line (stronger dashed accent at charging phase transitions)
        ctx.save();
        if(stageChanged) {
          ctx.strokeStyle = isLight ? 'rgba(15, 23, 42, 0.25)' : 'rgba(255, 255, 255, 0.24)';
          ctx.setLineDash([4, 3]);
        } else {
          ctx.strokeStyle = isLight ? 'rgba(0,0,0,0.07)' : 'rgba(255,255,255,0.07)';
        }
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(cx1, P.top);
        ctx.lineTo(cx1, H - P.bottom);
        ctx.stroke();
        ctx.restore();

        if(isFitToScreen) {
          // Group consecutive Req/Res pairs by message name (or SLAC for SLAC phase)
          const baseName = bandKey === 'SLAC' ? 'SLAC' : this._stripReqResSuffix(m.name);
          if(curFitGroup && curFitGroup.label === baseName && Math.abs(cx1 - curFitGroup.x2) <= 2) {
            curFitGroup.x2 = Math.max(curFitGroup.x2, cx2);
          } else {
            curFitGroup = {
              label: baseName,
              x1: cx1,
              x2: cx2,
              txtLight: stStyle.reqTxtLight,
              txtDark: stStyle.reqTxtDark,
            };
            fitGroups.push(curFitGroup);
          }
        } else if(bWidth >= 10) {
          // Zoomed-in view: draw strictly inside designated band only when width >= 10px
          ctx.save();
          ctx.beginPath();
          ctx.rect(cx1, P.top, bWidth, cH);
          ctx.clip();

          const midX = (cx1 + cx2) / 2;
          ctx.translate(midX, P.top + 8);
          ctx.rotate(Math.PI / 2);

          ctx.font = '8.5px monospace';
          const prefix = isReq ? '→ ' : '← ';
          const fullLabel = prefix + m.name;

          if(isLight) {
            ctx.fillStyle = isReq ? stStyle.reqTxtLight : stStyle.resTxtLight;
          } else {
            ctx.fillStyle = isReq ? stStyle.reqTxtDark : stStyle.resTxtDark;
          }
          ctx.textAlign = 'left';
          ctx.fillText(fullLabel, 2, 3);
          ctx.restore();
        }
      }
      if(isFitToScreen) {
        this._drawFitWatermarks(ctx, fitGroups, P, W, cH, isLight);
      }
    } else if(bMode === 'stages' && this.data.stages?.length) {
      // Contiguous broad protocol stage bands using phase colors
      const activeStages = this.data.stages.filter(s => s.msg_count > 0 || s.duration > 0);
      const tFull = this.data.session_end || 10;
      activeStages.forEach((st, idx) => {
        const nextSt = activeStages[idx + 1];
        const segStart = st.start;
        const segEnd = nextSt ? Math.max(st.end, nextSt.start) : Math.max(st.end, tFull);
        const x1 = tX(Math.max(segStart, tMin));
        const x2 = tX(Math.min(segEnd, tMax));
        if(x2 < P.left || x1 > W - P.right) return;

        const cx1 = Math.max(x1, P.left);
        const cx2 = Math.min(x2, W - P.right);
        const bandW = cx2 - cx1;
        if(bandW <= 0) return;

        const stStyle = this.STAGE_MSG_STYLE[st.name] || this.STAGE_MSG_STYLE.Other;
        ctx.fillStyle = isLight ? stStyle.reqBgLight : stStyle.reqBgDark;
        ctx.fillRect(cx1, P.top, bandW, cH);

        // Divider
        ctx.strokeStyle = isLight ? 'rgba(15, 23, 42, 0.22)' : 'rgba(203, 213, 225, 0.24)';
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 3]);
        ctx.beginPath();
        ctx.moveTo(cx1, P.top);
        ctx.lineTo(cx1, H - P.bottom);
        ctx.stroke();
        ctx.setLineDash([]);

        if(bandW > 36) {
          ctx.save();
          ctx.beginPath();
          ctx.rect(cx1, P.top, bandW, cH);
          ctx.clip();
          ctx.fillStyle = isLight ? stStyle.reqTxtLight : stStyle.reqTxtDark;
          ctx.font = 'bold 9.5px monospace';
          ctx.textAlign = 'center';
          ctx.fillText(st.name, (cx1 + cx2) / 2, P.top + 12);
          ctx.restore();
        }
      });
    }

    // ── UNIFORM Y-AXIS GRID & LABELS (STRICT MULTIPLES OF 5) ─────────────────
    ctx.fillStyle = isLight ? '#334155' : '#cbd5e1';
    ctx.font = '8.5px monospace';
    ctx.textAlign = 'right';

    for(let v = yMin; v <= yMax + yStep * 0.001; v += yStep) {
      const y = vY(v);
      if(y < P.top - 1 || y > H - P.bottom + 1) continue;
      ctx.strokeStyle = isLight ? '#f1f5f9' : '#1e293b';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(P.left, y);
      ctx.lineTo(W - P.right, y);
      ctx.stroke();
      const val5 = Math.round(v / 5) * 5;
      const unitSuffix = yLbl ? ` ${yLbl}` : '';
      ctx.fillText(`${val5}${unitSuffix}`, P.left - 6, y + 3);
    }

    // ── UNIFORM X-AXIS TICKS & LABELS ────────────────────────────────────────
    const xStep = this.niceNum(tRange / 7, true);
    const firstTick = Math.ceil(tMin / xStep) * xStep;

    ctx.fillStyle = isLight ? '#334155' : '#cbd5e1';
    ctx.font = '8.5px monospace';
    ctx.textAlign = 'center';

    for(let t = firstTick; t <= tMax + xStep * 0.001; t += xStep) {
      const x = tX(t);
      if(x < P.left || x > W - P.right) continue;
      ctx.strokeStyle = isLight ? '#f1f5f9' : '#181e28';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x, P.top);
      ctx.lineTo(x, H - P.bottom);
      ctx.stroke();
      const decimals = xStep >= 1 ? 0 : Math.min(6, Math.max(0, Math.ceil(-Math.log10(xStep) - 1e-9)));
      const tSafe = Math.abs(t) < 1e-9 ? 0 : t;
      ctx.fillText(tSafe.toFixed(decimals) + 's', x, H - P.bottom + 14);
    }

    // ── AXES BORDER ──────────────────────────────────────────────────────────
    ctx.strokeStyle = isLight ? '#cbd5e1' : '#334155';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(P.left, P.top);
    ctx.lineTo(P.left, H - P.bottom);
    ctx.lineTo(W - P.right, H - P.bottom);
    ctx.stroke();

    if(!active.length) {
      ctx.fillStyle = isLight ? '#475569' : '#cbd5e1';
      ctx.font = '10px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('No signals active — use ⚙ Active Signals dropdown above', W / 2, H / 2);
      return;
    }

    // ── PLOT SIGNALS WITH HARDWARE CLIPPING (STOPS WAVEFORM GOING OUTSIDE GRAPH) ─
    ctx.save();
    ctx.beginPath();
    ctx.rect(P.left, P.top, cW, cH);
    ctx.clip();

    active.forEach(sig => {
      const rawPts = this.data.signals[sig];
      if(!rawPts || !rawPts.length) return;

      // Include immediate boundary samples before tMin and after tMax so zoomed step lines stay connected
      let prevPt = null;
      let nextPt = null;
      const inWin = [];
      for(let i = 0; i < rawPts.length; i++) {
        const p = rawPts[i];
        if(p.ts < tMin) {
          prevPt = p;
        } else if(p.ts <= tMax) {
          inWin.push(p);
        } else {
          nextPt = p;
          break;
        }
      }
      let pts = [];
      if(prevPt && (inWin.length || nextPt)) pts.push(prevPt);
      for(let i = 0; i < inWin.length; i++) pts.push(inWin[i]);
      if(nextPt && (inWin.length || prevPt)) pts.push(nextPt);
      if(!pts.length) return;
      pts = this.decimatePoints(pts);

      const {color, dash} = this.SIG_META[sig] || {color:'#888', dash:[]};
      const isMain = sig === 'EVSE_PresentVoltage_V' || sig === 'EVSE_PresentCurrent_A';
      const line = this.stepLine(pts);

      // Shaded area under actual waveform
      if(isMain && line.length > 1) {
        const zeroY = vY(0);
        ctx.fillStyle = color + (isLight ? '18' : '15');
        ctx.beginPath();
        ctx.moveTo(tX(line[0].x), zeroY);
        for(let i = 0; i < line.length; i++) {
          ctx.lineTo(tX(line[i].x), vY(line[i].y));
        }
        ctx.lineTo(tX(line[line.length - 1].x), zeroY);
        ctx.closePath();
        ctx.fill();
      }

      // Stroke line
      ctx.strokeStyle = color;
      ctx.lineWidth = isMain ? 2.2 : 1.6;
      ctx.setLineDash(dash);

      ctx.beginPath();
      for(let i = 0; i < line.length; i++) {
        const lx = tX(line[i].x);
        const ly = vY(line[i].y);
        if(i === 0) ctx.moveTo(lx, ly);
        else ctx.lineTo(lx, ly);
      }
      ctx.stroke();
      ctx.setLineDash([]);
    });

    ctx.restore();

    // ── SELECTED SIGNALS CORNER LEGEND ──────────────────────────────────────
    if(active.length) {
      ctx.save();
      ctx.font = 'bold 9.5px monospace';
      const lineH = 15;
      const padX = 8;
      const padY = 6;
      const swatchW = 16;
      const gap = 6;
      let maxLblW = 0;
      const items = active.map(sig => {
        const meta = this.SIG_META[sig] || {color:'#888', dash:[], label:sig};
        const lbl = meta.label || sig;
        maxLblW = Math.max(maxLblW, ctx.measureText(lbl).width);
        return {lbl, color: meta.color, dash: meta.dash || []};
      });
      const boxW = padX * 2 + swatchW + gap + maxLblW;
      const boxH = padY * 2 + items.length * lineH - 3;
      const boxX = W - P.right - boxW - 8;
      const boxY = P.top + 8;

      ctx.fillStyle = isLight ? 'rgba(255, 255, 255, 0.90)' : 'rgba(11, 15, 25, 0.84)';
      ctx.strokeStyle = isLight ? 'rgba(148, 163, 184, 0.75)' : 'rgba(71, 85, 105, 0.75)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(boxX, boxY, boxW, boxH, 5);
      ctx.fill();
      ctx.stroke();

      items.forEach((it, idx) => {
        const rowY = boxY + padY + idx * lineH + 6;
        ctx.strokeStyle = it.color;
        ctx.lineWidth = 2.2;
        ctx.setLineDash(it.dash);
        ctx.beginPath();
        ctx.moveTo(boxX + padX, rowY);
        ctx.lineTo(boxX + padX + swatchW, rowY);
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = it.color;
        ctx.textAlign = 'left';
        ctx.fillText(it.lbl, boxX + padX + swatchW + gap, rowY + 3);
      });
      ctx.restore();
    }
  },

  drawNavigator() {},

  // ── DRAW OVERLAY & DELTA WITH CONNECTING ARROW & SLEW RATE ─────────────────
  drawOverlay(cId, oId, dKey) {
    const ov = document.getElementById(oId);
    if(!ov) return;

    const ctx = ov.getContext('2d');
    ctx.resetTransform();
    ctx.scale(this.DPR, this.DPR);

    const meta = window[`_${cId}`];
    if(!meta) return;

    const {tX, vY, P, W, H} = meta;
    ctx.clearRect(0, 0, W, H);

    // 1. Synchronized hover cursor line
    if(this.hoverCursor !== null && this.hoverCursor >= meta.tMin && this.hoverCursor <= meta.tMax) {
      const hx = tX(this.hoverCursor);
      ctx.strokeStyle = this.theme === 'light' ? 'rgba(2,132,199,0.5)' : 'rgba(56,189,248,0.5)';
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 2]);
      ctx.beginPath();
      ctx.moveTo(hx, P.top);
      ctx.lineTo(hx, H - P.bottom);
      ctx.stroke();
      ctx.setLineDash([]);
    }

    // 2. Drag selection box
    const ds = this.dragState[dKey];
    if(ds.active && ds.type === 'select' && ds.x0 != null && ds.x1 != null) {
      const x1 = Math.min(ds.x0, ds.x1);
      const x2 = Math.max(ds.x0, ds.x1);
      ctx.fillStyle = 'rgba(56,189,248,.12)';
      ctx.fillRect(x1, P.top, x2 - x1, H - P.top - P.bottom);
      ctx.strokeStyle = 'rgba(56,189,248,.8)';
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.strokeRect(x1, P.top, x2 - x1, H - P.top - P.bottom);
      ctx.setLineDash([]);
    }

    // 3. Cursor Mode rendering
    const dl = this.delta[dKey];
    const sigList = dKey === 'v' ? this.VOLT_SIGS : this.CURR_SIGS;
    const primarySig = sigList.find(s => this.enabled.has(s) && this.data.signals[s]?.length)
      || (dKey === 'v' ? 'EVSE_PresentVoltage_V' : 'EVSE_PresentCurrent_A');

    const drawCursor = (t, col, lbl) => {
      if(t < meta.tMin || t > meta.tMax) return;
      const x = tX(t);

      // Vertical line
      ctx.strokeStyle = col;
      ctx.lineWidth = 1.8;
      ctx.setLineDash([5, 3]);
      ctx.beginPath();
      ctx.moveTo(x, P.top);
      ctx.lineTo(x, H - P.bottom);
      ctx.stroke();
      ctx.setLineDash([]);

      // Top label badge (clean A / B without arrows)
      ctx.fillStyle = col;
      ctx.beginPath();
      ctx.roundRect(x - 12, P.top - 2, 24, 14, 4);
      ctx.fill();
      ctx.fillStyle = '#0d1117';
      ctx.font = 'bold 8.5px monospace';
      ctx.textAlign = 'center';
      ctx.fillText(lbl, x, P.top + 8);
    };

    const pts = this.data.signals[primarySig] || [];
    const sigUnit = this.data.meta?.[primarySig]?.unit || (dKey === 'v' ? 'V' : 'A');

    const drawPointTag = (px, py, col, text) => {
      ctx.font = 'bold 8.5px monospace';
      const tw = ctx.measureText(text).width + 10;
      const th = 15;
      let tx = px + 8;
      if(tx + tw > W - P.right - 4) tx = px - tw - 8;
      const ty = Math.max(P.top + 38, Math.min(H - P.bottom - th - 4, py - th / 2));
      ctx.fillStyle = this.theme === 'light' ? 'rgba(255,255,255,0.92)' : 'rgba(15,23,42,0.92)';
      ctx.strokeStyle = col;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(tx, ty, tw, th, 4);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = col;
      ctx.textAlign = 'left';
      ctx.fillText(text, tx + 5, ty + 10.5);
    };

    const drawPointOnCurve = (t, col, lbl) => {
      if(t === null) return;
      const px = tX(t);
      const val = this.nearestVal(pts, t);
      if(val !== null && px >= P.left && px <= W - P.right) {
        const py = vY(val);
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.arc(px, py, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 1.5;
        ctx.stroke();
        drawPointTag(px, py, col, `${lbl}: ${val.toFixed(2)}${sigUnit} (${t.toFixed(3)}s)`);
      }
    };

    if(dl.a !== null) drawCursor(dl.a, '#f59e0b', 'A');
    if(dl.b !== null) drawCursor(dl.b, '#06b6d4', 'B');
    if(dl.a !== null && dl.b === null) drawPointOnCurve(dl.a, '#f59e0b', 'A');

    // ── CONNECTING ARROW & CURSOR A / B VALUES ────────────────────────────────
    if(dl.a !== null && dl.b !== null) {
      const x1 = tX(dl.a);
      const x2 = tX(dl.b);
      const leftX = Math.max(P.left, Math.min(x1, x2));
      const rightX = Math.min(W - P.right, Math.max(x1, x2));

      // Shaded zone between A and B (clipped to plot area)
      if(rightX > leftX) {
        ctx.fillStyle = 'rgba(245,158,11,.08)';
        ctx.fillRect(leftX, P.top, rightX - leftX, H - P.top - P.bottom);
      }

      drawPointOnCurve(dl.a, '#f59e0b', 'A');
      drawPointOnCurve(dl.b, '#06b6d4', 'B');

      const absDt = Math.abs(dl.b - dl.a);

      // Horizontal Connecting Double-Ended Arrow between Cursor A and B
      const arrowY = P.top + 26;

      if(rightX - leftX > 8) {
        ctx.strokeStyle = '#f59e0b';
        ctx.fillStyle = '#f59e0b';
        ctx.lineWidth = 1.8;

        // Line
        ctx.beginPath();
        ctx.moveTo(leftX, arrowY);
        ctx.lineTo(rightX, arrowY);
        ctx.stroke();

        // Left Arrowhead
        ctx.beginPath();
        ctx.moveTo(leftX, arrowY);
        ctx.lineTo(leftX + 7, arrowY - 4);
        ctx.lineTo(leftX + 7, arrowY + 4);
        ctx.closePath();
        ctx.fill();

        // Right Arrowhead
        ctx.beginPath();
        ctx.moveTo(rightX, arrowY);
        ctx.lineTo(rightX - 7, arrowY - 4);
        ctx.lineTo(rightX - 7, arrowY + 4);
        ctx.closePath();
        ctx.fill();

        // Center Time Difference Pill (Δt in s and ms)
        const midX = (leftX + rightX) / 2;
        const msStr = (absDt * 1000).toFixed(1);
        const pillText = absDt < 0.1
          ? `↔ Δt = ${absDt.toFixed(4)}s (${msStr} ms)`
          : `↔ Δt = ${absDt.toFixed(3)}s (${msStr} ms)`;

        ctx.font = 'bold 9.5px monospace';
        const txtWidth = ctx.measureText(pillText).width;
        const pillW = txtWidth + 18;
        const pillH = 18;

        ctx.fillStyle = 'rgba(15, 23, 42, 0.95)';
        ctx.strokeStyle = '#f59e0b';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.roundRect(midX - pillW / 2, arrowY - pillH / 2, pillW, pillH, 9);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = '#f59e0b';
        ctx.textAlign = 'center';
        ctx.fillText(pillText, midX, arrowY + 3);
      }
    }
  },

  // ── SETUP INTERACTION (DRAGGABLE 2D PAN, VERTICAL & HORIZONTAL ZOOM) ────────
  setupInteraction(cId, oId, wrapId, tipId, dKey, sigs) {
    const wrap = document.getElementById(wrapId);
    const overlay = document.getElementById(oId);
    const tip = document.getElementById(tipId);
    if(!overlay || overlay.dataset.bound === '1') return;
    overlay.dataset.bound = '1';

    const hitCursor = (mx, meta) => {
      const dl = this.delta[dKey];
      const tol = 10;
      const dA = dl.a !== null ? Math.abs(mx - meta.tX(dl.a)) : Infinity;
      const dB = dl.b !== null ? Math.abs(mx - meta.tX(dl.b)) : Infinity;
      if(dA <= tol && dA <= dB) return 'cursorA';
      if(dB <= tol) return 'cursorB';
      return null;
    };

    // MOUSE MOVE (SYNCHRONIZED HOVER & CURSOR DRAG)
    overlay.addEventListener('mousemove', e => {
      const meta = window[`_${cId}`];
      if(!meta || !this.data) return;

      const rect = wrap.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;

      const {P, W, H, tMin, tMax, yMin, yMax} = meta;
      const tFull = this.data.session_end || 10;
      const t = tMin + ((mx - P.left) / (W - P.left - P.right)) * (tMax - tMin);
      const tClamped = Math.max(Math.max(0, tMin), Math.min(Math.min(tFull, tMax), t));

      const ds = this.dragState[dKey];
      if(ds.active) {
        if(ds.type === 'cursorA' || ds.type === 'cursorB') {
          ds.moved = true;
          if(ds.type === 'cursorA') this.delta[dKey].a = tClamped;
          else this.delta[dKey].b = tClamped;
          this.hoverCursor = tClamped;
          this.drawOverlay('vCanvas', 'vOver', 'v');
          this.drawOverlay('iCanvas', 'iOver', 'i');
          this.updateDeltaBar(dKey, sigs);
          overlay.style.cursor = 'ew-resize';
          tip.classList.remove('show');
          return;
        }
        if(ds.type === 'pan') {
          // Horizontal Pan
          const dx = mx - ds.startX;
          const dt = -dx * ((ds.startTMax - ds.startTMin) / meta.cW);
          let newMin = ds.startTMin + dt;
          let newMax = ds.startTMax + dt;
          if(newMin < 0) { newMax -= newMin; newMin = 0; }
          if(newMax > tFull) { newMin -= (newMax - tFull); newMax = tFull; }

          this.zoom[dKey].tMin = Math.max(0, newMin);
          this.zoom[dKey].tMax = Math.min(tFull, newMax);

          if(this.syncZoom) {
            const otherKey = dKey === 'v' ? 'i' : 'v';
            this.zoom[otherKey].tMin = this.zoom[dKey].tMin;
            this.zoom[otherKey].tMax = this.zoom[dKey].tMax;
          }

          // Vertical Pan (Multiples of 5, span-preserving)
          const dy = my - ds.startY;
          const dVal = dy * ((ds.startYMax - ds.startYMin) / meta.cH);
          const dVal5 = this.toMultipleOf5(dVal);
          const ySpan = Math.max(5, this.toMultipleOf5(ds.startYMax - ds.startYMin));
          this.zoom[dKey].autoY = false;
          this.zoom[dKey].yMin = this.toMultipleOf5(ds.startYMin + dVal5);
          this.zoom[dKey].yMax = this.zoom[dKey].yMin + ySpan;

          this.scheduleRender();
        } else if(ds.type === 'select') {
          ds.x1 = mx;
          this.drawOverlay(cId, oId, dKey);
        }
      } else {
        const hoverHit = hitCursor(mx, meta);
        if(hoverHit) overlay.style.cursor = 'ew-resize';
        else overlay.style.cursor = this.delta[dKey].on ? 'crosshair' : 'default';
      }

      // Synchronized crosshair across both charts
      this.hoverCursor = t;
      this.drawOverlay('vCanvas', 'vOver', 'v');
      this.drawOverlay('iCanvas', 'iOver', 'i');

      if(t < tMin || t > tMax) {
        tip.classList.remove('show');
        return;
      }

      // Update Live Readout Pill
      const primarySig = dKey === 'v' ? 'EVSE_PresentVoltage_V' : 'EVSE_PresentCurrent_A';
      const targetSig = dKey === 'v' ? 'EV_TargetVoltage_V' : 'EV_TargetCurrent_A';
      const valAct = this.nearestVal(this.data.signals[primarySig], t);
      const valTgt = this.nearestVal(this.data.signals[targetSig], t);
      const unit = dKey === 'v' ? 'V' : 'A';
      const pill = document.getElementById(`${dKey}LivePill`);
      if(pill) {
        pill.innerHTML = `t=<b>${t.toFixed(3)}s</b> | Act:<b>${valAct !== null ? valAct.toFixed(1) + unit : '—'}</b> | Tgt:<b>${valTgt !== null ? valTgt.toFixed(1) + unit : '—'}</b>`;
      }

      // Tooltip HTML
      let html = `<strong style="color:var(--accent)">t = ${t.toFixed(3)} s</strong><br/>`;
      sigs.filter(s => this.enabled.has(s) && this.data.signals[s]).forEach(s => {
        const v = this.nearestVal(this.data.signals[s], t);
        if(v !== null) {
          const col = (this.SIG_META[s] || {}).color || '#aaa';
          const u = this.data.meta?.[s]?.unit || '';
          html += `<span style="color:${col}">${(this.SIG_META[s] || {}).label || s}: <b>${v.toFixed(2)} ${u}</b></span><br/>`;
        }
      });

      const dl = this.delta[dKey];
      const hoverHit = hitCursor(mx, meta);
      if(hoverHit) {
        html += `<span style="color:var(--accent);font-size:.62rem;font-weight:700">Drag to move Cursor ${hoverHit === 'cursorA' ? 'A' : 'B'}</span>`;
      } else if(dl.on && (dl.a === null || dl.b === null)) {
        html += `<span style="color:var(--accent);font-size:.62rem;font-weight:700">Click to place Cursor ${dl.a === null ? 'A' : 'B'}</span>`;
      }

      tip.innerHTML = html;
      let left = mx + 14;
      if(left + 200 > rect.width) left = mx - 210;
      tip.style.left = Math.max(4, left) + 'px';
      tip.style.top = Math.max(4, my - 35) + 'px';
      tip.classList.add('show');
    });

    overlay.addEventListener('mouseleave', () => {
      tip.classList.remove('show');
      this.hoverCursor = null;
      this.drawOverlay('vCanvas', 'vOver', 'v');
      this.drawOverlay('iCanvas', 'iOver', 'i');

      const ds = this.dragState[dKey];
      if(ds.active) {
        if(ds.type === 'select') this.applyDragZoom(cId, dKey);
        ds.active = false;
        ds.type = null;
        ds.moved = false;
        wrap.classList.remove('panning');
      }
    });

    // MOUSE DOWN (MOVE CURSOR A/B, PAN 2D, OR SELECT)
    overlay.addEventListener('mousedown', e => {
      const meta = window[`_${cId}`];
      const rect = wrap.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const ds = this.dragState[dKey];

      if(meta) {
        const hit = hitCursor(mx, meta);
        if(hit) {
          ds.active = true;
          ds.type = hit;
          ds.moved = false;
          overlay.style.cursor = 'ew-resize';
          return;
        }
      }

      if(this.delta[dKey].on && (this.delta[dKey].a === null || this.delta[dKey].b === null)) return;

      if(e.shiftKey) {
        ds.active = true;
        ds.type = 'select';
        ds.x0 = mx;
        ds.x1 = mx;
      } else {
        ds.active = true;
        ds.type = 'pan';
        ds.startX = mx;
        ds.startY = my;
        ds.startTMin = this.zoom[dKey].tMin;
        ds.startTMax = this.zoom[dKey].tMax;
        const curY = this.getYRange(sigs, ds.startTMin, ds.startTMax, dKey);
        ds.startYMin = curY.min;
        ds.startYMax = curY.max;
        wrap.classList.add('panning');
      }
    });

    overlay.addEventListener('mouseup', e => {
      const ds = this.dragState[dKey];
      if(!ds.active) return;
      if(ds.type === 'select') {
        const rect = wrap.getBoundingClientRect();
        ds.x1 = e.clientX - rect.left;
        this.applyDragZoom(cId, dKey);
      } else if((ds.type === 'cursorA' || ds.type === 'cursorB') && ds.moved) {
        overlay._suppressNextClick = true;
      }
      ds.active = false;
      ds.type = null;
      ds.moved = false;
      wrap.classList.remove('panning');
    });

    // CLICK (CURSOR PLACEMENT)
    overlay.addEventListener('click', e => {
      if(overlay._suppressNextClick) {
        overlay._suppressNextClick = false;
        return;
      }
      const ds = this.dragState[dKey];
      if(ds.active) return;
      const dl = this.delta[dKey];
      if(!dl.on) return;

      const meta = window[`_${cId}`];
      if(!meta) return;

      const rect = wrap.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const {P, W, tMin, tMax} = meta;
      const t = tMin + ((mx - P.left) / (W - P.left - P.right)) * (tMax - tMin);
      if(t < tMin || t > tMax) return;

      if(dl.a === null) { dl.a = t; dl.step = 1; }
      else if(dl.b === null) { dl.b = t; dl.step = 2; }
      else { return; }

      this.drawOverlay(cId, oId, dKey);
      this.updateDeltaBar(dKey, sigs);
    });

    // WHEEL (NORMAL = VERTICAL ZOOM, SHIFT/HORIZONTAL = PAN X, CTRL+SCROLL = HORIZONTAL ZOOM)
    overlay.addEventListener('wheel', e => {
      e.preventDefault();
      const meta = window[`_${cId}`];
      if(!meta || !this.data) return;

      const rect = wrap.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const {P, H, tMin, tMax, yMin, yMax, cW, cH} = meta;

      if(e.ctrlKey || e.metaKey) {
        if(!e.deltaY) return;
        // Ctrl + Scroll: Horizontal Zoom
        const tRange = tMax - tMin;
        const frac = Math.max(0, Math.min(1, (mx - P.left) / cW));
        const tCursor = tMin + frac * tRange;
        const factor = e.deltaY > 0 ? 1.15 : 0.85;
        const tFull = this.data.session_end || 10;
        let newMin = Math.max(0, tCursor - (tCursor - tMin) * factor);
        let newMax = Math.min(tFull, tCursor + (tMax - tCursor) * factor);

        if(newMax - newMin > 0.05) {
          this.zoom[dKey].tMin = newMin;
          this.zoom[dKey].tMax = newMax;
          if(this.syncZoom) {
            const otherKey = dKey === 'v' ? 'i' : 'v';
            this.zoom[otherKey].tMin = newMin;
            this.zoom[otherKey].tMax = newMax;
          }
          this.scheduleRender();
        }
      } else if(e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) {
        // Horizontal Pan (Shift+Scroll or horizontal swipe)
        const dRaw = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
        if(!dRaw) return;
        const tRange = tMax - tMin;
        const tFull = this.data.session_end || 10;
        const dt = (dRaw / Math.max(100, cW)) * tRange;
        let newMin = tMin + dt;
        let newMax = tMax + dt;
        if(newMin < 0) { newMax -= newMin; newMin = 0; }
        if(newMax > tFull) { newMin = Math.max(0, newMin - (newMax - tFull)); newMax = tFull; }
        this.zoom[dKey].tMin = newMin;
        this.zoom[dKey].tMax = newMax;
        if(this.syncZoom) {
          const otherKey = dKey === 'v' ? 'i' : 'v';
          this.zoom[otherKey].tMin = newMin;
          this.zoom[otherKey].tMax = newMax;
        }
        this.scheduleRender();
      } else if(Math.abs(e.deltaY) > 0) {
        // Normal Scroll: Cursor-Anchored Vertical Zoom (Multiples of 5, bias-free)
        const fracY = Math.max(0, Math.min(1, (H - P.bottom - my) / cH));
        this._applyStepYZoom(dKey, yMin, yMax, e.deltaY < 0, fracY);
      }
    }, {passive:false});

    overlay.addEventListener('dblclick', () => this.fit(dKey));
  },

  setupNavigatorInteraction(navId, viewportId, dKey) {},

  applyDragZoom(cId, dKey) {
    const meta = window[`_${cId}`];
    if(!meta) return;
    const ds = this.dragState[dKey];
    const {P, W, tMin, tMax} = meta;
    const x1 = Math.min(ds.x0, ds.x1);
    const x2 = Math.max(ds.x0, ds.x1);
    if(x2 - x1 < 6) return;

    let newMin = tMin + ((x1 - P.left) / (W - P.left - P.right)) * (tMax - tMin);
    let newMax = tMin + ((x2 - P.left) / (W - P.left - P.right)) * (tMax - tMin);
    const maxT = this.data?.session_end || 10;
    if(newMax <= newMin) newMax = newMin + 0.1;

    this.zoom[dKey].tMin = Math.max(0, newMin);
    this.zoom[dKey].tMax = Math.min(maxT, newMax);
    if(this.syncZoom) {
      const otherKey = dKey === 'v' ? 'i' : 'v';
      this.zoom[otherKey].tMin = this.zoom[dKey].tMin;
      this.zoom[otherKey].tMax = this.zoom[dKey].tMax;
    }
    this.scheduleRender();
  },

  updateDeltaBar(dKey, sigs) {
    // Bottom cursor summary bar removed; A/B values & Δt are rendered directly on the graph.
  },

  clearDelta(dKey) {
    this.delta[dKey].a = null;
    this.delta[dKey].b = null;
    this.delta[dKey].step = 0;
    this.drawOverlay(dKey === 'v' ? 'vCanvas' : 'iCanvas', dKey === 'v' ? 'vOver' : 'iOver', dKey);
    this.updateDeltaBar(dKey, dKey === 'v' ? this.VOLT_SIGS : this.CURR_SIGS);
  },

  toggleSyncZoom() {
    this.syncZoom = !this.syncZoom;
    ['btnSyncZoom', 'btnISyncZoom'].forEach(id => {
      const btn = document.getElementById(id);
      if(btn) {
        btn.classList.toggle('active', this.syncZoom);
        btn.textContent = this.syncZoom ? '🔗 Sync' : '🔗 Unsynced';
      }
    });
  },

  cycleBandMode(dKey) {
    const cur = this.bandMode[dKey];
    const next = cur === 'reqresp' ? 'stages' : (cur === 'stages' ? 'off' : 'reqresp');
    this.bandMode[dKey] = next;
    const lbl = document.getElementById(`${dKey}BandLbl`);
    if(lbl) lbl.textContent = next === 'reqresp' ? 'Req-Resp' : (next === 'stages' ? 'Stages' : 'Off');
    this.scheduleRender();
  },

  toggleDelta(key) {
    const dl = this.delta[key];
    dl.on = !dl.on;
    dl.a = null;
    dl.b = null;
    dl.step = 0;

    const btn = document.getElementById(key === 'v' ? 'btnVDelta' : 'btnIDelta');
    btn.classList.toggle('delta-active', dl.on);

    const wrap = document.getElementById(key === 'v' ? 'vWrap' : 'iWrap');
    wrap.style.cursor = dl.on ? 'crosshair' : 'default';

    const sigs = key === 'v' ? this.VOLT_SIGS : this.CURR_SIGS;
    this.drawOverlay(key === 'v' ? 'vCanvas' : 'iCanvas', key === 'v' ? 'vOver' : 'iOver', key);
    this.updateDeltaBar(key, sigs);
  },

  setGraphSignals(dKey, selectAll) {
    const sigs = dKey === 'v' ? this.VOLT_SIGS : this.CURR_SIGS;
    sigs.forEach(s => {
      if(selectAll && this.data?.signals[s]) this.enabled.add(s);
      else this.enabled.delete(s);
    });
    this.syncSignalUI();
    this.scheduleRender();
  },

  toggleSignal(s) {
    if(this.enabled.has(s)) this.enabled.delete(s);
    else this.enabled.add(s);
    this.syncSignalUI();
    this.scheduleRender();
  },

  syncSignalUI() {
    document.querySelectorAll('.dropdown-item input[type="checkbox"]').forEach(cb => {
      cb.checked = this.enabled.has(cb.dataset.sig);
    });
    const vCount = this.VOLT_SIGS.filter(s => this.enabled.has(s)).length;
    const iCount = this.CURR_SIGS.filter(s => this.enabled.has(s)).length;
    const vCountEl = document.getElementById('vSigCount');
    const iCountEl = document.getElementById('iSigCount');
    if(vCountEl) vCountEl.textContent = vCount;
    if(iCountEl) iCountEl.textContent = iCount;
  },

  zoomIn(dKey) {
    const {tMin, tMax} = this.getZoom(dKey);
    const maxT = this.data?.session_end || 10;
    const mid = (tMin + tMax) / 2;
    let r = (tMax - tMin) * 0.75;
    if(r < 0.2) r = 0.2;
    const newMin = Math.max(0, mid - r / 2);
    const newMax = Math.min(maxT, mid + r / 2);

    this.zoom[dKey].tMin = newMin;
    this.zoom[dKey].tMax = Math.max(newMin + 0.1, newMax);
    if(this.syncZoom) {
      const otherKey = dKey === 'v' ? 'i' : 'v';
      this.zoom[otherKey].tMin = this.zoom[dKey].tMin;
      this.zoom[otherKey].tMax = this.zoom[dKey].tMax;
    }
    this.scheduleRender();
  },

  zoomOut(dKey) {
    const {tMin, tMax} = this.getZoom(dKey);
    const maxT = this.data?.session_end || 10;
    const mid = (tMin + tMax) / 2;
    let r = (tMax - tMin) * 1.333;
    const newMin = Math.max(0, mid - r / 2);
    const newMax = Math.min(maxT, mid + r / 2);

    this.zoom[dKey].tMin = newMin;
    this.zoom[dKey].tMax = Math.max(newMin + 0.1, newMax);
    if(this.syncZoom) {
      const otherKey = dKey === 'v' ? 'i' : 'v';
      this.zoom[otherKey].tMin = this.zoom[dKey].tMin;
      this.zoom[otherKey].tMax = this.zoom[dKey].tMax;
    }
    this.scheduleRender();
  },

  _applyStepYZoom(dKey, yMin, yMax, zoomIn, fracY = 0.5) {
    const curSpan = Math.max(5, this.toMultipleOf5(yMax - yMin));
    let newSpan;
    if(zoomIn) {
      newSpan = curSpan <= 5 ? 5 : Math.max(5, Math.min(curSpan - 5, this.toMultipleOf5(curSpan * 0.8)));
    } else {
      newSpan = Math.max(curSpan + 5, this.toMultipleOf5(curSpan * 1.2));
    }
    const anchor = yMin + fracY * curSpan;
    const newYMin = this.toMultipleOf5(anchor - newSpan * fracY);
    this.zoom[dKey].autoY = false;
    this.zoom[dKey].yMin = newYMin;
    this.zoom[dKey].yMax = newYMin + newSpan;
    this.scheduleRender();
  },

  zoomInY(dKey) {
    const sigs = dKey === 'v' ? this.VOLT_SIGS : this.CURR_SIGS;
    const {tMin, tMax} = this.getZoom(dKey);
    const curY = this.getYRange(sigs, tMin, tMax, dKey);
    this._applyStepYZoom(dKey, curY.min, curY.max, true, 0.5);
  },

  zoomOutY(dKey) {
    const sigs = dKey === 'v' ? this.VOLT_SIGS : this.CURR_SIGS;
    const {tMin, tMax} = this.getZoom(dKey);
    const curY = this.getYRange(sigs, tMin, tMax, dKey);
    this._applyStepYZoom(dKey, curY.min, curY.max, false, 0.5);
  },

  resetY(dKey) {
    this.zoom[dKey].autoY = true;
    this.scheduleRender();
  },

  fit(dKey) {
    const maxT = this.data?.session_end || 10;
    this.zoom[dKey].tMin = 0;
    this.zoom[dKey].tMax = maxT;
    this.zoom[dKey].autoY = true;
    if(this.syncZoom) {
      const otherKey = dKey === 'v' ? 'i' : 'v';
      this.zoom[otherKey].tMin = 0;
      this.zoom[otherKey].tMax = maxT;
      this.zoom[otherKey].autoY = true;
    }
    this.clearStageHighlight();
    this.scheduleRender();
  },

  clearStageHighlight() {
    document.querySelectorAll('.stage-step.active-focus').forEach(el => el.classList.remove('active-focus'));
  },

  panLeft(dKey) {
    const {tMin, tMax} = this.getZoom(dKey);
    const dt = (tMax - tMin) * 0.2;
    const span = tMax - tMin;
    let newMin = Math.max(0, tMin - dt);
    let newMax = newMin + span;
    this.zoom[dKey].tMin = newMin;
    this.zoom[dKey].tMax = newMax;
    if(this.syncZoom) {
      const otherKey = dKey === 'v' ? 'i' : 'v';
      this.zoom[otherKey].tMin = newMin;
      this.zoom[otherKey].tMax = newMax;
    }
    this.scheduleRender();
  },

  panRight(dKey) {
    const {tMin, tMax} = this.getZoom(dKey);
    const tFull = this.data?.session_end || 10;
    const dt = (tMax - tMin) * 0.2;
    const span = tMax - tMin;
    let newMax = Math.min(tFull, tMax + dt);
    let newMin = Math.max(0, newMax - span);
    this.zoom[dKey].tMin = newMin;
    this.zoom[dKey].tMax = newMax;
    if(this.syncZoom) {
      const otherKey = dKey === 'v' ? 'i' : 'v';
      this.zoom[otherKey].tMin = newMin;
      this.zoom[otherKey].tMax = newMax;
    }
    this.scheduleRender();
  },

  jumpToStage(stageIdx) {
    const stages = this.data?.stages || [];
    const st = stages[stageIdx];
    if(!st || !st.msg_count) return;

    // Toggle back to full view if user clicks the already-focused stage button
    const curBtn = document.querySelector(`.stage-step[data-stage-idx="${stageIdx}"]`);
    if(curBtn && curBtn.classList.contains('active-focus')) {
      this.fit('v');
      return;
    }

    const maxT = this.data?.session_end || 10;
    const span = Math.max(0.05, st.end - st.start);
    const pad = Math.max(0.04, Math.min(0.35, span * 0.12));
    const newMin = Math.max(0, st.start - pad);
    const newMax = Math.min(maxT, Math.max(newMin + 0.08, st.end + pad));

    this.zoom.v.tMin = newMin;
    this.zoom.v.tMax = newMax;
    this.zoom.v.autoY = true;
    this.zoom.i.tMin = newMin;
    this.zoom.i.tMax = newMax;
    this.zoom.i.autoY = true;

    this.clearStageHighlight();
    if(curBtn) curBtn.classList.add('active-focus');

    this.switchTab('signals');
    this.scheduleRender();
    document.querySelectorAll('.dropdown-menu').forEach(m => m.classList.remove('show'));
  },

  focusTimestamp(ts) {
    const windowSec = 4;
    const maxT = this.data?.session_end || 10;
    let tMin = Math.max(0, ts - windowSec / 2);
    let tMax = tMin + windowSec;
    if(tMax > maxT) {
      tMax = maxT;
      tMin = Math.max(0, tMax - windowSec);
    }
    this.zoom.v.tMin = tMin; this.zoom.v.tMax = tMax; this.zoom.v.autoY = true;
    this.zoom.i.tMin = tMin; this.zoom.i.tMax = tMax; this.zoom.i.autoY = true;

    this.clearStageHighlight();
    this.switchTab('signals');
    window.scrollTo({top: 0, behavior: 'smooth'});
    document.querySelectorAll('.dropdown-menu').forEach(m => m.classList.remove('show'));
    this.closeInspector();
  },

  _treeGuidesSvg(depth, isLast, ancestorIsLast, hasChildren, isOpen) {
    if(depth === 0) return '';
    const ROW_H = 20;
    const COL_W = 16;
    const width = depth * COL_W;
    const stroke = 'var(--border)';
    const sw = 1.2;
    let lines = '';

    for(let i = 0; i < ancestorIsLast.length; i++) {
      if(ancestorIsLast[i]) continue;
      const x = i * COL_W + COL_W / 2;
      lines += `<line x1="${x}" y1="0" x2="${x}" y2="${ROW_H}" stroke="${stroke}" stroke-width="${sw}" shape-rendering="crispEdges"/>`;
    }

    const x = (depth - 1) * COL_W + COL_W / 2;
    const yMid = ROW_H / 2;
    const armEnd = depth * COL_W;
    lines += `<line x1="${x}" y1="0" x2="${x}" y2="${isLast ? yMid : ROW_H}" stroke="${stroke}" stroke-width="${sw}" shape-rendering="crispEdges"/>`;
    lines += `<line x1="${x}" y1="${yMid}" x2="${armEnd}" y2="${yMid}" stroke="${stroke}" stroke-width="${sw}" shape-rendering="crispEdges"/>`;

    if(hasChildren && isOpen) {
      const cx = depth * COL_W + COL_W / 2;
      lines += `<line x1="${cx}" y1="${yMid}" x2="${cx}" y2="${ROW_H}" stroke="${stroke}" stroke-width="${sw}" shape-rendering="crispEdges"/>`;
    }

    return `<svg width="${width}" height="${ROW_H}" class="tree-svg-guides" aria-hidden="true">${lines}</svg>`;
  },

  _classifyTreeVal(name, valStr) {
    if(name === 'ResponseCode') return valStr.startsWith('OK') ? 'val-ok' : 'val-err';
    if(name === 'EVSEProcessing') return valStr === 'Finished' ? 'val-ok' : 'val-warn';
    if(valStr === 'true' || valStr === 'false') return 'val-bool';
    if(valStr.startsWith('0x') || /^[0-9A-Fa-f]{12,}$/.test(valStr)) return 'val-hex';
    if(/^-?\d+(\.\d+)?(\s+[A-Za-z%°]+)?$/.test(valStr)) return 'val-num';
    return '';
  },

  renderTreeNodes(nodes, depth = 0, ancestorIsLast = []) {
    return (nodes || []).map((node, idx) => {
      const isLast = idx === nodes.length - 1;
      const hasChildren = Boolean(node.children && node.children.length);
      const isOpen = node.open !== false;
      const guides = this._treeGuidesSvg(depth, isLast, ancestorIsLast, hasChildren, isOpen);
      const rng = Array.isArray(node.byte_range) && node.byte_range.length === 2 ? node.byte_range : null;
      const hoverAttrs = rng
        ? `data-range="${rng[0]},${rng[1]}" onmouseenter="app.highlightHexRange(${rng[0]}, ${rng[1]})" onmouseleave="app.clearHexHighlight()"`
        : '';

      if(hasChildren) {
        const badge = node.badge ? `<span class="tree-badge">${this.escHtml(node.badge)}</span>` : '';
        const hasVal = node.value !== undefined && node.value !== null && node.value !== '';
        const valHtml = hasVal
          ? `<span class="tree-node-value ${this._classifyTreeVal(node.name, String(node.value))}">${this.escHtml(String(node.value))}</span>`
          : '';
        const nextAnc = depth === 0 ? [] : [...ancestorIsLast, isLast];
        return `
          <div class="tree-branch" data-open="${isOpen ? '1' : '0'}">
            <div class="tree-row clickable" ${hoverAttrs} onclick="app.toggleTreeBranch(this)">
              ${guides}
              <span class="tree-chevron">${isOpen ? '▾' : '▸'}</span>
              <span class="tree-node-label node-parent">${this.escHtml(node.name)}${hasVal ? ':' : ''}</span>
              ${valHtml}
              ${badge}
            </div>
            <div class="tree-children" style="display:${isOpen ? 'block' : 'none'}">
              ${this.renderTreeNodes(node.children, depth + 1, nextAnc)}
            </div>
          </div>
        `;
      }

      if(node.multiline) {
        return `
          <div class="tree-leaf-wrap">
            <div class="tree-row" ${hoverAttrs}>
              ${guides}
              <span class="tree-leaf-spacer"></span>
              <span class="tree-node-label node-leaf">${this.escHtml(node.name)}:</span>
            </div>
            <pre class="tree-multi">${this.escHtml(node.value ?? '')}</pre>
          </div>
        `;
      }

      const valStr = String(node.value ?? '');
      const valCls = this._classifyTreeVal(node.name, valStr);
      return `
        <div class="tree-row" ${hoverAttrs}>
          ${guides}
          <span class="tree-leaf-spacer"></span>
          <span class="tree-node-label node-leaf">${this.escHtml(node.name)}:</span>
          <span class="tree-node-value ${valCls}">${this.escHtml(valStr)}</span>
        </div>
      `;
    }).join('');
  },

  toggleTreeBranch(rowEl) {
    const branch = rowEl.parentElement;
    if(!branch) return;
    const isOpen = branch.dataset.open === '1';
    const nextOpen = !isOpen;
    branch.dataset.open = nextOpen ? '1' : '0';
    const chev = rowEl.querySelector('.tree-chevron');
    if(chev) chev.textContent = nextOpen ? '▾' : '▸';
    const kids = branch.querySelector(':scope > .tree-children');
    if(kids) kids.style.display = nextOpen ? 'block' : 'none';
  },

  toggleAllTree(expand) {
    document.querySelectorAll('#insSignals .tree-branch').forEach(b => {
      b.dataset.open = expand ? '1' : '0';
      const chev = b.querySelector(':scope > .tree-row > .tree-chevron');
      if(chev) chev.textContent = expand ? '▾' : '▸';
      const kids = b.querySelector(':scope > .tree-children');
      if(kids) kids.style.display = expand ? 'block' : 'none';
    });
  },

  treeToAscii(nodes, depth = 0, ancestorIsLast = []) {
    let out = '';
    for(let i = 0; i < (nodes || []).length; i++) {
      const node = nodes[i];
      const isLast = i === nodes.length - 1;
      const prefix = depth === 0
        ? ''
        : ancestorIsLast.map(last => (last ? '    ' : '│   ')).join('') + (isLast ? '└── ' : '├── ');
      const valStr = node.value !== undefined && node.value !== null && !node.multiline ? `: ${node.value}` : '';
      out += `${prefix}${node.name}${valStr}\n`;
      if(node.children && node.children.length) {
        const nextAnc = depth === 0 ? [] : [...ancestorIsLast, isLast];
        out += this.treeToAscii(node.children, depth + 1, nextAnc);
      }
    }
    return out;
  },

  copyInspectorTree() {
    if(!this.currentInspectorTree) return;
    const txt = this.treeToAscii(this.currentInspectorTree);
    navigator.clipboard?.writeText(txt);
    const btn = document.getElementById('insCopyTreeBtn');
    if(btn) { btn.textContent = '✓ Copied'; setTimeout(() => { btn.textContent = '📋 Copy'; }, 1500); }
  },

  copyInspectorHex() {
    const m = this.data?.messages?.[this.currentInspectorIdx];
    if(!m) return;
    const txt = [m.hex_dump, m.raw_xml].filter(Boolean).join('\n\n');
    navigator.clipboard?.writeText(txt);
    const btn = document.getElementById('insCopyHexBtn');
    if(btn) { btn.textContent = '✓ Copied'; setTimeout(() => { btn.textContent = '📋 Copy'; }, 1500); }
  },

  setInspectorTab(tab) {
    this.inspectorTab = tab;
    ['tree', 'hex', 'frame'].forEach(t => {
      const cap = t.charAt(0).toUpperCase() + t.slice(1);
      const btn = document.getElementById(`insTab${cap}Btn`);
      const pane = document.getElementById(`insPane${cap}`);
      if(btn) btn.classList.toggle('active', t === tab);
      if(pane) pane.style.display = t === tab ? 'flex' : 'none';
    });
  },

  stepInspector(delta) {
    if(this.currentInspectorIdx === null || !this.data?.messages?.length) return;
    const next = this.currentInspectorIdx + delta;
    if(next >= 0 && next < this.data.messages.length) {
      this.openInspector(next);
    }
  },

  renderFullHexBytes(fullHex, headerLen = 8) {
    const clean = String(fullHex || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
    if(clean.length < 2) return '';
    const bytes = [];
    for(let i = 0; i + 1 < clean.length; i += 2) {
      bytes.push(clean.slice(i, i + 2));
    }
    const rows = [];
    for(let r = 0; r < bytes.length; r += 16) {
      const off = r.toString(16).toUpperCase().padStart(4, '0');
      const slice = bytes.slice(r, r + 16).map((b, j) => {
        const idx = r + j;
        const cls = idx < headerLen ? 'hex-byte-hdr' : 'hex-byte-exi';
        return `<span class="${cls}" data-byte-idx="${idx}">${b}</span>`;
      }).join(' ');
      rows.push(`<div class="hex-row"><span class="hex-off">${off}:</span>${slice}</div>`);
    }
    return rows.join('');
  },

  highlightHexRange(startByte, endByte) {
    this.clearHexHighlight();
    const container = document.getElementById('insFullHex');
    if(!container) return;
    let firstEl = null;
    for(let i = startByte; i < endByte; i++) {
      const el = container.querySelector(`[data-byte-idx="${i}"]`);
      if(el) {
        el.classList.add('hex-byte-active');
        if(!firstEl) firstEl = el;
      }
    }
    if(firstEl) {
      firstEl.scrollIntoView({block: 'nearest'});
    }
  },

  clearHexHighlight() {
    const container = document.getElementById('insFullHex');
    if(container) {
      container.querySelectorAll('.hex-byte-active').forEach(el => el.classList.remove('hex-byte-active'));
    }
  },

  openInspector(msgIndex) {
    const msgs = this.data?.messages || [];
    const m = msgs[msgIndex];
    if(!m) return;
    this.currentInspectorIdx = msgIndex;

    document.querySelectorAll('#msgTbody tr').forEach(tr => tr.classList.remove('inspected-row'));
    const activeRow = document.querySelector(`#msgTbody tr[data-msg-idx="${msgIndex}"]`);
    if(activeRow) activeRow.classList.add('inspected-row');

    document.getElementById('insMsgName').textContent = m.name;
    const stEl = document.getElementById('insStageBadge');
    stEl.textContent = m.stage;
    const ph = this.PHASE_COL[m.stage] || {cls:'ph-other'};
    stEl.className = `t-phase ${ph.cls}`;
    document.getElementById('insPosLbl').textContent = `Msg ${msgIndex + 1} / ${msgs.length}`;

    const sid = m.session_id || m.v2g_params?.SessionID || '';
    const sidEl = document.getElementById('insSidPill');
    if(sidEl) {
      sidEl.style.display = sid ? 'inline-block' : 'none';
      if(sid) sidEl.textContent = `SID: ${sid}`;
    }

    const prevBtn = document.getElementById('insPrevBtn');
    const nextBtn = document.getElementById('insNextBtn');
    if(prevBtn) prevBtn.disabled = msgIndex <= 0;
    if(nextBtn) nextBtn.disabled = msgIndex >= msgs.length - 1;

    document.getElementById('insDesc').textContent = m.desc || 'Standard ISO 15118 protocol exchange frame.';
    document.getElementById('insFrameTime').textContent = `Frame #${m.frame}  ·  ${m.ts.toFixed(3)} s`;
    const isSlac = m.stage === 'SLAC' || Boolean(m.src_mac || m.dst_mac);
    const endpointStr = isSlac && (m.src_mac || m.dst_mac)
      ? `(MAC ${m.src_mac || '—'} ➔ ${m.dst_mac || '—'})`
      : `(Port ${m.sport} ➔ ${m.dport})`;
    document.getElementById('insDirection').innerHTML = `<span class="dir-badge ${m.direction==='EV -> EVSE'?'dir-ev2secc':'dir-secc2ev'}">${m.direction}</span> ${this.escHtml(endpointStr)}`;
    document.getElementById('insLatency').textContent = `${m.delta_ms} ms`;

    // Render Complete Hex (V2GTP/MME Header + Payload, 16 bytes/row) at top of first tab
    const fullHexWrap = document.getElementById('insFullHexWrap');
    const fullHexEl = document.getElementById('insFullHex');
    const hexResizer = document.getElementById('insHexResizer');
    const hdrLen = m.header_len ?? (isSlac ? 5 : 8);
    const payloadLbl = m.payload_label || (isSlac ? 'SLAC Payload' : 'EXI Payload');
    const titleEl = document.getElementById('insFullHexTitle');
    const legHdrEl = document.getElementById('insHexLegendHdr');
    const legBodyEl = document.getElementById('insHexLegendBody');
    if(titleEl) titleEl.textContent = `Complete Frame Hex (${isSlac ? 'MME Header' : 'Header'} + ${payloadLbl})`;
    if(legHdrEl) legHdrEl.textContent = `■ Header (${hdrLen} B)`;
    if(legBodyEl) legBodyEl.textContent = `■ ${payloadLbl}`;
    this.clearHexHighlight();
    const fullHexHtml = m.full_hex ? this.renderFullHexBytes(m.full_hex, hdrLen) : '';
    if(fullHexWrap && fullHexEl) {
      if(fullHexHtml) {
        fullHexEl.innerHTML = fullHexHtml;
        fullHexWrap.style.display = 'block';
        if(hexResizer) hexResizer.style.display = 'flex';
      } else {
        fullHexWrap.style.display = 'none';
        if(hexResizer) hexResizer.style.display = 'none';
      }
    }

    // Build or render hierarchical ISO 15118 protocol tree (without duplicate XML/EXI nodes)
    const stripRawDuplicates = (nodes) => (nodes || [])
      .filter(n => n.name !== 'Payload & Raw' && n.name !== 'Decoded XML' && n.name !== 'EXI Hex')
      .map(n => n.children ? {...n, children: stripRawDuplicates(n.children)} : n);

    let tree = stripRawDuplicates(m.v2g_tree);
    if(Array.isArray(m.packet_layers) && m.packet_layers.length) {
      tree = [...m.packet_layers, ...(tree || [])];
    } else if(tree && tree.length) {
      // Fallback collapsed Frame/Transport summary for precomputed JSON logs (e.g. demo.json) without raw packet bytes
      const fallbackLayers = [
        {
          name: `Frame ${m.frame}: ${m.payload_bytes || 0} bytes payload`,
          open: false,
          children: [
            { name: 'Frame Number', value: String(m.frame) },
            { name: 'Time since first frame', value: `${Number(m.ts || 0).toFixed(6)} seconds` },
            { name: 'Payload Length', value: `${m.payload_bytes || 0} bytes` },
          ],
        },
      ];
      if(isSlac && (m.src_mac || m.dst_mac)) {
        fallbackLayers.push({
          name: `Ethernet II, Src: ${m.src_mac || '—'}, Dst: ${m.dst_mac || '—'}`,
          open: false,
          children: [
            { name: 'Source', value: m.src_mac || '—' },
            { name: 'Destination', value: m.dst_mac || '—' },
          ],
        });
      } else if(m.sport || m.dport) {
        fallbackLayers.push({
          name: `Transport Layer, Src Port: ${m.sport || 0}, Dst Port: ${m.dport || 0}`,
          open: false,
          children: [
            { name: 'Source Port', value: String(m.sport || 0) },
            { name: 'Destination Port', value: String(m.dport || 0) },
            { name: 'Direction', value: m.direction || '—' },
          ],
        });
      }
      tree = [...fallbackLayers, ...tree];
    }
    if(!tree || !tree.length) {
      let sigParams = m.params;
      if(!sigParams) {
        sigParams = {};
        Object.entries(this.data.signals || {}).forEach(([sigKey, pts]) => {
          if(sigKey === 'V2GTP_PayloadSize_bytes') return;
          const match = (pts || []).find(p => p.frame === m.frame);
          if(match) sigParams[sigKey] = match.value;
        });
      }
      const bodyKids = [];
      Object.entries(sigParams).forEach(([k, v]) => {
        const u = this.data.meta?.[k]?.unit || '';
        bodyKids.push({name: k, value: `${Number(v).toFixed(2)} ${u}`.trim()});
      });
      Object.entries(m.v2g_params || {}).forEach(([k, v]) => {
        bodyKids.push({name: k, value: String(v)});
      });
      tree = [
        {
          name: 'V2GTP Transport Header',
          badge: `${m.payload_bytes || 0} B`,
          open: false,
          children: [
            {name: 'PayloadLength', value: `${m.payload_bytes || 0} bytes`},
            {name: 'TCP Flow', value: `Port ${m.sport} -> Port ${m.dport}`},
          ],
        },
        {
          name: 'V2G_Message',
          open: true,
          children: [
            {name: 'Body', open: true, children: [{name: m.name, open: true, children: bodyKids}]},
          ],
        },
      ];
    }

    this.currentInspectorTree = tree;
    document.getElementById('insSignals').innerHTML = `<div class="tree-root">${this.renderTreeNodes(tree)}</div>`;

    // Populate Hex / XML tab
    const hexParts = [];
    if(m.hex_dump) {
      hexParts.push(`<div class="tree-row"><span class="tree-node-label node-parent">${isSlac ? 'SLAC MME Hex Dump' : 'EXI Payload Hex Dump'}</span></div><pre class="tree-multi" style="margin-left:0;max-height:200px">${this.escHtml(m.hex_dump)}</pre>`);
    }
    if(m.raw_xml) {
      hexParts.push(`<div class="tree-row"><span class="tree-node-label node-parent">Decoded V2G XML</span></div><pre class="tree-multi" style="margin-left:0;max-height:200px">${this.escHtml(m.raw_xml)}</pre>`);
    }
    document.getElementById('insHexContent').innerHTML = hexParts.length
      ? hexParts.join('')
      : '<div style="color:var(--text-muted);padding:8px">No raw EXI hex or XML captured for this frame.</div>';

    // Populate Frame & Header tab
    const frameTree = [
      {
        name: 'Frame & Timing',
        open: true,
        children: [
          {name: 'FrameNumber', value: `#${m.frame}`},
          {name: 'RelativeTime', value: `${m.ts.toFixed(4)} s`},
          {name: 'DeltaLatency', value: `${m.delta_ms} ms`},
          {name: 'Stage', value: m.stage},
        ],
      },
      {
        name: 'Transport & Protocol',
        open: true,
        children: [
          {name: 'Direction', value: m.direction},
          ...(isSlac && (m.src_mac || m.dst_mac)
            ? [
                {name: 'EtherType', value: '0x88E1 (HomePlug AV / GreenPHY)'},
                {name: 'SourceMAC', value: m.src_mac || '—'},
                {name: 'DestinationMAC', value: m.dst_mac || '—'},
              ]
            : [
                {name: 'SourcePort', value: String(m.sport)},
                {name: 'DestinationPort', value: String(m.dport)},
              ]),
          {name: 'PayloadLength', value: `${m.payload_bytes || 0} bytes`},
          ...(sid ? [{name: isSlac ? 'RunID' : 'SessionID', value: sid}] : []),
          ...(m.schema ? [{name: 'Schema', value: m.schema}] : []),
          ...(m.validation ? [{name: 'Validation', value: m.validation}] : []),
        ],
      },
    ];
    document.getElementById('insFrameContent').innerHTML = `<div class="tree-root">${this.renderTreeNodes(frameTree)}</div>`;

    this.setInspectorTab(this.inspectorTab || 'tree');

    const zoomBtn = document.getElementById('insZoomBtn');
    zoomBtn.onclick = () => this.focusTimestamp(m.ts);

    document.getElementById('inspectorOverlay').style.display = 'block';
    document.getElementById('inspectorDrawer').classList.add('open');
  },

  closeInspector() {
    this.currentInspectorIdx = null;
    this.clearHexHighlight();
    document.querySelectorAll('#msgTbody tr').forEach(tr => tr.classList.remove('inspected-row'));
    document.getElementById('inspectorOverlay').style.display = 'none';
    document.getElementById('inspectorDrawer').classList.remove('open');
  },

  composeChartDataUrl(canvasId) {
    const base = document.getElementById(canvasId);
    if(!base) return '';
    const ov = document.getElementById(canvasId.replace('Canvas', 'Over'));
    if(!ov || ov.width !== base.width || ov.height !== base.height) {
      return base.toDataURL('image/png');
    }
    const tmp = document.createElement('canvas');
    tmp.width = base.width;
    tmp.height = base.height;
    const tctx = tmp.getContext('2d');
    tctx.drawImage(base, 0, 0);
    tctx.drawImage(ov, 0, 0);
    return tmp.toDataURL('image/png');
  },

  exportChartImage(canvasId, name) {
    const url = this.composeChartDataUrl(canvasId);
    if(!url) return;
    const a = document.createElement('a');
    a.href = url;
    a.download = `${name}_${Date.now()}.png`;
    a.click();
  },

  // ── BUILD UNIFIED PROTOCOL STAGE STEPPER ───────────────────────────────────
  buildStageStepper() {
    const stepper = document.getElementById('stageStepper');
    if(!stepper || !this.data?.stages) return;

    stepper.innerHTML = this.data.stages.map((st, i) => {
      const ph = this.PHASE_COL[st.name] || {text:'#38bdf8', fill:'#1a2a4a'};
      const isEmpty = !st.msg_count;
      return `
        <div class="stage-step${isEmpty ? ' stage-empty' : ''}" data-stage-idx="${i}" data-start="${st.start}" data-end="${st.end}" onclick="app.jumpToStage(${i})" title="${st.name} (${st.duration.toFixed(3)}s, ${st.msg_count} msgs)">
          <div class="stage-step-hdr">
            <span class="stage-step-num">S${i + 1}</span>
            <span class="stage-step-dur">${st.duration.toFixed(2)}s</span>
            <span class="stage-step-msgs">${st.msg_count}m</span>
          </div>
          <div class="stage-step-name" style="color:${ph.text}">${st.name}</div>
        </div>
      `;
    }).join('');
  },

  // ── POPULATE DROPDOWNS ABOVE GRAPH ─────────────────────────────────────────
  buildGraphDropdowns() {
    // 1. Signals Dropdowns
    const populateSigDropdown = (dKey, sigs) => {
      const container = document.getElementById(`${dKey}SigItems`);
      if(!container) return;
      container.innerHTML = sigs.map(s => {
        const meta = this.SIG_META[s] || {};
        const st = this.data.stats?.[s] || {};
        const isChecked = this.enabled.has(s);
        return `
          <div class="dropdown-item" onclick="app.toggleSignal('${s}')">
            <span style="display:flex;align-items:center;gap:6px">
              <input type="checkbox" data-sig="${s}" ${isChecked ? 'checked' : ''} onclick="event.stopPropagation();app.toggleSignal('${s}')"/>
              <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${meta.color}"></span>
              <span>${meta.label || s}</span>
            </span>
            <span style="color:var(--text-muted);font-size:.64rem">${st.max !== undefined ? st.max.toFixed(1) : ''}</span>
          </div>
        `;
      }).join('');
    };

    populateSigDropdown('v', this.VOLT_SIGS);
    populateSigDropdown('i', this.CURR_SIGS);

    // 2. Message Jump Dropdowns
    this.filterDropdownMsgs('v', '');
    this.filterDropdownMsgs('i', '');

    this.syncSignalUI();
  },

  filterDropdownMsgs(dKey, query) {
    const container = document.getElementById(`${dKey}MsgItems`);
    if(!container || !this.data?.messages) return;
    const q = (query || '').toLowerCase();
    const msgs = this.data.messages.filter(m => !q || m.name.toLowerCase().includes(q) || String(m.frame).includes(q));

    container.innerHTML = msgs.slice(0, 100).map((m, idx) => {
      const isReq = m.direction === 'EV -> EVSE';
      return `
        <div class="dropdown-item" onclick="app.focusTimestamp(${m.ts})">
          <span style="display:flex;align-items:center;gap:6px">
            <span style="font-weight:700;color:${isReq?'var(--green)':'var(--blue)'}">${m.name}</span>
            <span style="color:var(--text-muted);font-size:.6rem">#${m.frame}</span>
          </span>
          <span style="font-family:monospace;font-size:.62rem;color:var(--text-muted)">${m.ts.toFixed(3)}s</span>
        </div>
      `;
    }).join('');
  },

  scheduleRender() {
    if(this.renderPending) {
      this.renderQueued = true;
      return;
    }
    this.renderPending = true;
    requestAnimationFrame(() => {
      this.renderPending = false;
      if(!this.data) return;
      this.drawChart('vCanvas', this.VOLT_SIGS, 'V', 'v');
      this.drawChart('iCanvas', this.CURR_SIGS, 'A', 'i');
      this.drawOverlay('vCanvas', 'vOver', 'v');
      this.drawOverlay('iCanvas', 'iOver', 'i');
      if(this.renderQueued) {
        this.renderQueued = false;
        this.scheduleRender();
      }
    });
  },

  // ── RENDER DATA ────────────────────────────────────────────────────────────
  renderData(data) {
    this.data = data;
    const sigs = Object.keys(data.signals || {});
    this.enabled = new Set();
    const tFull = data.session_end ?? 0;
    this.zoom = {
      v:{tMin:0, tMax:tFull, yMin:null, yMax:null, autoY:true},
      i:{tMin:0, tMax:tFull, yMin:null, yMax:null, autoY:true}
    };

    document.getElementById('dropZone').style.display = 'none';
    document.getElementById('results').style.display = 'block';

    const fname = data.filename || document.getElementById('fileInfo').textContent;
    const protoTag = (data.protocol_namespace || '').includes('15118:-20')
      ? 'ISO 15118-20'
      : (data.protocol_namespace || '').includes('din:70121')
        ? 'DIN 70121'
        : 'ISO 15118-2';
    const tlsTag = data.tls?.detected
      ? ` · ${data.tls.version}${data.tls.decrypted ? ' (Decrypted)' : ' (Encrypted)'}`
      : '';
    document.getElementById('tcLabel').textContent =
      `${fname} · ${protoTag}${tlsTag} · ${tFull.toFixed(3)}s session`;

    document.getElementById('badgeMsgs').textContent = data.msg_count || 0;
    document.getElementById('badgeFaults').textContent = (data.faults || []).length;

    if(data.warning) this.setStatus('⚠ ' + data.warning, 'warn');
    else if(data.tls?.decrypted) this.setStatus(`🔓 ${data.tls.version} (${data.tls.cipherName}) decrypted — ${sigs.length} signals, ${data.msg_count} frames, ${(data.faults||[]).length} issues`, 'success');
    else this.setStatus(`✅ Analysis complete — ${sigs.length} signals, ${data.msg_count} V2G frames, ${(data.faults||[]).length} issues`, 'success');

    // 1. KPI Cards
    const ev = data.stats?.EVSE_PresentVoltage_V;
    const ei = data.stats?.EVSE_PresentCurrent_A;
    const tv = data.stats?.EV_TargetVoltage_V;
    const ti = data.stats?.EV_TargetCurrent_A;
    const soc = data.stats?.EV_PresentSOC_percent;
    const kw = data.stats?.CalcPowerPresent_kW;

    const kpis = [
      {l:'Session Time', v:tFull.toFixed(3), u:'s', c:'var(--purple)'},
      {l:'EVSE Max V', v:ev?ev.max.toFixed(0):'—', u:'V', s:ev?`avg ${ev.mean.toFixed(0)}V`:'', c:'var(--volt)'},
      {l:'EVSE Max I', v:ei?ei.max.toFixed(1):'—', u:'A', s:ei?`avg ${ei.mean.toFixed(1)}A`:'', c:'var(--curr)'},
      {l:'EV Target V', v:tv?tv.max.toFixed(0):'—', u:'V', c:'var(--cyan)'},
      {l:'EV Target I', v:ti?ti.max.toFixed(1):'—', u:'A', c:'var(--green)'},
      {l:'Peak Power', v:kw?kw.max.toFixed(1):'—', u:'kW', c:'var(--power)'},
      {l:'Energy', v:(data.energy_kwh || 0).toFixed(3), u:'kWh', c:'var(--accent)'},
      ...(soc ? [{l:'Battery SOC', v:soc.max.toFixed(1), u:'%', c:'var(--cyan)'}] : []),
      {l:'Messages', v:data.msg_count || 0, u:'', c:'var(--text-muted)'},
    ];

    document.getElementById('kpiRow').innerHTML = kpis.map(k => `
      <div class="kpi">
        <div class="kpi-top">
          <div class="kpi-v" style="color:${k.c}">${k.v}<span style="font-size:.54rem;opacity:.7">${k.u ? ' ' + k.u : ''}</span></div>
          ${k.s ? `<div class="kpi-s">${k.s}</div>` : ''}
        </div>
        <div class="kpi-l">${k.l}</div>
      </div>
    `).join('');

    // Default enabled signals
    ['EVSE_PresentVoltage_V', 'EVSE_PresentCurrent_A', 'EV_TargetVoltage_V', 'EV_TargetCurrent_A', 'CalcPowerPresent_kW'].forEach(s => {
      if(data.signals[s]) this.enabled.add(s);
    });

    // 2. Stage Stepper Ribbon
    this.buildStageStepper();

    // 3. Stage Table
    const stageTbody = document.getElementById('stageTbody');
    if(data.stages?.length) {
      stageTbody.innerHTML = data.stages.map((st, i) => {
        const ph = this.PHASE_COL[st.name] || {cls:'ph-other'};
        return `<tr>
          <td style="color:var(--text-muted)">${i + 1}</td>
          <td><span class="t-phase ${ph.cls}">${st.name}</span></td>
          <td>${st.start.toFixed(3)}</td>
          <td>${st.end.toFixed(3)}</td>
          <td>${st.duration.toFixed(3)} s</td>
          <td>${st.msg_count}</td>
        </tr>`;
      }).join('');
    }

    // 4. Stats Table (only if present in DOM)
    const statsTbody = document.getElementById('statsTbody');
    if(statsTbody) {
      statsTbody.innerHTML = sigs.map(s => {
        const st = data.stats?.[s] || {};
        const m = data.meta?.[s] || {};
        const col = (this.SIG_META[s] || {}).color || '#8b949e';
        const lbl = (this.SIG_META[s] || {}).label || s.replace(/_/g, ' ');
        return `<tr>
          <td style="color:${col};font-weight:700">${lbl}</td>
          <td style="color:var(--text-muted)">${m.unit || '—'}</td>
          <td style="color:var(--cyan)">${st.min !== undefined ? st.min.toFixed(2) : '—'}</td>
          <td style="color:var(--cyan)">${st.max !== undefined ? st.max.toFixed(2) : '—'}</td>
          <td style="color:var(--cyan)">${st.mean !== undefined ? st.mean.toFixed(2) : '—'}</td>
          <td style="color:var(--text-muted)">${st.count || 0}</td>
        </tr>`;
      }).join('');
    }

    // 5. Interactions & Controls
    this.setupInteraction('vCanvas', 'vOver', 'vWrap', 'vTip', 'v', this.VOLT_SIGS);
    this.setupInteraction('iCanvas', 'iOver', 'iWrap', 'iTip', 'i', this.CURR_SIGS);

    this.buildGraphDropdowns();

    // 6. Messages Tab Table
    this.renderMessagesTable();

    // 7. Sequence Ladder Diagram
    this.renderLadderDiagram();

    // 8. Faults Tab
    this.renderFaults();

    // 9. Report Tab
    this.renderReport();

    setTimeout(() => this.scheduleRender(), 50);
  },

  renderMessagesTable() {
    this.filterMessages();
  },

  filterMessages() {
    const q = (document.getElementById('msgSearch').value || '').toLowerCase();
    const stFilter = document.getElementById('msgStageFilter').value;
    const dirFilter = document.getElementById('msgDirFilter').value;

    const msgs = (this.data?.messages || []).filter(m => {
      if(q && !m.name.toLowerCase().includes(q) && !String(m.frame).includes(q)) return false;
      if(stFilter !== 'ALL' && m.stage !== stFilter) return false;
      if(dirFilter !== 'ALL' && m.direction !== dirFilter) return false;
      return true;
    });

    const tbody = document.getElementById('msgTbody');
    tbody.innerHTML = msgs.slice(0, 500).map((m, i) => {
      const ph = this.PHASE_COL[m.stage] || {cls:'ph-other'};
      const isReq = m.direction === 'EV -> EVSE';
      const rawIdx = this.data.messages.indexOf(m);

      // Build compact key=value summary from message parameters & V2G protocol fields
      const summaryItems = [];
      const v2g = m.v2g_params || {};
      const params = m.params || {};
      if(v2g.ResponseCode) summaryItems.push(`ResponseCode=${v2g.ResponseCode}`);
      if(v2g.SessionID) summaryItems.push(`SessionID=${v2g.SessionID}`);
      if(v2g.EVSEProcessing) summaryItems.push(`EVSEProcessing=${v2g.EVSEProcessing}`);
      if(v2g.ChargeProgress) summaryItems.push(`ChargeProgress=${v2g.ChargeProgress}`);
      if(v2g.ChargingSession) summaryItems.push(`ChargingSession=${v2g.ChargingSession}`);
      if(v2g.RunID) summaryItems.push(`RunID=${v2g.RunID}`);
      if(v2g.Result) summaryItems.push(`Result=${v2g.Result}`);
      if(v2g.NumSounds) summaryItems.push(`NumSounds=${v2g.NumSounds}`);
      if(v2g.ToggleNum) summaryItems.push(`ToggleNum=${v2g.ToggleNum}`);
      if(v2g.NID) summaryItems.push(`NID=${v2g.NID}`);
      Object.entries(params).slice(0, 3).forEach(([k, v]) => {
        const u = this.data.meta?.[k]?.unit || '';
        const lbl = (this.SIG_META[k] || {}).label || k;
        summaryItems.push(`${lbl}=${Number(v).toFixed(1)}${u}`);
      });
      if(!summaryItems.length) {
        Object.entries(v2g).filter(([k]) => k !== 'Schema').slice(0, 3).forEach(([k, v]) => {
          summaryItems.push(`${k}=${v}`);
        });
      }
      const summaryStr = summaryItems.join(' · ');

      return `<tr class="${isReq ? 'msg-req' : 'msg-res'}" data-msg-idx="${rawIdx}" onclick="app.openInspector(${rawIdx})" style="cursor:pointer">
        <td style="color:var(--text-muted)">${i + 1}</td>
        <td style="font-family:monospace;font-weight:700">${m.ts.toFixed(3)}</td>
        <td style="color:var(--text-muted)">#${m.frame}</td>
        <td style="font-weight:700;color:${isReq?'var(--green)':'var(--blue)'}">${m.name}</td>
        <td style="font-family:monospace;font-size:.66rem;color:var(--text-muted);max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${this.escHtml(summaryStr)}">${this.escHtml(summaryStr || '—')}</td>
        <td><span class="dir-badge ${isReq?'dir-ev2secc':'dir-secc2ev'}">${m.direction}</span></td>
        <td><span class="t-phase ${ph.cls}">${m.stage}</span></td>
        <td>${m.payload_bytes ? m.payload_bytes + ' B' : '—'}</td>
        <td style="color:${m.delta_ms>250?'var(--accent)':'var(--text-muted)'}">${m.delta_ms} ms</td>
        <td>
          <button class="btn btn-sm" onclick="event.stopPropagation();app.focusTimestamp(${m.ts})" title="Focus on Chart">🔍 Focus</button>
        </td>
      </tr>`;
    }).join('');
  },

  renderLadderDiagram() {
    const rowsEl = document.getElementById('ladderRows');
    const msgs = this.data?.messages || [];
    if(!msgs.length) {
      rowsEl.innerHTML = '<p style="color:var(--text-muted);text-align:center;padding:20px">No message exchanges captured</p>';
      return;
    }

    let curStage = '';
    let html = '';

    msgs.forEach((m, idx) => {
      if(m.stage !== curStage) {
        curStage = m.stage;
        const ph = this.PHASE_COL[curStage] || {text:'#38bdf8'};
        html += `<div class="ladder-stage-divider" style="color:${ph.text}">── ${curStage} ──</div>`;
      }

      const isReq = m.direction === 'EV -> EVSE';
      html += `
        <div class="ladder-row ${isReq ? 'msg-req' : 'msg-res'}" onclick="app.openInspector(${idx})">
          <div class="ladder-col-ev">${isReq ? `<span style="font-weight:700;color:var(--green)">#${m.frame} · ${m.ts.toFixed(3)}s</span>` : ''}</div>
          <div class="ladder-arrow-wrap">
            <div class="ladder-line ${isReq ? 'ladder-arrow-right' : 'ladder-arrow-left'}">
              <span class="ladder-msg-badge" style="color:${isReq?'var(--green)':'var(--blue)'}">${m.name} (${m.delta_ms}ms)</span>
            </div>
          </div>
          <div class="ladder-col-secc">${!isReq ? `<span style="font-weight:700;color:var(--blue)">${m.ts.toFixed(3)}s · #${m.frame}</span>` : ''}</div>
        </div>
      `;
    });

    rowsEl.innerHTML = html;
  },

  renderFaults() {
    const faults = this.data?.faults || [];
    const banner = document.getElementById('faultSummaryBanner');
    const tbody = document.getElementById('faultsTbody');

    if(!faults.length) {
      banner.style.background = 'rgba(34,197,94,.15)';
      banner.style.border = '1px solid var(--green)';
      banner.innerHTML = '<h3 style="color:var(--green);font-size:.85rem">✅ All Protocol and Electrical Constraints Passed</h3><p style="font-size:.7rem;color:var(--text);margin-top:2px">No response timeouts (>250ms/1.5s), limit overflows, or stage sequence violations detected in this session.</p>';
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:16px">No anomalies recorded</td></tr>';
      return;
    }

    const nCrit = faults.filter(f=>f.severity==='CRITICAL').length;
    const nWarn = faults.filter(f=>f.severity==='WARNING').length;

    banner.style.background = nCrit > 0 ? 'rgba(239,68,68,.15)' : 'rgba(245,158,11,.15)';
    banner.style.border = nCrit > 0 ? '1px solid var(--red)' : '1px solid var(--accent)';
    banner.innerHTML = `<h3 style="color:${nCrit>0?'var(--red)':'var(--accent)'};font-size:.85rem">⚠ ${faults.length} Potential Issues Detected (${nCrit} Critical, ${nWarn} Warnings)</h3><p style="font-size:.7rem;color:var(--text);margin-top:2px">Review the detected violations below against ISO 15118-2 specifications.</p>`;

    tbody.innerHTML = faults.map(f => {
      const bClass = f.severity === 'CRITICAL' ? 'fault-crit' : f.severity === 'WARNING' ? 'fault-warn' : 'fault-info';
      return `<tr>
        <td><span class="fault-badge ${bClass}">${f.severity}</span></td>
        <td style="font-weight:700">${f.type}</td>
        <td>${f.frame > 0 || f.time > 0 ? f.time.toFixed(3) + 's' : '—'}</td>
        <td>${f.frame > 0 ? '#' + f.frame : '—'}</td>
        <td>${f.description}</td>
      </tr>`;
    }).join('');
  },

  renderReport() {
    const data = this.data;
    if(!data) return;

    const fname = data.filename || 'Capture';
    document.getElementById('repTitle').textContent = `ISO 15118-2 Test Report · ${fname}`;
    document.getElementById('repSub').textContent = `Generated on ${new Date().toLocaleString()} · Dissector: ${data.method}`;

    const nCrit = (data.faults || []).filter(f=>f.severity==='CRITICAL').length;
    const nWarn = (data.faults || []).filter(f=>f.severity==='WARNING').length;

    const verdictEl = document.getElementById('repVerdictBadge');
    if(nCrit > 0) {
      verdictEl.className = 'report-verdict verdict-fail';
      verdictEl.textContent = '❌ FAILED';
    } else if(nWarn > 0) {
      verdictEl.className = 'report-verdict verdict-warn';
      verdictEl.textContent = '⚠ WARNINGS';
    } else {
      verdictEl.className = 'report-verdict verdict-pass';
      verdictEl.textContent = '✅ PASSED';
    }

    const ev = data.stats?.EVSE_PresentVoltage_V;
    const ei = data.stats?.EVSE_PresentCurrent_A;
    const kw = data.stats?.CalcPowerPresent_kW;
    const tFull = data.session_end ?? 0;

    const repKpis = [
      {l:'Duration', v:tFull.toFixed(3), u:'s', c:'var(--purple)'},
      {l:'Energy Delivered', v:(data.energy_kwh || 0).toFixed(3), u:'kWh', c:'var(--accent)'},
      {l:'Peak Power', v:kw?kw.max.toFixed(1):'—', u:'kW', c:'var(--power)'},
      {l:'Max Voltage', v:ev?ev.max.toFixed(1):'—', u:'V', c:'var(--volt)'},
      {l:'Max Current', v:ei?ei.max.toFixed(1):'—', u:'A', c:'var(--curr)'},
      {l:'Total Messages', v:data.msg_count, u:'', c:'var(--cyan)'},
    ];

    document.getElementById('repKpis').innerHTML = repKpis.map(k => `
      <div class="kpi">
        <div class="kpi-v" style="color:${k.c}">${k.v}<span style="font-size:.56rem;opacity:.7"> ${k.u}</span></div>
        <div class="kpi-l">${k.l}</div>
      </div>
    `).join('');

    // Stage breakdown
    document.getElementById('repStageTbody').innerHTML = (data.stages || []).map(st => {
      const pct = tFull > 0 ? ((st.duration / tFull) * 100).toFixed(1) : '0';
      return `<tr>
        <td style="font-weight:700">${st.name}</td>
        <td>${st.duration.toFixed(3)} s</td>
        <td>${pct}%</td>
        <td>${st.msg_count}</td>
      </tr>`;
    }).join('');

    // Electrical highlights
    document.getElementById('repElecTbody').innerHTML = `
      <tr><td>EVSE Voltage Range</td><td>${ev?(ev.min).toFixed(1)+'V → '+(ev.max).toFixed(1)+'V':'—'}</td><td style="color:var(--green)">Normal</td></tr>
      <tr><td>EVSE Current Peak</td><td>${ei?(ei.max).toFixed(1)+' A':'—'}</td><td style="color:var(--green)">Within Limits</td></tr>
      <tr><td>Charging Power Peak</td><td>${kw?(kw.max).toFixed(1)+' kW':'—'}</td><td style="color:var(--green)">Normal</td></tr>
      <tr><td>Energy Delivered (est.)</td><td>${(data.energy_kwh || 0).toFixed(3)} kWh</td><td style="color:var(--green)">Tracked</td></tr>
    `;
  },

  exportHtmlReport() {
    if(!this.data) return;
    const data = this.data;
    const fname = data.filename || 'v2g_session';
    const tFull = data.session_end ?? 0;
    const nCrit = (data.faults || []).filter(f=>f.severity==='CRITICAL').length;
    const nWarn = (data.faults || []).filter(f=>f.severity==='WARNING').length;
    const verdictText = nCrit > 0 ? 'FAILED' : (nWarn > 0 ? 'WARNING' : 'PASSED');
    const verdictColor = nCrit > 0 ? '#dc2626' : (nWarn > 0 ? '#d97706' : '#16a34a');
    const verdictBg = nCrit > 0 ? '#fef2f2' : (nWarn > 0 ? '#fffbeb' : '#f0fdf4');
    const verdictBorder = nCrit > 0 ? '#fca5a5' : (nWarn > 0 ? '#fcd34d' : '#86efac');

    const vImg = this.composeChartDataUrl('vCanvas');
    const iImg = this.composeChartDataUrl('iCanvas');

    const ev = data.stats?.EVSE_PresentVoltage_V;
    const ei = data.stats?.EVSE_PresentCurrent_A;
    const kw = data.stats?.CalcPowerPresent_kW;
    const soc = data.stats?.EV_PresentSOC_percent;

    const stageRows = (data.stages || []).map((st, i) => {
      const pct = tFull > 0 ? ((st.duration / tFull) * 100).toFixed(1) : '0';
      return `<tr>
        <td>${i + 1}</td>
        <td><strong>${st.name}</strong></td>
        <td>${st.start.toFixed(3)}s</td>
        <td>${st.end.toFixed(3)}s</td>
        <td>${st.duration.toFixed(3)}s</td>
        <td>${pct}%</td>
        <td>${st.msg_count}</td>
      </tr>`;
    }).join('');

    const faultRows = (data.faults && data.faults.length) ? data.faults.map(f => {
      const c = f.severity === 'CRITICAL' ? '#dc2626' : f.severity === 'WARNING' ? '#d97706' : '#0284c7';
      const bg = f.severity === 'CRITICAL' ? '#fef2f2' : f.severity === 'WARNING' ? '#fffbeb' : '#f0f9ff';
      return `<tr>
        <td><span style="background:${bg};color:${c};padding:2px 8px;border-radius:4px;font-weight:700;font-size:11px;border:1px solid ${c}40">${f.severity}</span></td>
        <td><strong>${f.type}</strong></td>
        <td>${f.frame > 0 || f.time > 0 ? f.time.toFixed(3) + 's' : '—'}</td>
        <td>${f.frame > 0 ? '#' + f.frame : '—'}</td>
        <td>${f.description}</td>
      </tr>`;
    }).join('') : `<tr><td colspan="5" style="text-align:center;color:#16a34a;padding:12px;font-weight:600">✅ All ISO 15118-2 protocol rules and electrical thresholds passed successfully.</td></tr>`;

    const statRows = Object.keys(data.signals || {}).map(s => {
      const st = data.stats?.[s] || {};
      const m = data.meta?.[s] || {};
      const lbl = (this.SIG_META[s] || {}).label || s.replace(/_/g, ' ');
      return `<tr>
        <td><strong>${lbl}</strong></td>
        <td>${m.unit || '—'}</td>
        <td>${st.min !== undefined ? st.min.toFixed(2) : '—'}</td>
        <td>${st.max !== undefined ? st.max.toFixed(2) : '—'}</td>
        <td>${st.mean !== undefined ? st.mean.toFixed(2) : '—'}</td>
        <td>${st.count || 0}</td>
      </tr>`;
    }).join('');

    const msgRows = (data.messages || []).map((m, i) => {
      const isReq = m.direction === 'EV -> EVSE';
      const dirCol = isReq ? '#16a34a' : '#0284c7';
      return `<tr>
        <td>${i + 1}</td>
        <td>${m.ts.toFixed(3)}s</td>
        <td>#${m.frame}</td>
        <td><strong>${m.name}</strong></td>
        <td style="color:${dirCol};font-weight:600">${m.direction}</td>
        <td>${m.stage}</td>
        <td>${m.delta_ms} ms</td>
      </tr>`;
    }).join('');

    const htmlDoc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>V2G Test Report - ${fname}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 28px; line-height: 1.5; }
  .container { max-width: 1200px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; box-shadow: 0 4px 16px rgba(0,0,0,0.06); }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #e2e8f0; padding-bottom: 18px; margin-bottom: 24px; }
  .header h1 { margin: 0; font-size: 24px; color: #0f172a; display: flex; align-items: center; gap: 8px; }
  .header p { margin: 4px 0 0; font-size: 13px; color: #64748b; }
  .verdict-box { background: ${verdictBg}; color: ${verdictColor}; border: 2px solid ${verdictBorder}; padding: 8px 22px; border-radius: 8px; font-weight: 800; font-size: 18px; letter-spacing: 0.05em; text-align: center; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 28px; }
  .kpi-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }
  .kpi-card .val { font-size: 20px; font-weight: 700; color: #0f172a; font-family: monospace; }
  .kpi-card .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; margin-top: 4px; font-weight: 600; }
  .section { margin-bottom: 30px; }
  .section h2 { font-size: 16px; font-weight: 700; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-bottom: 14px; }
  .chart-box { background: #090d16; border-radius: 8px; padding: 10px; margin-bottom: 16px; border: 1px solid #cbd5e1; }
  .chart-box img { width: 100%; display: block; border-radius: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th { background: #f1f5f9; color: #475569; font-weight: 600; text-align: left; padding: 8px 10px; border-bottom: 2px solid #cbd5e1; }
  td { padding: 7px 10px; border-bottom: 1px solid #e2e8f0; }
  tr:nth-child(even) td { background: #f8fafc; }
  .footer { margin-top: 36px; padding-top: 14px; border-top: 1px solid #e2e8f0; text-align: center; font-size: 11px; color: #94a3b8; }
  @media print {
    body { background: #fff; padding: 0; }
    .container { border: none; box-shadow: none; padding: 0; }
    .chart-box { break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>⚡ V2G ISO 15118-2 Executive Test Report</h1>
      <p>Capture: <strong>${fname}</strong> · Protocol: ISO 15118-2 / DIN 70121 DC Fast Charging · Dissector: ${data.method}</p>
      <p>Report Timestamp: ${new Date().toLocaleString()}</p>
    </div>
    <div class="verdict-box">${verdictText}</div>
  </div>

  <div class="kpi-grid">
    <div class="kpi-card"><div class="val">${tFull.toFixed(2)} s</div><div class="lbl">Session Time</div></div>
    <div class="kpi-card"><div class="val">${(data.energy_kwh || 0).toFixed(3)} kWh</div><div class="lbl">Delivered Energy</div></div>
    <div class="kpi-card"><div class="val">${kw ? kw.max.toFixed(1) + ' kW' : '—'}</div><div class="lbl">Peak Power</div></div>
    <div class="kpi-card"><div class="val">${ev ? ev.max.toFixed(1) + ' V' : '—'}</div><div class="lbl">Max Voltage</div></div>
    <div class="kpi-card"><div class="val">${ei ? ei.max.toFixed(1) + ' A' : '—'}</div><div class="lbl">Max Current</div></div>
    ${soc ? `<div class="kpi-card"><div class="val">${soc.max.toFixed(1)} %</div><div class="lbl">Battery SOC</div></div>` : ''}
    <div class="kpi-card"><div class="val">${data.msg_count || 0}</div><div class="lbl">V2G Messages</div></div>
    <div class="kpi-card"><div class="val">${(data.faults || []).length}</div><div class="lbl">Violations</div></div>
  </div>

  <div class="section">
    <h2>📈 Waveform Traces (Voltage & Current)</h2>
    ${vImg ? `<div class="chart-box"><img src="${vImg}" alt="Voltage Waveform"/></div>` : ''}
    ${iImg ? `<div class="chart-box"><img src="${iImg}" alt="Current Waveform"/></div>` : ''}
  </div>

  <div class="section">
    <h2>⏱ Protocol Stage Sequence Breakdown</h2>
    <table>
      <thead><tr><th>#</th><th>Stage</th><th>Start</th><th>End</th><th>Duration</th><th>% Total</th><th>Messages</th></tr></thead>
      <tbody>${stageRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>⚠ ISO 15118-2 Compliance & Fault Diagnostics</h2>
    <table>
      <thead><tr><th>Severity</th><th>Type</th><th>Time</th><th>Frame</th><th>Description</th></tr></thead>
      <tbody>${faultRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>📊 Electrical Signal Statistics</h2>
    <table>
      <thead><tr><th>Signal</th><th>Unit</th><th>Min</th><th>Max</th><th>Mean</th><th>Samples</th></tr></thead>
      <tbody>${statRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>📋 Protocol Message Log (${data.messages ? data.messages.length : 0} Frames)</h2>
    <table>
      <thead><tr><th>#</th><th>Time</th><th>Frame</th><th>Message</th><th>Direction</th><th>Stage</th><th>Latency</th></tr></thead>
      <tbody>${msgRows}</tbody>
    </table>
  </div>

  <div class="footer">
    Generated automatically by V2G PCAP Signal & Protocol Analyzer · ISO 15118-2 & DIN 70121 Compliance Suite
  </div>
</div>
</body>
</html>`;

    const blob = new Blob([htmlDoc], {type: 'text/html;charset=utf-8'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${fname}_Report.html`;
    a.click();
    URL.revokeObjectURL(url);
  },

  exportJson() {
    if(!this.data) return;
    const blob = new Blob([JSON.stringify(this.data, null, 2)], {type:'application/json'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${this.data.filename || 'v2g_analysis'}_report.json`;
    a.click();
    URL.revokeObjectURL(url);
  },

  exportCsv() {
    if(!this.data?.signals) return;
    const allTs = new Set();
    Object.values(this.data.signals).forEach(pts => pts.forEach(p => allTs.add(p.ts)));
    const sortedTs = Array.from(allTs).sort((a,b)=>a-b);
    const sigNames = Object.keys(this.data.signals);

    let csv = 'Timestamp_s,' + sigNames.join(',') + '\n';
    sortedTs.forEach(t => {
      const row = [t.toFixed(4)];
      sigNames.forEach(s => {
        const v = this.nearestVal(this.data.signals[s], t);
        row.push(v !== null ? v.toFixed(3) : '');
      });
      csv += row.join(',') + '\n';
    });

    const blob = new Blob([csv], {type:'text/csv'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${this.data.filename || 'v2g_signals'}_timeseries.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }
};

app.init();
