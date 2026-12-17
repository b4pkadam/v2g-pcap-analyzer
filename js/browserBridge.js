import { analyzePcapBuffer } from '../src/analyzer.js';

let cachedGrammars = null;

async function getGrammars() {
  if (cachedGrammars) return cachedGrammars;
  const [sapRes, isoRes, dinRes] = await Promise.all([
    fetch('./grammars/sap.grs.json'),
    fetch('./grammars/iso2.grs.json'),
    fetch('./grammars/din70121.grs.json'),
  ]);
  if (!sapRes.ok || !isoRes.ok || !dinRes.ok) {
    throw new Error('Failed to load static EXI JSON grammar tables.');
  }
  const [sap, iso2, din70121] = await Promise.all([sapRes.json(), isoRes.json(), dinRes.json()]);
  cachedGrammars = { sap, iso2, din70121 };
  return cachedGrammars;
}

window.v2gStaticEngine = {
  async analyzeBuffer(arrayBuffer, filename) {
    const grammars = await getGrammars();
    return analyzePcapBuffer(arrayBuffer, filename, grammars);
  },
};
