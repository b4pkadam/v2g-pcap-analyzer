import { analyzePcapBufferAsync } from '../src/analyzer.js?v=18';

let cachedGrammars = null;

async function getGrammars() {
  if (cachedGrammars) return cachedGrammars;
  const [sapRes, isoRes, dinRes, iso20CommonRes, iso20DcRes, iso20AcRes] = await Promise.all([
    fetch('./grammars/sap.grs.json?v=18'),
    fetch('./grammars/iso2.grs.json?v=18'),
    fetch('./grammars/din70121.grs.json?v=18'),
    fetch('./grammars/iso20_common.grs.json?v=18'),
    fetch('./grammars/iso20_dc.grs.json?v=18'),
    fetch('./grammars/iso20_ac.grs.json?v=18'),
  ]);
  if (!sapRes.ok || !isoRes.ok || !dinRes.ok) {
    throw new Error('Failed to load static EXI JSON grammar tables.');
  }
  const [sap, iso2, din70121, iso20Common, iso20Dc, iso20Ac] = await Promise.all([
    sapRes.json(),
    isoRes.json(),
    dinRes.json(),
    iso20CommonRes.ok ? iso20CommonRes.json() : Promise.resolve(null),
    iso20DcRes.ok ? iso20DcRes.json() : Promise.resolve(null),
    iso20AcRes.ok ? iso20AcRes.json() : Promise.resolve(null),
  ]);
  cachedGrammars = { sap, iso2, din70121, iso20Common, iso20Dc, iso20Ac };
  return cachedGrammars;
}

window.v2gStaticEngine = {
  async analyzeBuffer(arrayBuffer, filename, options = {}) {
    const grammars = await getGrammars();
    return analyzePcapBufferAsync(arrayBuffer, filename, grammars, options);
  },
};
