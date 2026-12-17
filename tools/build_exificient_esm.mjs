/**
 * Builds src/vendor/exificient-esm.js from MIT-licensed node_modules/exificient.js/dist/exificient.js,
 * adding W3C EXI 1.0 support needed for ISO 15118 / DIN 70121 schemas:
 *  - Fix getCodeLength() bug (35 -> 65 for 6-bit values)
 *  - Deep-clone grammars in Grammars.fromJson()
 *  - Support NBIT_UNSIGNED_INTEGER, ENUMERATION, BINARY_HEX, BINARY_BASE64, DECIMAL datatypes
 *  - Support firstStartTagContent xsi:type / xsi:nil level-2 events (for DC_EVStatus, DC_EVChargeParameter, etc.)
 *  - Track exact byte offsets [startByte, endByte] per decoded element/value for hex highlighting
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const srcPath = path.join(root, 'node_modules/exificient.js/dist/exificient.js');
const outDir = path.join(root, 'src/vendor');
const outPath = path.join(outDir, 'exificient-esm.js');

fs.mkdirSync(outDir, { recursive: true });
let src = fs.readFileSync(srcPath, 'utf8').replace(/\r\n/g, '\n');

// 1. Replace CJS exports footer cleanly with ES module exports + silence noisy console logs inside coder
const cjsMarker = 'exports.EXI4JSON = EXI4JSON;';
const cjsIdx = src.indexOf(cjsMarker);
if (cjsIdx === -1) throw new Error('Unexpected exificient.js footer');
src = src.slice(0, cjsIdx);

// Track element/value byte offset spans cleanly via optional hooks (before console silence pass)
src = src.replace(
  '                    for (var i = 0; i < this.eventHandler.length; i++) {\n                        var eh = this.eventHandler[i];\n                        var ns = this.grammars.qnames.namespaceContext[qnameContext.uriID];\n                        var uri = ns.uri;\n                        // console.log("inform handler (" + uri + ", " + qnameContext.localName + ")");\n                        eh.startElement(uri, qnameContext.localName);\n                    }\n                    console.log("seGrammar=" + seGrammar + ", startElementNamespaceID=" + qnameContext.uriID + ", startElementLocalNameID=" + qnameContext.localNameID);\n                    this.decodeElementContext(seGrammar, qnameContext.uriID, qnameContext.localNameID); // prod.startElementNamespaceID, prod.startElementLocalNameID',
  [
    '                    var _seStartByte = this.bitStream.currentBytePos();',
    '                    for (var i = 0; i < this.eventHandler.length; i++) {',
    '                        var eh = this.eventHandler[i];',
    '                        var ns = this.grammars.qnames.namespaceContext[qnameContext.uriID];',
    '                        var uri = ns.uri;',
    '                        if (eh.onStartElementOffset) eh.onStartElementOffset(uri, qnameContext.localName, _seStartByte);',
    '                        eh.startElement(uri, qnameContext.localName);',
    '                    }',
    '                    this.decodeElementContext(seGrammar, qnameContext.uriID, qnameContext.localNameID);',
  ].join('\n'),
);

src = src.replace(
  '                    for (var i = 0; i < this.eventHandler.length; i++) {\n                        var eh = this.eventHandler[i];\n                        eh.endElement(namespaceContextEE.uri, qnameContextEE.localName);\n                    }',
  [
    '                    var _eeEndByte = Math.max(1, this.bitStream.pos);',
    '                    for (var i = 0; i < this.eventHandler.length; i++) {',
    '                        var eh = this.eventHandler[i];',
    '                        if (eh.onEndElementOffset) eh.onEndElementOffset(namespaceContextEE.uri, qnameContextEE.localName, _eeEndByte);',
    '                        eh.endElement(namespaceContextEE.uri, qnameContextEE.localName);',
    '                    }',
  ].join('\n'),
);

// Silence verbose console.log calls inside exificient core
src = src.replace(/console\.log\(/g, '(function(){})(');

// 2. Extend SimpleDatatypeType enum (lines 76-85)
src = src.replace(
  '    SimpleDatatypeType[SimpleDatatypeType["LIST"] = 6] = "LIST";',
  [
    '    SimpleDatatypeType[SimpleDatatypeType["LIST"] = 6] = "LIST";',
    '    SimpleDatatypeType[SimpleDatatypeType["NBIT_UNSIGNED_INTEGER"] = 7] = "NBIT_UNSIGNED_INTEGER";',
    '    SimpleDatatypeType[SimpleDatatypeType["ENUMERATION"] = 8] = "ENUMERATION";',
    '    SimpleDatatypeType[SimpleDatatypeType["BINARY_HEX"] = 9] = "BINARY_HEX";',
    '    SimpleDatatypeType[SimpleDatatypeType["BINARY_BASE64"] = 10] = "BINARY_BASE64";',
    '    SimpleDatatypeType[SimpleDatatypeType["DECIMAL"] = 11] = "DECIMAL";',
  ].join('\n'),
);

// 3b. Support options.strict (default false: matches OpenV2G / real ISO 15118 chargers)
src = src.replace(
  '        this.isStrict = true; // TODO\n        this.isByteAligned = false; // default is false\n        if (options !== undefined) {',
  '        this.isStrict = false;\n        this.isByteAligned = false; // default is false\n        if (options !== undefined) {\n            if ("strict" in options) {\n                this.isStrict = Boolean(options["strict"]);\n            }',
);
src = src.replace(
  'var grammars = json;',
  'var grammars = JSON.parse(JSON.stringify(json));',
);

// 4. Fix upstream 35 -> 65 typo in getCodeLength
src = src.replace(
  'else if (characteristics < 35) {\n            // 33 .. 64\n            return 6;\n        }',
  'else if (characteristics < 65) {\n            // 33 .. 64\n            return 6;\n        }',
);

// 5. Add BitInputStream byte offset helper cleanly before decodeNBitUnsignedInteger
src = src.replace(
  'BitInputStream.prototype.decodeNBitUnsignedInteger =',
  [
    'BitInputStream.prototype.currentBytePos = function () {',
    '        return Math.max(0, this.pos - (this.capacity > 0 ? 1 : 0));',
    '    };',
    '    BitInputStream.prototype.decodeNBitUnsignedInteger =',
  ].join('\n    '),
);

// 5b. Extend get2ndCodeLengthForGrammar & get2ndEvent for non-strict schema-informed grammars (firstStartTag/startTag/elementContent)
src = src.replace(
  '    AbtractEXICoder.prototype.get2ndCodeLengthForGrammar = function (grammar) {',
  [
    '    AbtractEXICoder.prototype._grammarHasEE = function (grammar) {',
    '        for (var i = 0; i < grammar.production.length; i++) {',
    '            if (grammar.production[i].event === EventType.endElement) return true;',
    '        }',
    '        return false;',
    '    };',
    '    AbtractEXICoder.prototype.get2ndCodeLengthForGrammar = function (grammar) {',
    '        if (grammar.type === GrammarType.firstStartTagContent && !this.isStrict) {',
    '            var cnt5 = (this._grammarHasEE(grammar) ? 0 : 1) + 6;',
    '            return this.getCodeLength(cnt5);',
    '        }',
    '        if (grammar.type === GrammarType.startTagContent && !this.isStrict) {',
    '            var cnt6 = (this._grammarHasEE(grammar) ? 0 : 1) + 4;',
    '            return this.getCodeLength(cnt6);',
    '        }',
    '        if (grammar.type === GrammarType.elementContent && !this.isStrict) {',
    '            var cnt7 = (this._grammarHasEE(grammar) ? 0 : 1) + 2;',
    '            return this.getCodeLength(cnt7);',
    '        }',
  ].join('\n'),
);

src = src.replace(
  '    AbtractEXICoder.prototype.get2ndEvent = function (grammar, ec2) {',
  [
    '    AbtractEXICoder.prototype.get2ndEvent = function (grammar, ec2) {',
    '        if (grammar.type === GrammarType.firstStartTagContent && !this.isStrict) {',
    '            var d5 = this._grammarHasEE(grammar) ? 1 : 0;',
    '            switch (ec2 + d5) {',
    '                case 0: return EventType.endElement;',
    '                case 1: return 98; // AT(xsi:type)',
    '                case 2: return 99; // AT(xsi:nil)',
    '                case 3: return EventType.attributeGeneric;',
    '                case 4: return EventType.attributeGeneric;',
    '                case 5: return EventType.startElementGeneric;',
    '                case 6: return EventType.charactersGeneric;',
    '                default: throw new Error("Unsupported 1stStartTag ec2=" + ec2);',
    '            }',
    '        }',
    '        if (grammar.type === GrammarType.startTagContent && !this.isStrict) {',
    '            var d6 = this._grammarHasEE(grammar) ? 1 : 0;',
    '            switch (ec2 + d6) {',
    '                case 0: return EventType.endElement;',
    '                case 1: return EventType.attributeGeneric;',
    '                case 2: return EventType.attributeGeneric;',
    '                case 3: return EventType.startElementGeneric;',
    '                case 4: return EventType.charactersGeneric;',
    '                default: throw new Error("Unsupported StartTag ec2=" + ec2);',
    '            }',
    '        }',
    '        if (grammar.type === GrammarType.elementContent && !this.isStrict) {',
    '            var d7 = this._grammarHasEE(grammar) ? 1 : 0;',
    '            switch (ec2 + d7) {',
    '                case 0: return EventType.endElement;',
    '                case 1: return EventType.startElementGeneric;',
    '                case 2: return EventType.charactersGeneric;',
    '                default: throw new Error("Unsupported Element ec2=" + ec2);',
    '            }',
    '        }',
  ].join('\n'),
);

// Handle non-strict AT(xsi:type)=98, AT(xsi:nil)=99, and schema-informed SE(*)/CH(*) cleanly in decodeElementContext
src = src.replace(
  '            switch (event_1) {',
  [
    '            if (event_1 === 98) {',
    '                var castQN = this.decodeQName();',
    '                for (var ci2 = 0; ci2 < this.eventHandler.length; ci2++) {',
    '                    this.eventHandler[ci2].attribute("http://www.w3.org/2001/XMLSchema-instance", "type", castQN.localName);',
    '                }',
    '                if (castQN.globalTypeGrammarID !== undefined) {',
    '                    grammar = this.grammars.grs.grammar[castQN.globalTypeGrammarID];',
    '                    continue;',
    '                }',
    '                throw new Error("Missing globalTypeGrammarID for cast type " + castQN.localName);',
    '            }',
    '            if (event_1 === 99) {',
    '                var nilV = this.bitStream.decodeNBitUnsignedInteger(1, this.isByteAligned) !== 0;',
    '                for (var ni2 = 0; ni2 < this.eventHandler.length; ni2++) {',
    '                    this.eventHandler[ni2].attribute("http://www.w3.org/2001/XMLSchema-instance", "nil", String(nilV));',
    '                }',
    '                continue;',
    '            }',
    '            switch (event_1) {',
  ].join('\n'),
);

// 6. Add decodeDatatypeValue extensions & byte offset tracking inside EXIDecoder
src = src.replace(
  '        else {\n            throw new Error("Unsupported datatype: " + datatype.type);\n        }',
  [
    '        else if (datatype.type === SimpleDatatypeType.NBIT_UNSIGNED_INTEGER) {',
    '            this.decodeDatatypeValueNBit(datatype, namespaceID, localNameID, isCharactersEvent);',
    '        }',
    '        else if (datatype.type === SimpleDatatypeType.ENUMERATION) {',
    '            this.decodeDatatypeValueEnum(datatype, namespaceID, localNameID, isCharactersEvent);',
    '        }',
    '        else if (datatype.type === SimpleDatatypeType.BINARY_HEX) {',
    '            this.decodeDatatypeValueBinary(datatype, namespaceID, localNameID, isCharactersEvent, false);',
    '        }',
    '        else if (datatype.type === SimpleDatatypeType.BINARY_BASE64) {',
    '            this.decodeDatatypeValueBinary(datatype, namespaceID, localNameID, isCharactersEvent, true);',
    '        }',
    '        else if (datatype.type === SimpleDatatypeType.DECIMAL) {',
    '            this.decodeDatatypeValueDecimal(namespaceID, localNameID, isCharactersEvent);',
    '        }',
    '        else {',
    '            throw new Error("Unsupported datatype: " + datatype.type);',
    '        }',
    '    };',
    '    EXIDecoder.prototype._emitDatatypeVal = function (val, namespaceID, localNameID, isCharactersEvent) {',
    '        for (var i = 0; i < this.eventHandler.length; i++) {',
    '            var eh = this.eventHandler[i];',
    '            if (isCharactersEvent) {',
    '                eh.characters(val + "");',
    '            } else {',
    '                var nsCtx = this.grammars.qnames.namespaceContext[namespaceID];',
    '                var qnCtx = nsCtx.qnameContext[localNameID];',
    '                eh.attribute(nsCtx.uri, qnCtx.localName, val + "");',
    '            }',
    '        }',
    '    };',
    '    EXIDecoder.prototype.decodeDatatypeValueNBit = function (datatype, namespaceID, localNameID, isCharactersEvent) {',
    '        var lo = datatype.lowerBound || 0;',
    '        var hi = datatype.upperBound || 0;',
    '        var bits = this.getCodeLength(hi - lo + 1);',
    '        var uval = this.bitStream.decodeNBitUnsignedInteger(bits, this.isByteAligned);',
    '        this._emitDatatypeVal(lo + uval, namespaceID, localNameID, isCharactersEvent);',
    '    };',
    '    EXIDecoder.prototype.decodeDatatypeValueEnum = function (datatype, namespaceID, localNameID, isCharactersEvent) {',
    '        var vals = datatype.enumValues || [];',
    '        var bits = this.getCodeLength(vals.length);',
    '        var idx = this.bitStream.decodeNBitUnsignedInteger(bits, this.isByteAligned);',
    '        var s = idx < vals.length ? vals[idx] : String(idx);',
    '        this._emitDatatypeVal(s, namespaceID, localNameID, isCharactersEvent);',
    '    };',
    '    EXIDecoder.prototype.decodeDatatypeValueBinary = function (datatype, namespaceID, localNameID, isCharactersEvent, asBase64) {',
    '        var len = this.bitStream.decodeUnsignedInteger();',
    '        var raw = new Uint8Array(len);',
    '        for (var b = 0; b < len; b++) {',
    '            raw[b] = this.bitStream.decodeNBitUnsignedInteger(8, this.isByteAligned);',
    '        }',
    '        var out;',
    '        if (asBase64) {',
    '            var bin = "";',
    '            for (var j = 0; j < raw.length; j++) bin += String.fromCharCode(raw[j]);',
    '            out = typeof btoa === "function" ? btoa(bin) : Buffer.from(raw).toString("base64");',
    '        } else {',
    '            var parts = [];',
    '            for (var k = 0; k < raw.length; k++) parts.push(raw[k].toString(16).padStart(2, "0").toUpperCase());',
    '            out = parts.join("");',
    '        }',
    '        this._emitDatatypeVal(out, namespaceID, localNameID, isCharactersEvent);',
    '    };',
    '    EXIDecoder.prototype.decodeDatatypeValueDecimal = function (namespaceID, localNameID, isCharactersEvent) {',
    '        var sign = this.bitStream.decodeNBitUnsignedInteger(1, this.isByteAligned);',
    '        var integral = this.bitStream.decodeUnsignedInteger();',
    '        var revFrac = this.bitStream.decodeUnsignedInteger();',
    '        var frac = revFrac === 0 ? "" : "." + String(revFrac).split("").reverse().join("");',
    '        var out = (sign ? "-" : "") + integral + frac;',
    '        this._emitDatatypeVal(out, namespaceID, localNameID, isCharactersEvent);',
  ].join('\n'),
);

// 7. Handle xsi:type / xsi:nil 2nd-level events in firstStartTagContent (strict mode) + track bit/byte spans
src = src.replace(
  '            if (ec >= grammar.production.length) {\n                // second level\n                var codeLength2 = this.get2ndCodeLengthForGrammar(grammar);\n                var ec2 = this.bitStream.decodeNBitUnsignedInteger(codeLength2, this.isByteAligned); //\n                event_1 = this.get2ndEvent(grammar, ec2);\n            }',
  [
    '            if (ec >= grammar.production.length) {',
    '                if (grammar.type === GrammarType.firstStartTagContent && this.isStrict && (grammar.isTypeCastable || grammar.isNillable)) {',
    '                    var ec2Strict = (grammar.isTypeCastable && grammar.isNillable)',
    '                        ? this.bitStream.decodeNBitUnsignedInteger(1, this.isByteAligned)',
    '                        : 0;',
    '                    if (grammar.isTypeCastable && ec2Strict === 0) {',
    '                        var castQName = this.decodeQName();',
    '                        for (var ci = 0; ci < this.eventHandler.length; ci++) {',
    '                            var castNs = this.grammars.qnames.namespaceContext[castQName.uriID];',
    '                            this.eventHandler[ci].attribute("http://www.w3.org/2001/XMLSchema-instance", "type", castQName.localName);',
    '                        }',
    '                        if (castQName.globalTypeGrammarID !== undefined) {',
    '                            grammar = this.grammars.grs.grammar[castQName.globalTypeGrammarID];',
    '                            continue;',
    '                        }',
    '                        throw new Error("Missing globalTypeGrammarID for cast type " + castQName.localName);',
    '                    } else {',
    '                        var nilVal = this.bitStream.decodeNBitUnsignedInteger(1, this.isByteAligned) !== 0;',
    '                        for (var ni = 0; ni < this.eventHandler.length; ni++) {',
    '                            this.eventHandler[ni].attribute("http://www.w3.org/2001/XMLSchema-instance", "nil", String(nilVal));',
    '                        }',
    '                        if (nilVal) {',
    '                            // Nil element only has EE afterward; let loop continue on current grammar',
    '                        }',
    '                        continue;',
    '                    }',
    '                }',
    '                // second level built-in',
    '                var codeLength2 = this.get2ndCodeLengthForGrammar(grammar);',
    '                var ec2 = this.bitStream.decodeNBitUnsignedInteger(codeLength2, this.isByteAligned);',
    '                event_1 = this.get2ndEvent(grammar, ec2);',
    '            }',
  ].join('\n'),
);

const header = '// Auto-generated ESM wrapper around exificient.js (MIT License)\nconst exports = {};\n';
const footer = '\nexport { Grammars, EXIDecoder, EXIEncoder, XMLEventHandler, EXI4JSON };\n';

fs.writeFileSync(outPath, header + src + footer, 'utf8');
console.log('Wrote', outPath, `(${fs.statSync(outPath).size} bytes)`);
