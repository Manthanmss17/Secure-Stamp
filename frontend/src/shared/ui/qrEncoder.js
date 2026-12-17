/*
 * Pure ES-module ISO-18004 QR Code (ECC Level L, Byte Mode, Versions 1..40)
 * Generates deterministic scannable QR matrices for desktop public-bundle display.
 */

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(dataBytes, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(dataBytes.length + ecCount);
  res.set(dataBytes, 0);
  for (let i = 0; i < dataBytes.length; i += 1) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j += 1) {
        res[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return res.slice(dataBytes.length);
}

// ISO/IEC 18004:2015 Table 9 — Level L: [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
const ECC_L_SPEC = [
  null,
  [26, 7, 1, 19, 0, 0],
  [44, 10, 1, 34, 0, 0],
  [70, 15, 1, 55, 0, 0],
  [100, 20, 1, 80, 0, 0],
  [134, 26, 1, 108, 0, 0],
  [172, 18, 2, 68, 0, 0],
  [196, 20, 2, 78, 0, 0],
  [242, 24, 2, 97, 0, 0],
  [292, 30, 2, 116, 0, 0],
  [346, 18, 2, 68, 2, 69],
  [404, 20, 4, 81, 0, 0],
  [466, 24, 2, 92, 2, 93],
  [532, 26, 4, 107, 0, 0],
  [581, 30, 3, 115, 1, 116],
  [655, 22, 5, 87, 1, 88],
  [733, 24, 5, 98, 1, 99],
  [815, 28, 1, 107, 5, 108],
  [901, 30, 5, 120, 1, 121],
  [991, 28, 3, 113, 4, 114],
  [1085, 28, 3, 107, 5, 108],
  [1156, 28, 4, 116, 4, 117],
  [1258, 28, 2, 111, 7, 112],
  [1364, 30, 4, 121, 5, 122],
  [1474, 30, 6, 117, 4, 118],
  [1588, 26, 8, 106, 4, 107],
  [1706, 28, 10, 114, 2, 115],
  [1828, 30, 8, 122, 4, 123],
  [1921, 30, 3, 117, 10, 118],
  [2051, 30, 7, 116, 7, 117],
  [2185, 30, 5, 115, 10, 116],
  [2323, 30, 13, 115, 3, 116],
  [2465, 30, 17, 115, 0, 0],
  [2611, 30, 17, 115, 1, 116],
  [2761, 30, 13, 115, 6, 116],
  [2876, 30, 12, 121, 7, 122],
  [3034, 30, 6, 121, 14, 122],
  [3196, 30, 17, 122, 4, 123],
  [3362, 30, 4, 122, 18, 123],
  [3532, 30, 20, 117, 4, 118],
  [3706, 30, 19, 118, 6, 119],
];

const ALIGNMENT_CENTERS = [
  null,
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
  [6, 30, 58, 86, 114],
  [6, 34, 62, 90, 118],
  [6, 26, 50, 74, 98, 122],
  [6, 30, 54, 78, 102, 126],
  [6, 26, 52, 78, 104, 130],
  [6, 30, 56, 82, 108, 134],
  [6, 34, 60, 86, 112, 138],
  [6, 30, 58, 86, 114, 142],
  [6, 34, 62, 90, 118, 146],
  [6, 30, 54, 78, 102, 126, 150],
  [6, 24, 50, 76, 102, 128, 154],
  [6, 28, 54, 80, 106, 132, 158],
  [6, 32, 58, 84, 110, 136, 162],
  [6, 26, 54, 82, 110, 138, 166],
  [6, 30, 58, 86, 114, 142, 170],
];

function computeFormatBits(maskIdx) {
  // ECC L = 01 (bits 4..3), maskIdx = 0..7 (bits 2..0)
  const data = (0b01 << 3) | maskIdx;
  let rem = data << 10;
  for (let i = 4; i >= 0; i -= 1) {
    if ((rem >> (i + 10)) & 1) {
      rem ^= 0x537 << i;
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version) {
  let rem = version << 12;
  for (let i = 5; i >= 0; i -= 1) {
    if ((rem >> (i + 12)) & 1) {
      rem ^= 0x1f25 << i;
    }
  }
  return (version << 12) | rem;
}

function maskBit(maskIdx, r, c) {
  switch (maskIdx) {
    case 0: return ((r + c) & 1) === 0;
    case 1: return (r & 1) === 0;
    case 2: return (c % 3) === 0;
    case 3: return ((r + c) % 3) === 0;
    case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
    case 5: return ((r * c) & 1) + ((r * c) % 3) === 0;
    case 6: return ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0;
    case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
    default: return false;
  }
}

function scoreMatrix(grid, size) {
  let penalty = 0;
  // N1: 5+ consecutive modules in row or col
  for (let r = 0; r < size; r += 1) {
    let runColor = -1;
    let runLen = 0;
    for (let c = 0; c < size; c += 1) {
      const v = grid[r][c];
      if (v === runColor) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = v;
        runLen = 1;
      }
    }
  }
  for (let c = 0; c < size; c += 1) {
    let runColor = -1;
    let runLen = 0;
    for (let r = 0; r < size; r += 1) {
      const v = grid[r][c];
      if (v === runColor) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = v;
        runLen = 1;
      }
    }
  }
  // N2: 2x2 blocks
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        penalty += 3;
      }
    }
  }
  return penalty;
}

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ''));
  let chosenVersion = 0;
  for (let v = 1; v <= 40; v += 1) {
    const spec = ECC_L_SPEC[v];
    const dataCodewords = spec[2] * spec[3] + spec[4] * spec[5];
    const lenBits = v < 10 ? 8 : 16;
    const neededBits = 4 + lenBits + bytes.length * 8;
    if (neededBits <= dataCodewords * 8) {
      chosenVersion = v;
      break;
    }
  }
  if (!chosenVersion) {
    throw new Error('Payload too large for QR Code Version 40 ECC-L.');
  }

  const [, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = ECC_L_SPEC[chosenVersion];
  const totalDataCodewords = g1Blocks * g1Data + g2Blocks * g2Data;
  const bits = [];
  const pushBits = (val, width) => {
    for (let i = width - 1; i >= 0; i -= 1) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, chosenVersion < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const maxDataBits = totalDataCodewords * 8;
  pushBits(0, Math.min(4, maxDataBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = [];
  for (let i = 0; i < bits.length; i += 8) {
    let cw = 0;
    for (let b = 0; b < 8; b += 1) cw = (cw << 1) | (bits[i + b] || 0);
    dataCw.push(cw);
  }
  let padToggle = 0;
  while (dataCw.length < totalDataCodewords) {
    dataCw.push(padToggle === 0 ? 0xec : 0x11);
    padToggle ^= 1;
  }

  // Split into RS blocks
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let b = 0; b < g1Blocks + g2Blocks; b += 1) {
    const bLen = b < g1Blocks ? g1Data : g2Data;
    const slice = new Uint8Array(dataCw.slice(offset, offset + bLen));
    offset += bLen;
    dataBlocks.push(slice);
    ecBlocks.push(rsComputeEc(slice, ecPerBlock));
  }

  const finalCw = [];
  const maxBlockData = Math.max(g1Data, g2Data);
  for (let i = 0; i < maxBlockData; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) finalCw.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      if (i < ec.length) finalCw.push(ec[i]);
    }
  }

  const size = chosenVersion * 4 + 17;
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
  const base = Array.from({ length: size }, () => new Uint8Array(size));

  const setMod = (r, c, val, fn = true) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    base[r][c] = val ? 1 : 0;
    if (fn) isFunc[r][c] = 1;
  };

  const drawFinder = (top, left) => {
    for (let r = -1; r <= 7; r += 1) {
      for (let c = -1; c <= 7; c += 1) {
        const rr = top + r;
        const cc = left + c;
        if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
        const inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        const ring = r === 0 || r === 6 || c === 0 || c === 6;
        const core = r >= 2 && r <= 4 && c >= 2 && c <= 4;
        setMod(rr, cc, inside && (ring || core), true);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setMod(6, i, (i & 1) === 0, true);
    setMod(i, 6, (i & 1) === 0, true);
  }
  // Dark module
  setMod(size - 8, 8, true, true);

  // Alignment patterns
  const centers = ALIGNMENT_CENTERS[chosenVersion] || [];
  for (const r of centers) {
    for (const c of centers) {
      const overlapsFinder =
        (r <= 8 && c <= 8) ||
        (r <= 8 && c >= size - 8) ||
        (r >= size - 8 && c <= 8);
      if (overlapsFinder) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setMod(r + dr, c + dc, dark, true);
        }
      }
    }
  }

  // Reserve format info cells
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      isFunc[8][i] = 1;
      isFunc[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    isFunc[8][size - 1 - i] = 1;
    if (i < 7) isFunc[size - 1 - i][8] = 1;
  }

  // Version info (>= 7)
  if (chosenVersion >= 7) {
    const vBits = computeVersionBits(chosenVersion);
    for (let i = 0; i < 18; i += 1) {
      const bit = (vBits >> i) & 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setMod(a, b, bit, true);
      setMod(b, a, bit, true);
    }
  }

  // Place data bits in zig-zag
  const allBits = [];
  for (const cw of finalCw) pushBits(cw, 8);
  let bitIdx = 0;
  let dirUp = true;
  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5;
    for (let step = 0; step < size; step += 1) {
      const r = dirUp ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc += 1) {
        const c = col - dc;
        if (!isFunc[r][c]) {
          base[r][c] = bitIdx < allBits.length ? allBits[bitIdx] : 0;
          bitIdx += 1;
        }
      }
    }
    dirUp = !dirUp;
  }

  let bestMask = 0;
  let bestScore = Infinity;
  let bestGrid = base;
  for (let m = 0; m < 8; m += 1) {
    const g = base.map((row, r) => row.map((val, c) => (isFunc[r][c] ? val : (val ^ (maskBit(m, r, c) ? 1 : 0)))));
    const fmt = computeFormatBits(m);
    for (let i = 0; i <= 5; i += 1) g[8][i] = (fmt >> i) & 1;
    g[8][7] = (fmt >> 6) & 1;
    g[8][8] = (fmt >> 7) & 1;
    g[7][8] = (fmt >> 8) & 1;
    for (let i = 9; i < 15; i += 1) g[14 - i][8] = (fmt >> i) & 1;
    for (let i = 0; i < 8; i += 1) g[8][size - 1 - i] = (fmt >> (14 - i)) & 1;
    for (let i = 0; i < 7; i += 1) g[size - 1 - i][8] = (fmt >> i) & 1;

    const sc = scoreMatrix(g, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = m;
      bestGrid = g;
    }
  }

  return {
    version: chosenVersion,
    size,
    mask: bestMask,
    matrix: bestGrid,
  };
}
