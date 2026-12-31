// Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1-8).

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

function polyMul(p, q) {
  const out = new Uint8Array(p.length + q.length - 1);
  for (let i = 0; i < p.length; i += 1) {
    for (let j = 0; j < q.length; j += 1) {
      out[i + j] ^= gfMul(p[i], q[j]);
    }
  }
  return out;
}

function rsGeneratorPoly(degree) {
  let poly = Uint8Array.from([1]);
  for (let i = 0; i < degree; i += 1) {
    poly = polyMul(poly, Uint8Array.from([1, GF_EXP[i]]));
  }
  return poly;
}

function rsComputeEc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const msg = new Uint8Array(data.length + ecCount);
  msg.set(data, 0);
  for (let i = 0; i < data.length; i += 1) {
    const coef = msg[i];
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j += 1) {
        msg[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return msg.slice(data.length);
}

// Level L specs for Versions 1-8 (all equal-sized blocks)
const QR_SPECS = [
  { version: 1, size: 21, totalData: 19, ecPerBlock: 7, blocks: 1, align: [] },
  { version: 2, size: 25, totalData: 34, ecPerBlock: 10, blocks: 1, align: [6, 18] },
  { version: 3, size: 29, totalData: 55, ecPerBlock: 15, blocks: 1, align: [6, 22] },
  { version: 4, size: 33, totalData: 80, ecPerBlock: 20, blocks: 1, align: [6, 26] },
  { version: 5, size: 37, totalData: 108, ecPerBlock: 26, blocks: 1, align: [6, 30] },
  { version: 6, size: 41, totalData: 136, ecPerBlock: 18, blocks: 2, align: [6, 34] },
  { version: 7, size: 45, totalData: 156, ecPerBlock: 20, blocks: 2, align: [6, 22, 38] },
  { version: 8, size: 49, totalData: 194, ecPerBlock: 24, blocks: 2, align: [6, 24, 42] },
];

// Format info strings for Level L (01) with mask 0..7 (already XOR'd with 0x5412)
const FORMAT_INFO_L = [0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976];
// Version info 18-bit BCH codes for versions 7 & 8
const VERSION_INFO = { 7: 0x07c94, 8: 0x085bc };

function pushBits(bits, val, count) {
  for (let i = count - 1; i >= 0; i -= 1) {
    bits.push((val >>> i) & 1);
  }
}

function buildCodewords(bytes, spec) {
  const bits = [];
  pushBits(bits, 0b0100, 4); // Byte mode
  pushBits(bits, bytes.length, 8); // char count (8 bits for v1..9)
  for (const b of bytes) pushBits(bits, b, 8);

  const maxBits = spec.totalData * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(bits, 0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j += 1) v = (v << 1) | bits[i + j];
    data.push(v);
  }
  const pad = [0xec, 0x11];
  let pi = 0;
  while (data.length < spec.totalData) {
    data.push(pad[pi % 2]);
    pi += 1;
  }

  const blockLen = spec.totalData / spec.blocks;
  const dataBlocks = [];
  const ecBlocks = [];
  for (let b = 0; b < spec.blocks; b += 1) {
    const slice = Uint8Array.from(data.slice(b * blockLen, (b + 1) * blockLen));
    dataBlocks.push(slice);
    ecBlocks.push(rsComputeEc(slice, spec.ecPerBlock));
  }

  const interleaved = [];
  for (let i = 0; i < blockLen; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) interleaved.push(dataBlocks[b][i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) interleaved.push(ecBlocks[b][i]);
  }
  return interleaved;
}

function createEmptyMatrix(size) {
  return Array.from({ length: size }, () => new Int8Array(size).fill(-1));
}

function placeFinder(mat, row, col) {
  const size = mat.length;
  for (let r = -1; r <= 7; r += 1) {
    for (let c = -1; c <= 7; c += 1) {
      const rr = row + r;
      const cc = col + c;
      if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
      const inOuter = r >= 0 && r <= 6 && c >= 0 && c <= 6;
      const isBorder = r === 0 || r === 6 || c === 0 || c === 6;
      const isCenter = r >= 2 && r <= 4 && c >= 2 && c <= 4;
      mat[rr][cc] = inOuter && (isBorder || isCenter) ? 1 : 0;
    }
  }
}

function placeAlignment(mat, row, col) {
  for (let r = -2; r <= 2; r += 1) {
    for (let c = -2; c <= 2; c += 1) {
      const isDark = Math.abs(r) === 2 || Math.abs(c) === 2 || (r === 0 && c === 0);
      mat[row + r][col + c] = isDark ? 1 : 0;
    }
  }
}

function placeFormat(mat, maskId) {
  const size = mat.length;
  const bits = FORMAT_INFO_L[maskId];
  for (let i = 0; i < 15; i += 1) {
    const bit = (bits >>> i) & 1;
    // Vertical left strip
    if (i < 6) mat[i][8] = bit;
    else if (i < 8) mat[i + 1][8] = bit;
    else mat[size - 15 + i][8] = bit;
    // Horizontal top/right strip
    if (i < 8) mat[8][size - i - 1] = bit;
    else if (i < 9) mat[8][15 - i - 1 + 1] = bit;
    else mat[8][15 - i - 1] = bit;
  }
  mat[size - 8][8] = 1; // dark module
}

function placeVersion(mat, version) {
  const info = VERSION_INFO[version];
  if (!info) return;
  const size = mat.length;
  for (let i = 0; i < 18; i += 1) {
    const bit = (info >>> i) & 1;
    const a = Math.floor(i / 3);
    const b = (i % 3) + size - 11;
    mat[a][b] = bit;
    mat[b][a] = bit;
  }
}

function maskBit(maskId, r, c) {
  switch (maskId) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penaltyScore(mat) {
  const n = mat.length;
  let score = 0;
  // Rule 1: runs of 5+
  for (let r = 0; r < n; r += 1) {
    let run = 1;
    for (let c = 1; c < n; c += 1) {
      if (mat[r][c] === mat[r][c - 1]) {
        run += 1;
        if (run === 5) score += 3;
        else if (run > 5) score += 1;
      } else run = 1;
    }
  }
  for (let c = 0; c < n; c += 1) {
    let run = 1;
    for (let r = 1; r < n; r += 1) {
      if (mat[r][c] === mat[r - 1][c]) {
        run += 1;
        if (run === 5) score += 3;
        else if (run > 5) score += 1;
      } else run = 1;
    }
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < n - 1; r += 1) {
    for (let c = 0; c < n - 1; c += 1) {
      const v = mat[r][c];
      if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) score += 3;
    }
  }
  // Rule 4: dark ratio
  let dark = 0;
  for (let r = 0; r < n; r += 1) for (let c = 0; c < n; c += 1) if (mat[r][c]) dark += 1;
  const pct = (dark * 100) / (n * n);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

/**
 * Encode text into a standard QR matrix (Versions 1-8, ECC Level L).
 */
export function encodeQrMatrix(text) {
  const bytes = Buffer.from(String(text ?? ""), "utf8");
  const spec = QR_SPECS.find((s) => bytes.length + 2 <= s.totalData);
  if (!spec) {
    throw new Error(`Input too long for QR Version 1-8 Level L (${bytes.length} bytes; max 192 bytes).`);
  }

  const size = spec.size;
  const base = createEmptyMatrix(size);
  placeFinder(base, 0, 0);
  placeFinder(base, 0, size - 7);
  placeFinder(base, size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    const bit = i % 2 === 0 ? 1 : 0;
    if (base[6][i] === -1) base[6][i] = bit;
    if (base[i][6] === -1) base[i][6] = bit;
  }

  // Alignment patterns
  for (const r of spec.align) {
    for (const c of spec.align) {
      if (base[r][c] === -1) placeAlignment(base, r, c);
    }
  }

  // Reserve format & version cells
  placeFormat(base, 0);
  if (spec.version >= 7) placeVersion(base, spec.version);

  const isFunc = base.map((row) => Array.from(row, (v) => v !== -1));
  const codewords = buildCodewords(bytes, spec);
  const dataBits = [];
  for (const cw of codewords) pushBits(dataBits, cw, 8);

  let bitIdx = 0;
  let up = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col -= 1;
    for (let i = 0; i < size; i += 1) {
      const row = up ? size - 1 - i : i;
      for (const dc of [0, -1]) {
        const c = col + dc;
        if (isFunc[row][c]) continue;
        base[row][c] = bitIdx < dataBits.length ? dataBits[bitIdx] : 0;
        bitIdx += 1;
      }
    }
    up = !up;
  }

  let bestMat = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = base.map((row, r) =>
      Int8Array.from(row, (v, c) => (!isFunc[r][c] && maskBit(mask, r, c) ? v ^ 1 : v))
    );
    placeFormat(candidate, mask);
    const sc = penaltyScore(candidate);
    if (sc < bestScore) {
      bestScore = sc;
      bestMat = candidate;
    }
  }

  return bestMat.map((row) => Array.from(row, (v) => v === 1));
}

/**
 * Render a QR code compactly for terminals using Unicode half-blocks.
 */
export function renderQrTerminal(text, { quiet = 2 } = {}) {
  const matrix = encodeQrMatrix(text);
  const n = matrix.length;
  const full = n + quiet * 2;
  const get = (r, c) => {
    const mr = r - quiet;
    const mc = c - quiet;
    if (mr < 0 || mc < 0 || mr >= n || mc >= n) return false;
    return matrix[mr][mc];
  };

  const lines = [];
  for (let r = 0; r < full; r += 2) {
    let line = "";
    for (let c = 0; c < full; c += 1) {
      const top = get(r, c);
      const bot = r + 1 < full ? get(r + 1, c) : false;
      // Dark background friendly: white border modules = filled blocks
      if (!top && !bot) line += "█";
      else if (!top && bot) line += "▀";
      else if (top && !bot) line += "▄";
      else line += " ";
    }
    lines.push(line);
  }
  return lines.join("\n");
}

/**
 * Render a zero-dependency crisp vector SVG QR code.
 */
export function renderQrSvg(text, { scale = 6, margin = 4 } = {}) {
  const matrix = encodeQrMatrix(text);
  const n = matrix.length;
  const dim = (n + margin * 2) * scale;
  const rects = [];
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (matrix[r][c]) {
        rects.push(`<rect x="${(c + margin) * scale}" y="${(r + margin) * scale}" width="${scale}" height="${scale}"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><g fill="#0f172a">${rects.join("")}</g></svg>`;
}
