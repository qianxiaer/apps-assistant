import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const iconsDir = path.resolve(__dirname, "../src-tauri/icons");
fs.mkdirSync(iconsDir, { recursive: true });

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function distToSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const c1 = vx * wx + vy * wy;
  if (c1 <= 0) return Math.hypot(px - ax, py - ay);
  const c2 = vx * vx + vy * vy;
  if (c2 <= c1) return Math.hypot(px - bx, py - by);
  const t = c1 / c2;
  return Math.hypot(px - (ax + t * vx), py - (ay + t * vy));
}

function insideRoundRect(x, y, x0, y0, x1, y1, rad) {
  const px = Math.max(x0 + rad, Math.min(x1 - rad, x));
  const py = Math.max(y0 + rad, Math.min(y1 - rad, y));
  return (x - px) ** 2 + (y - py) ** 2 <= rad * rad;
}

function insideShield(nx, ny) {
  // 归一化坐标 nx, ny in [0, 1]
  // 盾牌范围：x in [0.22, 0.78], y in [0.16, 0.85]
  if (nx < 0.22 || nx > 0.78 || ny < 0.16 || ny > 0.85) return false;
  const dx = Math.abs(nx - 0.5) / 0.28; // [0, 1]
  if (ny < 0.25) {
    // 顶部微弧形肩线
    const topY = 0.16 + 0.045 * (dx * dx);
    return ny >= topY;
  }
  if (ny <= 0.5) {
    return dx <= 1.0;
  }
  // 下半部分收拢至尖端 (0.5, 0.85)
  const t = (ny - 0.5) / 0.35; // [0, 1]
  const maxWidth = 1.0 - Math.pow(t, 1.38);
  return dx <= maxWidth;
}

function insideCheckmark(nx, ny) {
  const d1 = distToSegment(nx, ny, 0.37, 0.51, 0.465, 0.605);
  const d2 = distToSegment(nx, ny, 0.465, 0.605, 0.64, 0.415);
  return Math.min(d1, d2) <= 0.043;
}

function samplePixel(nx, ny) {
  // 外层圆角矩形背景（靛蓝渐变 #4f46e5 -> #1e1b4b）
  if (!insideRoundRect(nx, ny, 0.04, 0.04, 0.96, 0.96, 0.2)) {
    return [0, 0, 0, 0];
  }

  const grad = Math.min(1, Math.max(0, (ny - 0.04) / 0.92));
  const diag = Math.min(1, Math.max(0, (nx + ny) * 0.5));
  const t = grad * 0.65 + diag * 0.35;
  let r = 79 + (30 - 79) * t;
  let g = 70 + (27 - 70) * t;
  let b = 229 + (75 - 229) * t;

  // 顶部微弱高光边
  if (ny < 0.075 && insideRoundRect(nx, ny, 0.04, 0.04, 0.96, 0.96, 0.2)) {
    r += 14;
    g += 14;
    b += 20;
  }

  // 居中白色盾牌 + 对勾镂空
  if (insideShield(nx, ny)) {
    if (insideCheckmark(nx, ny)) {
      // 对勾区域显示深靛蓝
      r = 49;
      g = 46;
      b = 129;
    } else {
      // 盾牌主体：柔和亮白
      const st = (ny - 0.16) / 0.69;
      r = 248 - 10 * st;
      g = 250 - 8 * st;
      b = 255;
    }
  }

  return [
    Math.max(0, Math.min(255, r)),
    Math.max(0, Math.min(255, g)),
    Math.max(0, Math.min(255, b)),
    255,
  ];
}

function drawIconRGBA(size) {
  const buf = Buffer.alloc(size * size * 4);
  const sub = 3; // 3x3 超采样抗锯齿
  const offsets = [1 / 6, 0.5, 5 / 6];
  const invCount = 1 / (sub * sub);

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (const oy of offsets) {
        for (const ox of offsets) {
          const [sr, sg, sb, sa] = samplePixel((x + ox) / size, (y + oy) / size);
          const alphaNorm = sa / 255;
          accR += sr * alphaNorm;
          accG += sg * alphaNorm;
          accB += sb * alphaNorm;
          accA += sa;
        }
      }

      const avgA = accA * invCount;
      const idx = (y * size + x) * 4;
      if (avgA <= 0.5) {
        buf[idx] = 0;
        buf[idx + 1] = 0;
        buf[idx + 2] = 0;
        buf[idx + 3] = 0;
      } else {
        const aFactor = avgA / 255;
        buf[idx] = Math.round((accR * invCount) / aFactor);
        buf[idx + 1] = Math.round((accG * invCount) / aFactor);
        buf[idx + 2] = Math.round((accB * invCount) / aFactor);
        buf[idx + 3] = Math.round(avgA);
      }
    }
  }
  return buf;
}

function makePng(size) {
  const rgba = drawIconRGBA(size);
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function makeIco(pngEntries) {
  const count = pngEntries.length;
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // ICO type
  header.writeUInt16LE(count, 4);
  const dir = Buffer.alloc(16 * count);
  let offset = 6 + 16 * count;
  pngEntries.forEach(({ size, data }, i) => {
    const base = i * 16;
    dir[base] = size >= 256 ? 0 : size;
    dir[base + 1] = size >= 256 ? 0 : size;
    dir[base + 2] = 0;
    dir[base + 3] = 0;
    dir.writeUInt16LE(1, base + 4); // planes
    dir.writeUInt16LE(32, base + 6); // bpp
    dir.writeUInt32LE(data.length, base + 8);
    dir.writeUInt32LE(offset, base + 12);
    offset += data.length;
  });
  return Buffer.concat([header, dir, ...pngEntries.map((e) => e.data)]);
}

const p32 = makePng(32);
const p128 = makePng(128);
const p256 = makePng(256);
const ico = makeIco([
  { size: 16, data: makePng(16) },
  { size: 24, data: makePng(24) },
  { size: 32, data: p32 },
  { size: 48, data: makePng(48) },
  { size: 64, data: makePng(64) },
  { size: 128, data: p128 },
  { size: 256, data: p256 },
]);

fs.writeFileSync(path.join(iconsDir, "32x32.png"), p32);
fs.writeFileSync(path.join(iconsDir, "128x128.png"), p128);
fs.writeFileSync(path.join(iconsDir, "128x128@2x.png"), p256);
fs.writeFileSync(path.join(iconsDir, "icon.ico"), ico);

console.log(`Generated icons in ${iconsDir}`);
