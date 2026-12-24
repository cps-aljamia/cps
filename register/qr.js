/* A small QR code maker (byte mode, any version 1-40, error correction L, M, Q or H), so the website's
   pre-registration page can show the parent a square code without any outside library (D-080).
   The tests compare its output, module by module, with the Python qrcode library the system uses. */
(function (root) {
  "use strict";
  var ECC = { L: [0, 1], M: [1, 0], Q: [2, 3], H: [3, 2] };  // [row in the tables, format bits]
  var ECC_PER_BLOCK = [
    [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30]
  ];
  var BLOCKS = [
    [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81]
  ];

  function rawModules(v) {
    var r = (16 * v + 128) * v + 64;
    if (v >= 2) { var n = Math.floor(v / 7) + 2; r -= (25 * n - 10) * n - 55; if (v >= 7) { r -= 36; } }
    return r;
  }
  function dataCodewords(v, e) { return Math.floor(rawModules(v) / 8) - ECC_PER_BLOCK[e][v] * BLOCKS[e][v]; }

  // Reed-Solomon over GF(256), polynomial 0x11D
  function mul(x, y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11D); z ^= ((y >>> i) & 1) * x; }
    return z & 0xFF;
  }
  function divisor(degree) {
    var res = []; for (var i = 0; i < degree - 1; i++) { res.push(0); } res.push(1);
    var root = 1;
    for (var k = 0; k < degree; k++) {
      for (var j = 0; j < res.length; j++) { res[j] = mul(res[j], root); if (j + 1 < res.length) { res[j] ^= res[j + 1]; } }
      root = mul(root, 0x02);
    }
    return res;
  }
  function remainder(data, div) {
    var res = div.map(function () { return 0; });
    data.forEach(function (b) {
      var f = b ^ res.shift(); res.push(0);
      div.forEach(function (c, i) { res[i] ^= mul(c, f); });
    });
    return res;
  }

  function utf8(text) { return Array.from(new TextEncoder().encode(text)); }

  function codewords(bytes, v, e) {
    var bits = [];
    function put(val, len) { for (var i = len - 1; i >= 0; i--) { bits.push((val >>> i) & 1); } }
    put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach(function (b) { put(b, 8); });
    var cap = dataCodewords(v, e) * 8;
    if (bits.length > cap) { throw new Error("too long for this version"); }
    put(0, Math.min(4, cap - bits.length));
    put(0, (8 - bits.length % 8) % 8);
    for (var pad = 0xEC; bits.length < cap; pad ^= 0xEC ^ 0x11) { put(pad, 8); }
    var data = [];
    for (var i = 0; i < bits.length; i += 8) { data.push(parseInt(bits.slice(i, i + 8).join(""), 2)); }
    var nb = BLOCKS[e][v], el = ECC_PER_BLOCK[e][v], raw = Math.floor(rawModules(v) / 8);
    var shortN = nb - raw % nb, shortLen = Math.floor(raw / nb), div = divisor(el), blocks = [], eccs = [], k = 0;
    for (var b = 0; b < nb; b++) {
      var len = shortLen - el + (b < shortN ? 0 : 1), blk = data.slice(k, k + len);
      k += len; blocks.push(blk); eccs.push(remainder(blk, div));
    }
    var out = [];
    for (var c = 0; c <= shortLen - el; c++) { blocks.forEach(function (blk) { if (c < blk.length) { out.push(blk[c]); } }); }
    for (c = 0; c < el; c++) { eccs.forEach(function (ec) { out.push(ec[c]); }); }
    return out;
  }

  function alignment(v) {
    if (v === 1) { return []; }
    var n = Math.floor(v / 7) + 2, size = v * 4 + 17;
    var step = v === 32 ? 26 : Math.ceil((v * 4 + 4) / (n * 2 - 2)) * 2, res = [6];
    for (var pos = size - 7; res.length < n; pos -= step) { res.splice(1, 0, pos); }
    return res;
  }

  function Matrix(v) {
    var size = v * 4 + 17;
    this.size = size;
    this.dark = []; this.fixed = [];
    for (var y = 0; y < size; y++) { this.dark.push(new Array(size).fill(false)); this.fixed.push(new Array(size).fill(false)); }
  }
  Matrix.prototype.set = function (x, y, d) { this.dark[y][x] = d; this.fixed[y][x] = true; };

  function functionPatterns(m, v) {
    var size = m.size, i, j;
    for (i = 0; i < size; i++) { m.set(6, i, i % 2 === 0); m.set(i, 6, i % 2 === 0); }
    [[3, 3], [size - 4, 3], [3, size - 4]].forEach(function (c) {
      for (var dy = -4; dy <= 4; dy++) {
        for (var dx = -4; dx <= 4; dx++) {
          var d = Math.max(Math.abs(dx), Math.abs(dy)), x = c[0] + dx, y = c[1] + dy;
          if (x >= 0 && x < size && y >= 0 && y < size) { m.set(x, y, d !== 2 && d !== 4); }
        }
      }
    });
    var al = alignment(v), n = al.length;
    for (i = 0; i < n; i++) {
      for (j = 0; j < n; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === n - 1) || (i === n - 1 && j === 0)) { continue; }
        for (var dy2 = -2; dy2 <= 2; dy2++) {
          for (var dx2 = -2; dx2 <= 2; dx2++) { m.set(al[i] + dx2, al[j] + dy2, Math.max(Math.abs(dx2), Math.abs(dy2)) !== 1); }
        }
      }
    }
    formatBits(m, 0, 0);  // reserve the areas; the real bits come after the mask is chosen
    if (v >= 7) {
      var rem = v; for (i = 0; i < 12; i++) { rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25); }
      var bits = (v << 12) | rem;
      for (i = 0; i < 18; i++) {
        var bit = ((bits >>> i) & 1) === 1, a = size - 11 + i % 3, b = Math.floor(i / 3);
        m.set(a, b, bit); m.set(b, a, bit);
      }
    }
  }

  function formatBits(m, eccBits, mask) {
    var data = (eccBits << 3) | mask, rem = data, i, size = m.size;
    for (i = 0; i < 10; i++) { rem = (rem << 1) ^ ((rem >>> 9) * 0x537); }
    var bits = ((data << 10) | rem) ^ 0x5412;
    function bit(k) { return ((bits >>> k) & 1) === 1; }
    for (i = 0; i <= 5; i++) { m.set(8, i, bit(i)); }
    m.set(8, 7, bit(6)); m.set(8, 8, bit(7)); m.set(7, 8, bit(8));
    for (i = 9; i < 15; i++) { m.set(14 - i, 8, bit(i)); }
    for (i = 0; i < 8; i++) { m.set(size - 1 - i, 8, bit(i)); }
    for (i = 8; i < 15; i++) { m.set(8, size - 15 + i, bit(i)); }
    m.set(8, size - 8, true);
  }

  function placeData(m, words) {
    var size = m.size, i = 0, total = words.length * 8;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) { right = 5; }
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          var x = right - j, up = ((right + 1) & 2) === 0, y = up ? size - 1 - vert : vert;
          if (!m.fixed[y][x]) {
            m.dark[y][x] = i < total && ((words[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
            i++;
          }
        }
      }
    }
  }

  var MASKS = [
    function (x, y) { return (x + y) % 2 === 0; },
    function (x, y) { return y % 2 === 0; },
    function (x) { return x % 3 === 0; },
    function (x, y) { return (x + y) % 3 === 0; },
    function (x, y) { return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; },
    function (x, y) { return x * y % 2 + x * y % 3 === 0; },
    function (x, y) { return (x * y % 2 + x * y % 3) % 2 === 0; },
    function (x, y) { return ((x + y) % 2 + x * y % 3) % 2 === 0; }
  ];
  function applyMask(m, k) {
    for (var y = 0; y < m.size; y++) {
      for (var x = 0; x < m.size; x++) { if (!m.fixed[y][x] && MASKS[k](x, y)) { m.dark[y][x] = !m.dark[y][x]; } }
    }
  }

  function penalty(m) {  // the standard's four rules; any mask reads, this only picks the easiest one to scan
    var size = m.size, d = m.dark, p = 0, x, y, run, dark = 0;
    function lines(get) {
      for (var a = 0; a < size; a++) {
        run = 1;
        var seq = [];
        for (var b = 0; b < size; b++) { seq.push(get(a, b) ? 1 : 0); }
        for (b = 1; b <= size; b++) {
          if (b < size && seq[b] === seq[b - 1]) { run++; } else { if (run >= 5) { p += 3 + run - 5; } run = 1; }
        }
        var s = seq.join("");
        for (b = 0; b + 11 <= size + 8; b++) {
          var padded = "0000" + s + "0000", w = padded.substr(b, 11);
          if (w === "10111010000" || w === "00001011101") { p += 40; }
        }
      }
    }
    lines(function (a, b) { return d[a][b]; });
    lines(function (a, b) { return d[b][a]; });
    for (y = 0; y < size - 1; y++) {
      for (x = 0; x < size - 1; x++) {
        var c = d[y][x];
        if (c === d[y][x + 1] && c === d[y + 1][x] && c === d[y + 1][x + 1]) { p += 3; }
      }
    }
    for (y = 0; y < size; y++) { for (x = 0; x < size; x++) { if (d[y][x]) { dark++; } } }
    var total = size * size;
    p += Math.floor(Math.abs(dark * 20 - total * 10) / total) * 10;
    return p;
  }

  /* make(text, {ecc: "M", version: null, mask: null}) -> {size, version, mask, dark: rows of true/false} */
  function make(text, opts) {
    opts = opts || {};
    var lvl = ECC[opts.ecc || "M"], e = lvl[0], bytes = utf8(text), v = opts.version || 0;
    if (!v) {
      for (v = 1; v <= 40; v++) {
        if (4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= dataCodewords(v, e) * 8) { break; }
      }
      if (v > 40) { throw new Error("too long for a QR code"); }
    }
    var words = codewords(bytes, v, e), best = null;
    var masks = opts.mask == null ? [0, 1, 2, 3, 4, 5, 6, 7] : [opts.mask];
    masks.forEach(function (k) {
      var m = new Matrix(v);
      functionPatterns(m, v);
      placeData(m, words);
      applyMask(m, k);
      formatBits(m, lvl[1], k);
      var score = masks.length > 1 ? penalty(m) : 0;
      if (!best || score < best.score) { best = { score: score, m: m, mask: k }; }
    });
    return { size: best.m.size, version: v, mask: best.mask, dark: best.m.dark };
  }

  /* svg(qr, document) -> an <svg> element: one path, one unit per module, a 4-module quiet zone */
  function svg(qr, doc) {
    var ns = "http://www.w3.org/2000/svg", q = 4, n = qr.size + 2 * q, d = [];
    for (var y = 0; y < qr.size; y++) {
      for (var x = 0; x < qr.size; x++) {
        if (!qr.dark[y][x]) { continue; }
        var start = x; while (x + 1 < qr.size && qr.dark[y][x + 1]) { x++; }
        d.push("M" + (start + q) + " " + (y + q) + "h" + (x - start + 1) + "v1h-" + (x - start + 1) + "z");
      }
    }
    var el = doc.createElementNS(ns, "svg");
    el.setAttribute("viewBox", "0 0 " + n + " " + n);
    el.setAttribute("shape-rendering", "crispEdges");
    var bg = doc.createElementNS(ns, "rect");
    bg.setAttribute("width", String(n)); bg.setAttribute("height", String(n)); bg.setAttribute("fill", "#fff");
    var path = doc.createElementNS(ns, "path");
    path.setAttribute("d", d.join("")); path.setAttribute("fill", "#000");
    el.appendChild(bg); el.appendChild(path);
    return el;
  }

  root.CPSQR = { make: make, svg: svg };
})(typeof window !== "undefined" ? window : globalThis);
