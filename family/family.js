/* The family page (D-081), on the family's own phone. The code never leaves the page and is not kept: it is turned
   into the name of the family's locked line, the key that opens it and the key that signs the family's messages
   (PBKDF2-SHA256); the page fetches the small file holding lines that start with the same two letters and opens the
   line (AES-GCM). Children have no names in it.

   A message or a transfer notice is sealed here before it leaves the phone: a one-time key is agreed with the
   school's message key (ECDH P-256), the text is sealed with AES-GCM under a key drawn from it (HKDF-SHA256), and the
   family signs it (HMAC-SHA256) with a random id and the time. The school key comes from the family's own sealed
   line; the number each need goes to comes from this signed page (the watcher pins every number on it, D-088).
   The same steps are in apps/website/family.py and inbox.py. */
(function () {
  "use strict";
  var enc = new TextEncoder(), dec = new TextDecoder();
  var $ = function (id) { return document.getElementById(id); };
  // a date after Arabic words keeps its order (2026-12-23), as everywhere else on the site
  // a word joiner on each side of a hyphen: a date (2027-02-10) or a year (2026-2027) never breaks in two lines
  var ltr = function (s) { return "\u2066" + String(s).replace(/-/g, "\u2060-\u2060") + "\u2069"; };
  var ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  var DIGITS = "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹";
  var OLD_DAYS = 4;
  var index = null, opened = null;
  var ways = {}, need = "", replyTo = null;  // the school's ways from this signed page (D-088), the chosen need
  // what the person at the school reads above the sealed text on WhatsApp (D-088): what it is and what to do with it
  var HEAD = { w: "رسالة مقفلة من صفحة العائلة: الصقها في نظام المدرسة لتُفتح",
               p: "إشعار تحويل مقفل من صفحة العائلة: الصقه في نظام المدرسة، ثم أصدر السند بعد التأكد من وصول المبلغ",
               re: "إجابة مقفلة عن العام القادم من صفحة العائلة: الصقها في نظام المدرسة لتُفتح",
               nc: "طلب تسجيل ابن جديد مقفل من صفحة العائلة: الصقه في نظام المدرسة لتُفتح" };
  var NEED_OF = { w: "info", p: "pay", re: "admission", nc: "admission" };

  function canonical(code) {  // as family.canonical(): Arabic digits, any case, O/I/L read as 0/1, dashes dropped
    return Array.from(code || "").map(function (c) {
      var i = DIGITS.indexOf(c);
      c = i < 0 ? c.toUpperCase() : String(i % 10);
      return c === "O" ? "0" : (c === "I" || c === "L") ? "1" : c;
    }).filter(function (c) { return ALPHABET.indexOf(c) >= 0; }).join("");
  }
  function pretty(c) { return c.match(/.{1,5}/g).join("-"); }
  function hex(buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  function b64(s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); }
  function toB64(bytes) {
    var s = "";
    new Uint8Array(bytes).forEach(function (b) { s += String.fromCharCode(b); });
    return btoa(s);
  }
  function toB64url(bytes) { return toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
  function hmac(keyBytes, data) {
    return crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
      .then(function (k) { return crypto.subtle.sign("HMAC", k, data); });
  }
  function fetchJson(path) {
    return fetch(path, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }).then(function (r) {
      if (r.status === 404) { return {}; }
      if (!r.ok) { throw new Error("fetch"); }
      return r.json();
    });
  }
  function loadIndex() {
    if (index) { return Promise.resolve(index); }
    return fetchJson("data/index.json").then(function (d) {
      if (d.format !== "cps-family" || d.v !== 1) { throw new Error("format"); }
      index = d;
      return d;
    });
  }

  function open(code) {
    return loadIndex().then(function (ix) {
      return crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveBits"]).then(function (base) {
        return crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64(ix.kdf.salt),
                                          iterations: ix.kdf.iterations }, base, 768);
      }).then(function (bits) {
        var m = new Uint8Array(bits), key = m.slice(32, 64), auth = m.slice(64, 96);
        return hmac(m.slice(0, 32), enc.encode("cps-family-id")).then(function (id) {
          var lookup = hex(id).slice(0, 32);
          return fetchJson("data/" + lookup.slice(0, 2) + ".json").then(function (shard) {
            var line = shard[lookup];
            if (!line) { return null; }
            var raw = b64(line);
            return crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]).then(function (k) {
              return crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: enc.encode(lookup) },
                                           k, raw.slice(12));
            }).then(function (plain) {
              return { body: JSON.parse(dec.decode(plain)), lookup: lookup, auth: auth };
            }, function () { return null; });
          });
        });
      });
    });
  }

  function seal(inner) {  // -> "CPSMSG1.<base64url>": only the school server can open it
    var box = opened.body.inbox, innerBytes = enc.encode(JSON.stringify(inner));
    return hmac(opened.auth, innerBytes).then(function (mac) {
      var plain = enc.encode(JSON.stringify({ f: opened.lookup, b: toB64(innerBytes), h: toB64(mac) }));
      var curve = { name: "ECDH", namedCurve: "P-256" };
      return Promise.all([
        crypto.subtle.importKey("raw", b64(box.key), curve, false, []),
        crypto.subtle.generateKey(curve, true, ["deriveBits"])
      ]).then(function (keys) {
        var school = keys[0], eph = keys[1];
        return Promise.all([
          crypto.subtle.deriveBits({ name: "ECDH", public: school }, eph.privateKey, 256),
          crypto.subtle.exportKey("raw", eph.publicKey)
        ]);
      }).then(function (got) {
        var ephRaw = new Uint8Array(got[1]);
        return crypto.subtle.importKey("raw", got[0], "HKDF", false, ["deriveKey"]).then(function (hk) {
          return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: ephRaw, info: enc.encode("cps-msg-v1") },
                                         hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
        }).then(function (k) {
          var iv = crypto.getRandomValues(new Uint8Array(12));
          return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: enc.encode("CPSMSG1:" + box.gen) },
                                       k, plain).then(function (ct) {
            var out = new Uint8Array(1 + 65 + 12 + ct.byteLength);
            out[0] = box.gen;
            out.set(ephRaw, 1);
            out.set(iv, 66);
            out.set(new Uint8Array(ct), 78);
            return "CPSMSG1." + toB64url(out);
          });
        });
      });
    });
  }
  function randomId() { return hex(crypto.getRandomValues(new Uint8Array(16))); }

  // ------------------------------------------------------------- showing (the smart family page, next update)
  // One screen per need, the children as chips at the top, a bar below. What the page keeps on this phone (never
  // sent anywhere, never the code): the names the family writes for its children, the homework it ticked as done
  // and what it has already seen (so the page can say «جديد»), under the line's public name; «امسح» removes it.
  var SVGNS = "http://www.w3.org/2000/svg", STORE = "cps-family";
  var ICON = {
    results: [["path", "M4 20h16"], ["path", "M7 16v-5M12 16V6M17 16v-8"]],
    book: [["path", "M4 5.5A2.5 2.5 0 016.5 3H20v15H6.5A2.5 2.5 0 004 20.5z"], ["path", "M4 20.5A2.5 2.5 0 016.5 18H20v3H6.5"]],
    clock: [["circle", { cx: 12, cy: 12, r: 8.5 }], ["path", "M12 7.5V12l3 2"]],
    cal: [["rect", { x: 4, y: 5.5, width: 16, height: 14.5, rx: 2 }], ["path", "M4 10h16M8.5 3.5v4M15.5 3.5v4"]],
    money: [["rect", { x: 3, y: 6.5, width: 18, height: 11, rx: 2 }], ["circle", { cx: 12, cy: 12, r: 2.5 }]],
    paper: [["path", "M6 3.5h9l3 3v14H6z"], ["path", "M9 10h6M9 13.5h6M9 17h4"]],
    chat: [["path", "M20 11.5a8 8 0 01-11.8 7L4 20l1.5-4A8 8 0 1120 11.5z"]],
    bus: [["rect", { x: 4.5, y: 4, width: 15, height: 13, rx: 2.5 }], ["path", "M4.5 11h15M8 17v2.5M16 17v2.5"]],
    check: [["path", "M5 12.5l4.5 4.5L19 7.5"]],
    form: [["path", "M5 4h14v16H5z"], ["path", "M8.5 9l2 2 4-4"], ["path", "M8.5 15h7"]],
    warn: [["path", "M12 4l9 16H3z"], ["path", "M12 10v4.5M12 17.2v.3"]],
    pen: [["path", "M4 20l1-4.5L15.5 5a2 2 0 013 3L8 18.5z"]],
    go: [["path", "M14.5 6l-6 6 6 6"]],
    prev: [["path", "M9.5 6l6 6-6 6"]]
  };
  var DAYS = ["الأحد", "الاثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت"];
  var SHORT = ["سبت", "أحد", "اثنين", "ثلاثاء", "أربعاء", "خميس", "جمعة"];  // the calendar's columns, Saturday first
  var MONTHS = ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"];
  var NTH = ["", "الأول", "الثاني", "الثالث", "الرابع", "الخامس", "السادس", "السابع", "الثامن"];
  var TITLES = { home: "أهلًا بك", today: "اليوم", results: "النتائج", att: "الحضور", exams: "الاختبارات",
                 msgs: "الرسائل", fees: "الرسوم" };
  var BAR = { home: "home", today: "today", results: "results", att: "home", exams: "home", msgs: "msgs", fees: "fees" };
  var cur = { view: "home", kid: 0, day: "", hw: "", res: {}, range: {}, month: {} };
  var reAsked = false;

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined && text !== null) { e.textContent = text; }
    if (cls) { e.className = cls; }
    return e;
  }
  function button(text, cls, onClick) {
    var b = el("button", text, cls);
    b.type = "button";
    if (onClick) { b.addEventListener("click", onClick); }
    return b;
  }
  function icon(name) {  // drawn here, not a font glyph (the site's font has no arrows or ticks)
    var s = document.createElementNS(SVGNS, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    (ICON[name] || []).forEach(function (part) {
      var e = document.createElementNS(SVGNS, part[0]);
      if (typeof part[1] === "string") { e.setAttribute("d", part[1]); } else {
        Object.keys(part[1]).forEach(function (k) { e.setAttribute(k, part[1][k]); });
      }
      s.appendChild(e);
    });
    return s;
  }
  function ring(share, label, cls) {  // a share (0..1) as a ring: a circle of length 100 drawn up to the share
    var box = el("div", null, "ring " + (cls || "")), s = document.createElementNS(SVGNS, "svg");
    s.setAttribute("viewBox", "0 0 36 36");
    s.setAttribute("aria-hidden", "true");
    [["bg", "100 100"], ["fg", Math.max(0, Math.min(100, share * 100)).toFixed(1) + " 100"]].forEach(function (c) {
      var e = document.createElementNS(SVGNS, "circle");
      e.setAttribute("cx", "18"); e.setAttribute("cy", "18"); e.setAttribute("r", "15.9155");
      e.setAttribute("class", c[0]); e.setAttribute("stroke-dasharray", c[1]);
      s.appendChild(e);
    });
    box.appendChild(s);
    var t = el("div", null, "ring-t");
    t.appendChild(el("b", Math.round(share * 100) + "%"));
    t.appendChild(el("small", label));
    box.appendChild(t);
    return box;
  }
  function bar(share, cls) {  // a bar as a drawing (no style attribute under the site's rules)
    var s = document.createElementNS(SVGNS, "svg");
    s.setAttribute("class", "bar " + cls);
    s.setAttribute("viewBox", "0 0 100 6");
    s.setAttribute("preserveAspectRatio", "none");
    s.setAttribute("aria-hidden", "true");
    [["bg", 100], ["fg", Math.max(0, Math.min(100, share * 100))]].forEach(function (r) {
      var e = document.createElementNS(SVGNS, "rect");
      e.setAttribute("class", r[0]); e.setAttribute("height", "6"); e.setAttribute("rx", "3");
      e.setAttribute("width", String(r[1]));
      e.setAttribute("x", String(100 - r[1]));  // right to left, as the page reads
      s.appendChild(e);
    });
    return s;
  }
  function money(v, cur_) {
    var n = Number(v);
    return (isFinite(n) ? n.toLocaleString("en-US", { maximumFractionDigits: 2 }) : v) + " " + (cur_ || "");
  }
  function table(head, rows, numeric) {
    var wrap = el("div", null, "scroll"), t = el("table", null, "list"), tr = el("tr");
    head.forEach(function (h) { tr.appendChild(el("th", h)); });
    t.appendChild(tr);
    rows.forEach(function (r) {
      var row = el("tr");
      r.forEach(function (c, i) { row.appendChild(el("td", c, numeric && numeric.indexOf(i) >= 0 ? "num" : "")); });
      t.appendChild(row);
    });
    wrap.appendChild(t);
    return wrap;
  }
  function pad(n) { return String(n).padStart(2, "0"); }
  function dayOf(iso) { var p = String(iso).split("-"); return new Date(+p[0], +p[1] - 1, +(p[2] || 1)); }
  function isoOf(d) { return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
  function nice(iso, withDay) { var d = dayOf(iso); return (withDay ? DAYS[d.getDay()] + " " : "") + d.getDate() + " " + MONTHS[d.getMonth()]; }
  function monthName(ym) { var d = dayOf(ym + "-01"); return MONTHS[d.getMonth()] + " " + d.getFullYear(); }
  function daysTo(iso) { return Math.round((dayOf(iso) - dayOf(today())) / 864e5); }
  function inDays(n) {
    return n === 0 ? "اليوم" : n === 1 ? "غدًا" : n === 2 ? "بعد يومين" : "بعد " + n + (n <= 10 ? " أيام" : " يومًا");
  }
  function minutes(hm) { var p = String(hm).split(":"); return +p[0] * 60 + +p[1]; }
  function nowMinutes() { var d = new Date(); return d.getHours() * 60 + d.getMinutes(); }
  function short(t, n) { return t.length > n ? t.slice(0, n) + "…" : t; }

  // what this phone keeps for this family line (see the top of this part)
  function readStore() { try { return JSON.parse(localStorage.getItem(STORE) || "{}") || {}; } catch (e) { return {}; } }
  function mine() { var m = readStore()[opened.lookup]; return m && typeof m === "object" ? m : {}; }
  function keep(change) {
    var all = readStore(), m = all[opened.lookup] || {};
    change(m);
    all[opened.lookup] = m;
    try { localStorage.setItem(STORE, JSON.stringify(all)); } catch (e) { /* a private window keeps nothing */ }
  }
  function forget() {
    try { localStorage.removeItem(STORE); } catch (e) { /* nothing was kept */ }
    if (opened) { firstSeen(); render(); }
    $("forget").textContent = "مُسح ما حفظته الصفحة على هذا الهاتف.";
  }
  function fp(v) {  // a short fingerprint of what was shown, to tell what changed since
    var s = JSON.stringify(v === undefined ? null : v), h = 5381;
    for (var i = 0; i < s.length; i++) { h = ((h << 5) + h + s.charCodeAt(i)) | 0; }
    return (h >>> 0).toString(36);
  }
  function areas() {  // {area: what it shows}: the parts that can be «جديد»
    var b = opened.body, out = { msgs: (b.msgs || []).map(function (m) { return m.id; }) };
    b.kids.forEach(function (k) {
      out["res" + k.n] = k.held ? null : [k.res || [], k.mon || []];
      out["ex" + k.n] = k.ex || [];
      out["fee" + k.n] = k.fee ? k.fee.paid || [] : [];
    });
    return out;
  }
  function firstSeen() {  // the first time on this phone nothing is «جديد»; after that, what changed is
    var all = areas();
    keep(function (m) {
      m.seen = m.seen || {};
      Object.keys(all).forEach(function (a) { if (m.seen[a] === undefined) { m.seen[a] = fp(all[a]); } });
    });
  }
  function isNew(area) { var all = areas(), seen = mine().seen || {}; return seen[area] !== undefined && seen[area] !== fp(all[area]); }
  function markSeen(list) {
    var all = areas();
    keep(function (m) { m.seen = m.seen || {}; list.forEach(function (a) { m.seen[a] = fp(all[a]); }); });
  }
  function nick(k) { return (mine().names || {})[k.n] || k.label; }
  function shown() { var b = opened.body; return cur.kid < 0 ? b.kids : [b.kids[Math.min(cur.kid, b.kids.length - 1)]]; }
  function hwId(h) { return fp([h[0], h[1], h[3]]); }
  function hwDone(h) { return (mine().hw || []).indexOf(hwId(h)) >= 0; }
  function canSend() { var b = opened.body; return !!(b.inbox && b.inbox.key && b.inbox.wa); }

  // ------------------------------------------------------------- the frame
  function showFamily(body) {
    cur = { view: "home", kid: 0, day: "", hw: "", res: {}, range: {}, month: {} };
    firstSeen();
    var made = new Date(body.made), days = (Date.now() - made.getTime()) / 864e5;
    $("made").textContent = "آخر تحديث من المدرسة: " + ltr(body.made.replace("T", " ").slice(0, 16));
    $("old").hidden = !(days > OLD_DAYS);
    $("write-card").hidden = true;
    $("pay-card").hidden = true;
    choose("");
    if (body.msg_on && canSend()) {
      var sel = $("w-kid");
      sel.textContent = "";
      sel.appendChild(el("option", "العائلة كلها")).value = "0";
      body.kids.forEach(function (k) { sel.appendChild(el("option", k.label + " — " + k.grade)).value = String(k.n); });
    }
    if (body.pay_on && body.pay && canSend()) {
      $("pay-ref").textContent = body.pay.ref;
      var ways_ = $("p-way");
      ways_.textContent = "";
      body.pay.ways.forEach(function (w) { ways_.appendChild(el("option", w)).value = w; });
      $("p-date").value = today();
      var tx = $("tx");
      tx.textContent = "";
      if (body.tx && body.tx.length) {
        tx.appendChild(el("h3", "إشعاراتكم الأخيرة"));
        tx.appendChild(table(["رقم العملية", "المبلغ", "التاريخ", "الحالة", "ملاحظة"], body.tx.slice().reverse().map(function (t) {
          return [t.no, money(t.a, t.c), t.d, t.sl, t.r || ""];
        })));
      }
    }
    showReenrol(body);
    showNewChild(body);
    reAsked = !$("re-card").hidden;  // the next-year form opens from its line in «يحتاج انتباهك»
    $("re-card").hidden = true;
    $("family").hidden = false;
    document.body.classList.add("fam-open");  // the code box steps aside while the page is open
    render();
  }
  function go(view) {
    cur.view = view;
    render();
    $("family").scrollIntoView({ block: "start" });
  }
  function render() {
    if (!opened) { return; }
    parts();
    chips();
    Array.from(document.querySelectorAll("#family .view")).forEach(function (v) { v.hidden = v.dataset.view !== cur.view; });
    $("v-title").textContent = TITLES[cur.view];
    $("back").hidden = cur.view === "home";
    $("chips").hidden = cur.view === "msgs";
    Array.from(document.querySelectorAll("#bar button")).forEach(function (b) {
      if (b.dataset.go === BAR[cur.view]) { b.setAttribute("aria-current", "page"); } else { b.removeAttribute("aria-current"); }
    });
    ({ home: home, today: todayView, results: resultsView, att: attView, exams: examsView, msgs: msgsView,
       fees: feesView })[cur.view]();
    dots();
  }
  function open_(n) { return (opened.body.st || 5) >= n; }  // D-094: a part of the page comes with its opening stage
  function parts() {
    var bus = opened.body.kids.some(function (k) { return k.bus; });
    [["today", open_(3) || bus], ["results", open_(4)]].forEach(function (p) {
      var b = document.querySelector('#bar [data-go="' + p[0] + '"]');
      if (b) { b.hidden = !p[1]; }
    });
  }
  function dots() {
    var b = opened.body, dot = function (go_, on) { var d = document.querySelector('#bar [data-go="' + go_ + '"] .dot'); if (d) { d.hidden = !on; } };
    dot("results", b.kids.some(function (k) { return isNew("res" + k.n); }));
    dot("msgs", isNew("msgs"));
    dot("fees", b.kids.some(function (k) { return k.fee && Number(k.fee.due) > 0; }));
  }
  function chips() {
    var box = $("chips"), b = opened.body;
    box.textContent = "";
    b.kids.forEach(function (k, i) {
      var chip = el("div", null, "chip" + (cur.kid === i ? " on" : "")), name = nick(k);
      var pick = button(null, "pick", function () { cur.kid = i; render(); });
      pick.setAttribute("aria-pressed", cur.kid === i ? "true" : "false");
      pick.appendChild(el("span", name === k.label ? String(k.n) : name.charAt(0), "av"));
      var t = el("span", name, "nm");
      t.appendChild(el("small", (k.grade || "") + (k.sec ? " " + k.sec : "")));
      pick.appendChild(t);
      var pen = button(null, "pen", function () { rename(k); });
      pen.setAttribute("aria-label", "اكتب اسمًا لـ«" + k.label + "» يظهر على هذا الهاتف فقط");
      pen.appendChild(icon("pen"));
      chip.appendChild(pick);
      chip.appendChild(pen);
      box.appendChild(chip);
    });
    if (b.kids.length > 1) {
      var all = el("div", null, "chip" + (cur.kid < 0 ? " on" : ""));
      var pick = button(null, "pick", function () { cur.kid = -1; render(); });
      pick.setAttribute("aria-pressed", cur.kid < 0 ? "true" : "false");
      pick.appendChild(el("span", "+", "av"));
      var t = el("span", "كل الأبناء", "nm");
      t.appendChild(el("small", "معًا"));
      pick.appendChild(t);
      all.appendChild(pick);
      box.appendChild(all);
    }
  }
  function rename(k) {
    var now = (mine().names || {})[k.n] || "";
    var v = window.prompt("اكتب اسمًا يظهر بدل «" + k.label + "» على هذا الهاتف فقط، ولا يُرسل إلى أي مكان. اتركه فارغًا لإزالته:", now);
    if (v === null) { return; }
    v = v.replace(/\s+/g, " ").trim().slice(0, 20);
    keep(function (m) { m.names = m.names || {}; if (v) { m.names[k.n] = v; } else { delete m.names[k.n]; } });
    render();
  }
  function block(k, box) {  // one child's part of a screen; with «كل الأبناء» each child gets a heading
    var wrap = el("section", null, "kid-block");
    if (cur.kid < 0) { wrap.appendChild(el("h3", nick(k) + (k.grade ? " — " + k.grade + (k.sec ? " " + k.sec : "") : ""), "kid-h")); }
    box.appendChild(wrap);
    return wrap;
  }
  function tabs(list, chosen, onPick) {  // [[key, label]]
    var row = el("div", null, "tabs");
    row.setAttribute("role", "group");
    list.forEach(function (t) {
      var b = button(t[1], t[0] === chosen ? "on" : "", function () { onPick(t[0]); });
      b.setAttribute("aria-pressed", t[0] === chosen ? "true" : "false");
      row.appendChild(b);
    });
    return row;
  }

  // ------------------------------------------------------------- «عائلتي»: what needs you, then the choices
  function home() {
    var list = $("attn"), items = attention();
    list.textContent = "";
    items.forEach(function (it) {
      var b = button(null, "attn-item tone-" + it.tone, function () { it.go === "re" ? openReenrol() : act(it); });
      var ic = el("span", null, "ic");
      ic.appendChild(icon(it.ic));
      b.appendChild(ic);
      var t = el("span", null, "tx"), head = el("b", it.t);
      if (it.tag) { head.appendChild(el("span", it.tag, "tag")); }
      t.appendChild(head);
      t.appendChild(el("small", it.s));
      b.appendChild(t);
      var g = el("span", null, "go");
      g.appendChild(icon("go"));
      b.appendChild(g);
      list.appendChild(b);
    });
    if (!items.length) { list.appendChild(el("p", "لا شيء يحتاج انتباهك الآن.", "calm")); }
    $("attn-n").textContent = items.length ? String(items.length) : "";
    $("attn-n").hidden = !items.length;
    var grid = $("grid"), kids = shown();
    grid.textContent = "";
    var any = function (f) { return kids.some(f); };
    var pending = 0, soon = null;
    kids.forEach(function (k) {
      pending += (k.hw || []).filter(function (h) { return daysTo(h[3]) >= 0 && !hwDone(h); }).length;
      (k.ex || []).forEach(function (x) {
        (x.rows || []).forEach(function (r) { var n = daysTo(r[0]); if (n >= 0 && (soon === null || n < soon)) { soon = n; } });
      });
    });
    [["results", "results", "النتائج", any(function (k) { return isNew("res" + k.n); }) ? "جديد" : "", "green", open_(4)],
     ["book", "today", "الواجبات", pending ? String(pending) : "", "red", any(function (k) { return (k.hw || []).length; })],
     ["clock", "today", "جدول اليوم", "", "", any(function (k) { return k.tt; })],
     ["cal", "att", "الحضور", "", "", any(function (k) { return k.days || k.att; })],
     ["money", "fees", "الرسوم", any(function (k) { return k.fee && Number(k.fee.due) > 0; }) ? "مستحق" : "", "red"],
     ["paper", "exams", "الاختبارات", soon !== null && soon <= 10 ? inDays(soon) : "", "amber", any(function (k) { return (k.ex || []).length; })],
     ["chat", "msgs", "الرسائل", isNew("msgs") ? "جديد" : "", "green"],
     ["bus", "today", "الباص", "", "", any(function (k) { return k.bus; })],
     ["form", "re", "العام القادم", "", "", reAsked]
    ].forEach(function (t) {
      if (t.length > 5 && !t[5]) { return; }
      var b = button(null, "tile-b", function () { t[1] === "re" ? openReenrol() : go(t[1]); });
      var ic = el("span", null, "ic ic-" + t[0]);
      ic.appendChild(icon(t[0]));
      b.appendChild(ic);
      b.appendChild(el("span", t[2]));
      if (t[3]) { b.appendChild(el("i", t[3], "badge " + t[4])); }
      grid.appendChild(b);
    });
  }
  function openReenrol() {
    if (!reAsked) { return; }
    $("re-card").hidden = false;
    $("re-card").scrollIntoView({ block: "start" });
  }
  function act(it) {
    go(it.go);
    if (it.then) { it.then(); }
  }
  function attention() {
    var b = opened.body, out = [], kids = shown(), msgs = b.msgs || [];
    if (msgs.length && isNew("msgs")) {
      out.push({ tone: "red", ic: "chat", t: "رسالة جديدة من المدرسة", tag: "جديد", s: short(msgs[msgs.length - 1].t, 70), go: "msgs" });
    }
    kids.forEach(function (k) {
      var who = nick(k);
      if (k.fee && Number(k.fee.due) > 0) {
        out.push({ tone: "red", ic: "money", t: "مستحق الآن: " + money(k.fee.due, k.fee.cur), s: who + " — اضغط لترى الأقساط وطريقة الدفع", go: "fees" });
      }
      var gone = lastAbsence(k, 7);
      if (gone) {
        out.push({ tone: "red", ic: "warn", t: "غياب " + nice(gone, true) + " بلا عذر", s: who + " — إن كان له عذر فأرسله إلى المدرسة", go: "att" });
      }
      (k.ex || []).forEach(function (x) {
        var next = (x.rows || []).filter(function (r) { return daysTo(r[0]) >= 0; })[0];
        if (next && daysTo(next[0]) <= 7) {
          out.push({ tone: "amber", ic: "paper", t: "اختبار " + next[3] + " " + inDays(daysTo(next[0])),
                     s: who + " · " + nice(next[0], true) + "، " + next[1] + (x.seat ? " · رقم الجلوس " + x.seat.n : ""), go: "exams" });
        }
      });
      var tomorrow = (k.hw || []).filter(function (h) { return daysTo(h[3]) === 1 && !hwDone(h); });
      if (tomorrow.length) {
        out.push({ tone: "amber", ic: "book", t: tomorrow.length === 1 ? "واجب للتسليم غدًا" : tomorrow.length + " واجبات للتسليم غدًا",
                   s: who + " — " + tomorrow.map(function (h) { return h[0]; }).join("، "), go: "today", then: function () { cur.hw = "1"; render(); } });
      }
      if (k.fee && k.fee.next && Number(k.fee.due) <= 0 && daysTo(k.fee.next.d) <= 10) {
        out.push({ tone: "amber", ic: "money", t: "القسط القادم " + inDays(daysTo(k.fee.next.d)), s: who + " — " + money(k.fee.next.a, k.fee.cur) + " قبل " + nice(k.fee.next.d, true), go: "fees" });
      }
      if (isNew("res" + k.n)) {
        var p = periods(k), last = p[p.length - 1], sum = last ? totals(last) : null;
        out.push({ tone: "green", ic: "results", t: "نُشرت نتائج جديدة", tag: "جديد",
                   s: who + (sum ? ": " + last.label + " — " + sum.sum + " من " + sum.max : ""), go: "results" });
      }
    });
    if (b.re_on && canSend() && b.kids.some(function (k) { return !k.re; })) {
      out.push({ tone: "navy", ic: "form", t: "التسجيل للعام القادم", s: "أخبر المدرسة هل سيستمر أبناؤك في العام " + b.re_on.y, go: "re" });
    }
    return out;
  }

  // ------------------------------------------------------------- «اليوم»: the day's lessons, then the homework
  function weekDays(k) {  // [[python weekday, date]] of this school week (the next one after its last day)
    var t = new Date(), js = t.getDay(), start = new Date(t.getFullYear(), t.getMonth(), t.getDate() - ((js + 1) % 7));
    var days = k.tt.days.map(function (d) { return [d[0], d[1], (d[0] + 2) % 7]; });  // offset from Saturday
    var last = Math.max.apply(null, days.map(function (d) { return d[2]; }));
    if ((js + 1) % 7 > last) { start.setDate(start.getDate() + 7); }
    return days.map(function (d) { var x = new Date(start); x.setDate(start.getDate() + d[2]); return [d[0], d[1], isoOf(x)]; });
  }
  function todayView() {
    var box = $("today-box");
    box.textContent = "";
    shown().forEach(function (k) {
      var wrap = block(k, box);
      if (k.tt) {
        var week = weekDays(k), chosen = week.filter(function (d) { return d[2] === cur.day; })[0] ||
          week.filter(function (d) { return d[2] === today(); })[0] || week.filter(function (d) { return d[2] > today(); })[0] || week[0];
        var strip = el("div", null, "days");
        week.forEach(function (d) {
          var b = button(null, d === chosen ? "on" : "", function () { cur.day = d[2]; render(); });
          b.setAttribute("aria-pressed", d === chosen ? "true" : "false");
          b.appendChild(el("small", d[1]));
          b.appendChild(el("b", String(dayOf(d[2]).getDate())));
          strip.appendChild(b);
        });
        wrap.appendChild(strip);
        var card = el("div", null, "card lessons"), ps = k.tt.periods, isToday = chosen[2] === today(), now = nowMinutes();
        ps.forEach(function (p, i) {
          var subject = k.tt.cells[chosen[0] + "-" + p[0]] || "";
          var live = isToday && p[2] && now >= minutes(p[1]) && now < minutes(p[2]);
          var past = isToday && p[2] && now >= minutes(p[2]);
          var row = el("div", null, "lesson" + (live ? " now" : "") + (past ? " past" : ""));
          row.appendChild(el("span", String(p[0]), "no"));
          row.appendChild(el("span", p[1], "at ltr"));
          row.appendChild(el("span", subject || "—", "sub"));
          if (live) { row.appendChild(el("span", "الآن", "pill now")); }
          if (subject && (k.hw || []).some(function (h) { return h[0] === subject && h[3] === chosen[2]; })) {
            row.appendChild(el("span", "تسليم واجب", "pill hw"));
          }
          card.appendChild(row);
          var next = ps[i + 1];
          if (next && p[2] && minutes(next[1]) - minutes(p[2]) >= 10) {
            card.appendChild(el("div", "استراحة " + ltr(p[2] + " – " + next[1]), "break"));
          }
        });
        wrap.appendChild(card);
      } else {
        wrap.appendChild(el("p", "لم يُنشر الجدول الأسبوعي بعد.", "muted small"));
      }
      homework(k, wrap);
      if (k.bus) {
        var bus = el("div", null, "card"), dl = el("dl", null, "facts");
        bus.appendChild(el("h3", "الباص"));
        [["الخط", k.bus.r], ["المحطة", k.bus.s], ["المرور صباحًا", k.bus.m], ["مغادرة المدرسة", k.bus.b]]
          .forEach(function (r) { if (r[1]) { dl.appendChild(el("dt", r[0])); dl.appendChild(el("dd", r[1])); } });
        bus.appendChild(dl);
        wrap.appendChild(bus);
      }
    });
  }
  function homework(k, wrap) {
    var all = k.hw || [];
    var head = el("h3", "الواجبات", "sec-h");
    var open_ = all.filter(function (h) { return daysTo(h[3]) >= 0 && !hwDone(h); }).length;
    if (open_) { head.appendChild(el("span", String(open_), "count")); }
    wrap.appendChild(head);
    if (!all.length) { wrap.appendChild(el("p", "لا واجبات منشورة الآن.", "muted small")); return; }
    var groups = { "1": function (h) { return daysTo(h[3]) === 1; }, w: function (h) { var n = daysTo(h[3]); return n >= 0 && n <= 7; },
                   old: function (h) { return daysTo(h[3]) < 0; } };
    var pick = cur.hw || (all.some(groups["1"]) ? "1" : "w");
    wrap.appendChild(tabs([["1", "للغد"], ["w", "هذا الأسبوع"], ["old", "المنتهية"]], pick, function (key) { cur.hw = key; render(); }));
    var list = el("div", null, "card hw-list"), rows = all.filter(groups[pick]);
    rows.forEach(function (h) {
      var lab = el("label", null, "hw" + (hwDone(h) ? " done" : "")), box = el("input");
      box.type = "checkbox";
      box.checked = hwDone(h);
      box.setAttribute("aria-label", "أُنجز: " + h[1]);
      box.addEventListener("change", function () {
        var id = hwId(h);
        keep(function (m) {
          var ids = (m.hw || []).filter(function (x) { return x !== id; });
          if (box.checked) { ids.push(id); }
          m.hw = ids.slice(-300);
        });
        render();
      });
      lab.appendChild(box);
      var t = el("span", null, "tx");
      t.appendChild(el("span", h[0], "tag"));
      t.appendChild(el("b", h[1]));
      if (h[2]) { t.appendChild(el("span", h[2], "small pre")); }
      var n = daysTo(h[3]);
      t.appendChild(el("small", n < 0 ? "كان التسليم " + nice(h[3], true) : "للتسليم " + (n <= 2 ? inDays(n) : nice(h[3], true)), "muted"));
      lab.appendChild(t);
      list.appendChild(lab);
    });
    if (!rows.length) { list.appendChild(el("p", "لا شيء هنا.", "muted small")); }
    wrap.appendChild(list);
  }

  // ------------------------------------------------------------- «النتائج»: the months and the terms, as bars
  function periods(k) {  // oldest first: every published month, then every term
    var out = [], months = {};
    (k.mon || []).forEach(function (r) {  // [subject, "YYYY-MM", value, max, absent]
      (months[r[1]] = months[r[1]] || []).push([r[0], r[4] ? null : r[2], r[3]]);
    });
    Object.keys(months).sort().forEach(function (ym) { out.push({ key: "m" + ym, kind: "m", label: "شهر " + monthName(ym), short: MONTHS[dayOf(ym + "-01").getMonth()], rows: months[ym] }); });
    (k.res || []).forEach(function (t, i) { out.push({ key: "t" + i, kind: "t", label: t.t, short: t.t, rows: t.rows.map(function (r) { return [r[0], r[1], r[2]]; }) }); });
    return out;
  }
  function totals(p) {
    var sum = 0, max = 0;
    p.rows.forEach(function (r) { if (r[1] !== null) { sum += Number(r[1]); max += Number(r[2]); } });
    return { sum: Math.round(sum * 100) / 100, max: max, share: max ? sum / max : 0 };
  }
  function resultsView() {
    var box = $("kids");
    box.textContent = "";
    shown().forEach(function (k) {
      var wrap = block(k, box);
      wrap.classList.add("kid");
      if (k.held) { wrap.appendChild(el("p", "النتائج محجوبة الآن؛ راجع المدرسة.", "notice")); return; }
      var list = periods(k);
      if (!list.length) { wrap.appendChild(el("p", "لا نتائج منشورة بعد.", "muted small")); return; }
      var key = cur.res[k.n] || list[list.length - 1].key, i = list.map(function (p) { return p.key; }).indexOf(key);
      if (i < 0) { i = list.length - 1; }
      var p = list[i], before = list.slice(0, i).filter(function (q) { return q.kind === p.kind; }).pop(), sum = totals(p);
      var card = el("div", null, "card sum");
      card.appendChild(ring(sum.share, "المعدل"));
      var t = el("div", null, "sum-t");
      t.appendChild(el("b", sum.sum + " من " + sum.max, "big"));
      t.appendChild(el("span", p.label, "muted"));
      if (before) {
        var diff = Math.round((sum.share - totals(before).share) * 100), word = p.kind === "m" ? "الشهر الماضي" : before.label;
        t.appendChild(el("span", diff > 0 ? "أعلى من " + word + " بـ " + diff + "%" : diff < 0 ? "أقل من " + word + " بـ " + (-diff) + "%" : "مثل " + word,
                         "move " + (diff > 0 ? "up" : diff < 0 ? "down" : "same")));
      }
      var ranked = p.rows.filter(function (r) { return r[1] !== null; }).sort(function (a, b) { return b[1] / b[2] - a[1] / a[2]; });
      if (ranked.length > 1) {
        var low = ranked[ranked.length - 1], line = el("p", null, "small");
        line.appendChild(document.createTextNode("أقوى مادة: "));
        line.appendChild(el("b", ranked[0][0]));
        if (low[1] / low[2] < 0.65) {
          line.appendChild(document.createTextNode(" · تحتاج متابعة: "));
          line.appendChild(el("b", low[0], "bad"));
        }
        t.appendChild(line);
      }
      card.appendChild(t);
      wrap.appendChild(card);
      wrap.appendChild(tabs(list.map(function (q) { return [q.key, q.short]; }), p.key, function (key2) { cur.res[k.n] = key2; render(); }));
      if (p.kind === "m") { wrap.appendChild(el("p", "الدرجات الشهرية للمتابعة فقط ولا تدخل في نتيجة الفصل.", "small muted monthly")); }
      var bars = el("div", null, "card bars"), prev = {};
      if (before) { before.rows.forEach(function (r) { prev[r[0]] = r; }); }
      p.rows.slice().sort(function (a, b) { return (b[1] === null ? -1 : b[1] / b[2]) - (a[1] === null ? -1 : a[1] / a[2]); }).forEach(function (r) {
        var row = el("div", null, "subj"), head = el("div", null, "subj-h"), share = r[1] === null ? 0 : r[1] / r[2];
        head.appendChild(el("span", r[0], "nm"));
        var was = prev[r[0]];
        if (was && was[1] !== null && r[1] !== null) {
          var d = Math.round((share - was[1] / was[2]) * 100);
          head.appendChild(el("span", d > 0 ? "+" + d + "%" : d < 0 ? d + "%" : "=", "chg move " + (d > 0 ? "up" : d < 0 ? "down" : "same")));
        }
        var v = el("span", null, "val ltr");
        v.appendChild(el("b", r[1] === null ? "غائب" : String(r[1])));
        v.appendChild(document.createTextNode("/" + r[2]));
        head.appendChild(v);
        row.appendChild(head);
        row.appendChild(bar(share, share >= 0.85 ? "good" : share < 0.5 ? "low" : "mid"));
        bars.appendChild(row);
      });
      wrap.appendChild(bars);
    });
    markSeen(shown().map(function (k) { return "res" + k.n; }));
  }

  // ------------------------------------------------------------- «الحضور»: the year's calendar
  var LEGEND = [["h", "حاضر"], ["a", "غائب"], ["l", "متأخر"], ["e", "غائب بإذن"], ["p", "حضور جزئي"], ["x", "عطلة"], ["f", "لم يأتِ بعد"]];
  function letters(k) {  // [[date, letter]] of the year so far
    var out = [];
    if (!k.days) { return out; }
    var start = dayOf(k.days.s);
    for (var i = 0; i < k.days.c.length; i++) {
      var d = new Date(start);
      d.setDate(start.getDate() + i);
      out.push([isoOf(d), k.days.c.charAt(i)]);
    }
    return out;
  }
  function lastAbsence(k, within) {
    var all = letters(k).filter(function (x) { return x[1] === "a" && daysTo(x[0]) >= -within; });
    return all.length ? all[all.length - 1][0] : "";
  }
  function attView() {
    var box = $("att-box");
    box.textContent = "";
    shown().forEach(function (k) {
      var wrap = block(k, box);
      if (!k.days) {
        if (k.att) {
          var dl = el("dl", null, "facts");
          [["غياب دون إذن", k.att.abs], ["غياب بإذن", k.att.exc], ["حضور جزئي", k.att.part], ["تأخر", k.att.late]]
            .forEach(function (r) { dl.appendChild(el("dt", r[0])); dl.appendChild(el("dd", String(r[1]))); });
          wrap.appendChild(dl);
        } else { wrap.appendChild(el("p", "لا سجل حضور بعد.", "muted small")); }
        return;
      }
      var all = letters(k), terms = k.days.t || [], range = cur.range[k.n] || "y";
      var inRange = function (iso) { if (range === "y") { return true; } var t = terms[+range]; return t && iso >= t[1] && iso <= t[2]; };
      if (terms.length > 1) {
        wrap.appendChild(tabs([["y", "العام كله"]].concat(terms.map(function (t, i) { return [String(i), t[0]]; })), range,
                              function (key) { cur.range[k.n] = key; var t = terms[+key]; if (t) { cur.month[k.n] = t[1].slice(0, 7) > today().slice(0, 7) ? today().slice(0, 7) : (t[2] < today() ? t[2] : today()).slice(0, 7); } render(); }));
      }
      var c = { h: 0, l: 0, p: 0, a: 0, e: 0 };
      all.forEach(function (x) { if (inRange(x[0]) && c[x[1]] !== undefined) { c[x[1]] += 1; } });
      var taken = c.h + c.l + c.p + c.a + c.e, stats = el("div", null, "stats");
      [[taken ? Math.round((c.h + c.l + c.p) * 100 / taken) + "%" : "—", "حضور", "ok"], [String(c.a), "غياب", "bad"],
       [String(c.l), "تأخر", "warn"], [String(c.e), "بإذن", "navy"]].forEach(function (s) {
        var d = el("div", null, "stat " + s[2]);
        d.appendChild(el("b", s[0]));
        d.appendChild(el("small", s[1]));
        stats.appendChild(d);
      });
      wrap.appendChild(stats);
      var ym = cur.month[k.n] || (today() < k.days.s ? k.days.s : today()).slice(0, 7);
      var first = k.days.s.slice(0, 7), lastYm = (all.length ? all[all.length - 1][0] : today()).slice(0, 7);
      var cal = el("div", null, "card cal"), head = el("div", null, "cal-h");
      var shift = function (n) { var d = dayOf(ym + "-01"); d.setMonth(d.getMonth() + n); cur.month[k.n] = isoOf(d).slice(0, 7); render(); };
      var back = button(null, "fam-icon", function () { shift(-1); });
      back.setAttribute("aria-label", "الشهر السابق");
      back.appendChild(icon("prev"));
      back.disabled = ym <= first;
      var fwd = button(null, "fam-icon", function () { shift(1); });
      fwd.setAttribute("aria-label", "الشهر التالي");
      fwd.appendChild(icon("go"));
      fwd.disabled = ym >= lastYm;
      head.appendChild(back);
      head.appendChild(el("b", monthName(ym)));
      head.appendChild(fwd);
      cal.appendChild(head);
      var grid = el("div", null, "cal-g"), map = {}, unrecorded = false;
      all.forEach(function (x) { map[x[0]] = x[1]; });
      SHORT.forEach(function (d) { grid.appendChild(el("span", d, "wd")); });
      var d1 = dayOf(ym + "-01"), lead = (d1.getDay() + 1) % 7;
      for (var i = 0; i < lead; i++) { grid.appendChild(el("span", "", "blank")); }
      for (var d = new Date(d1); d.getMonth() === d1.getMonth(); d.setDate(d.getDate() + 1)) {
        var iso = isoOf(d), l = map[iso], cls = l === undefined ? (iso > today() ? "f" : "x") : l === "-" ? "x" : l === "." ? "u" : l;
        if (cls === "u" && inRange(iso)) { unrecorded = true; }  // a past school day with no record: not «لم يأتِ بعد»
        var cell = el("span", String(d.getDate()), "d d-" + cls + (iso === today() ? " today" : "") + (inRange(iso) ? "" : " out"));
        var word = (LEGEND.filter(function (g) { return g[0] === cls; })[0] || [0, cls === "u" ? "لم يُسجَّل" : ""])[1];
        cell.setAttribute("title", nice(iso, true) + (word ? ": " + word : ""));
        grid.appendChild(cell);
      }
      cal.appendChild(grid);
      var legend = el("div", null, "legend");
      LEGEND.concat(unrecorded ? [["u", "لم يُسجَّل"]] : []).forEach(function (g) {
        var s = el("span", g[1]);
        s.insertBefore(el("i", "", "d-" + g[0]), s.firstChild);
        legend.appendChild(s);
      });
      cal.appendChild(legend);
      var gone = all.filter(function (x) { return x[1] === "a" && inRange(x[0]); }).pop();
      if (gone) {
        var warn = el("div", null, "absent-warn");
        warn.appendChild(icon("warn"));
        warn.appendChild(el("span", "غياب " + nice(gone[0], true) + " بلا عذر"));
        if (opened.body.msg_on && canSend()) {
          warn.appendChild(button("أرسل العذر", "small-b", function () { go("msgs"); choose("absence"); }));
        }
        cal.appendChild(warn);
      }
      wrap.appendChild(cal);
    });
  }

  // ------------------------------------------------------------- «الاختبارات»: the next paper first
  function examsView() {
    var box = $("exams-box");
    box.textContent = "";
    shown().forEach(function (k) {
      var wrap = block(k, box);
      if (!(k.ex || []).length) { wrap.appendChild(el("p", "لا جدول اختبارات منشور الآن.", "muted small")); return; }
      k.ex.forEach(function (x) {
        wrap.appendChild(el("h3", x.p, "sec-h"));
        var next = (x.rows || []).filter(function (r) { return daysTo(r[0]) >= 0; })[0];
        if (next) {
          var card = el("div", null, "card countdown"), n = daysTo(next[0]), num = el("div", null, "num");
          num.appendChild(el("b", String(n)));
          num.appendChild(el("small", n === 0 ? "اليوم" : n === 1 ? "يوم" : n <= 10 ? "أيام" : "يومًا"));
          card.appendChild(num);
          var t = el("div");
          t.appendChild(el("span", "الاختبار القادم", "muted small"));
          t.appendChild(el("b", next[3], "big"));
          t.appendChild(el("span", nice(next[0], true) + "، من " + next[1] + " إلى " + next[2]));
          card.appendChild(t);
          wrap.appendChild(card);
        }
        if (x.seat) { wrap.appendChild(el("p", "اللجنة " + x.seat.c + " — " + x.seat.r + " — رقم الجلوس " + x.seat.n, "notice")); }
        if (x.rows && x.rows.length) {
          wrap.appendChild(table(["اليوم", "من", "إلى", "المادة"], x.rows.map(function (r) {
            return [nice(r[0], true) + (daysTo(r[0]) < 0 ? " (انتهى)" : ""), r[1], r[2], r[3]];
          })));
        }
      });
    });
    markSeen(shown().map(function (k) { return "ex" + k.n; }));
  }

  // ------------------------------------------------------------- «الرسائل»: one conversation with the school
  var FOR = { school: "إدارة المدرسة — لكل العائلات", grade: "إدارة المدرسة — لصف أبنائكم", section: "إدارة المدرسة — لشعبة أبنائكم",
              family: "المدرسة — لعائلتكم" };
  function msgsView() {
    var box = $("msgs"), b = opened.body, items = [], seenBefore = isNew("msgs") ? (mine().seenIds || []) : null;
    box.textContent = "";
    (b.msgs || []).forEach(function (m) { items.push({ d: m.d, kind: "in", m: m }); });
    var arrived = {};
    (b.notes || []).forEach(function (n) { items.push({ d: n[0], kind: "out", n: n }); if (n[3]) { arrived[n[3]] = 1; } });
    var waiting = (mine().sent || []).filter(function (x) { return x && !arrived[x.r]; });
    if (waiting.length !== (mine().sent || []).length) { keep(function (m) { m.sent = waiting; }); }
    waiting.forEach(function (x) { items.push({ d: x.d, kind: "out", n: [x.d, x.k, "أُرسلت، ولم تصل إلى المدرسة بعد", x.r] }); });
    items.sort(function (x, y) { return x.d < y.d ? -1 : x.d > y.d ? 1 : (x.kind === "out" ? -1 : 1); });
    var lastDay = "", marked = false;
    items.forEach(function (it) {
      if (it.d !== lastDay) { box.appendChild(el("div", nice(it.d, true), "chat-day")); lastDay = it.d; }
      if (it.kind === "out") {
        var o = el("div", null, "bubble out");
        o.appendChild(el("span", it.n[1], "pill"));
        o.appendChild(el("p", "رسالتكم إلى المدرسة"));
        o.appendChild(el("small", it.n[2]));
        if (it.n[3]) { o.appendChild(el("small", "رقم المرجع " + ltr(it.n[3]), "muted")); }
        box.appendChild(o);
        return;
      }
      var m = it.m;
      if (seenBefore && !marked && seenBefore.indexOf(m.id) < 0) { box.appendChild(el("div", "رسالة جديدة", "chat-new")); marked = true; }
      var p = el("div", null, "bubble in msg");
      p.appendChild(el("span", FOR[m.a] || "المدرسة", "from"));
      if (m.re) { p.appendChild(el("span", "ردًّا على رسالتكم (" + m.re[0] + "، " + m.re[1] + ")", "small muted")); }
      p.appendChild(el("p", m.t, "pre"));
      p.appendChild(el("small", nice(m.d, true) + (m.x ? " · تبقى حتى " + nice(m.x) : ""), "muted ltr-date"));
      if (b.msg_on && canSend() && m.id) {  // «رد»: the school sees which of its messages this answers (D-088)
        p.appendChild(button("رد", "secondary reply", function () { reply(m); }));
      }
      box.appendChild(p);
    });
    if (!items.length) { box.appendChild(el("p", "لا رسائل بعد. اختر ما تريد أدناه لتكتب إلى المدرسة.", "muted small calm")); }
    markSeen(["msgs"]);
    keep(function (mm) { mm.seenIds = (b.msgs || []).map(function (m) { return m.id; }); });
  }

  // ------------------------------------------------------------- «الرسوم»: the next instalment, the share paid
  function feesView() {
    var box = $("fees-box"), b = opened.body;
    box.textContent = "";
    shown().forEach(function (k) {
      var wrap = block(k, box), f = k.fee;
      if (!f) { wrap.appendChild(el("p", "لا رسوم مسجلة.", "muted small")); return; }
      if (f.next) {
        var nx = el("div", null, "next-due"), n = daysTo(f.next.d), num = el("div", null, "num");
        num.appendChild(el("b", String(n)));
        num.appendChild(el("small", n === 1 ? "يوم" : n <= 10 ? "أيام" : "يومًا"));
        nx.appendChild(num);
        var t = el("div");
        t.appendChild(el("span", "القسط القادم — " + nick(k)));
        t.appendChild(el("b", money(f.next.a, f.cur), "big"));
        t.appendChild(el("span", "آخر موعد " + nice(f.next.d, true)));
        nx.appendChild(t);
        wrap.appendChild(nx);
      }
      var paid = Number(f.pt || 0), left = Math.max(0, Number(f.bal || 0)), card = el("div", null, "card sum");
      card.appendChild(ring(paid + left > 0 ? paid / (paid + left) : 1, "مدفوع", "money"));
      var s = el("div", null, "sum-t");
      s.appendChild(el("span", "المدفوع هذا العام", "muted"));
      s.appendChild(el("b", money(paid, f.cur), "big"));
      s.appendChild(el("span", "المتبقي: " + money(left, f.cur)));
      var due = el("span", "المستحق الآن: ");
      due.appendChild(el("b", Number(f.due) > 0 ? money(f.due, f.cur) : "لا شيء", Number(f.due) > 0 ? "bad" : "ok"));
      s.appendChild(due);
      card.appendChild(s);
      wrap.appendChild(card);
      var list = el("div", null, "card plan");
      (f.paid || []).forEach(function (r) {  // [date, receipt, amount]
        list.appendChild(planRow("check", "ok", "دفعة مسجلة", "دُفعت " + nice(r[0]) + " · سند رقم " + ltr(r[1]), money(r[2], f.cur)));
      });
      (f.sch || []).forEach(function (r, i) {  // [number, date, amount]
        var n2 = daysTo(r[1]);
        list.appendChild(planRow(i === 0 ? "clock" : "cal", i === 0 ? "navy" : "muted", "القسط " + (NTH[r[0]] || "رقم " + r[0]),
                                 "قبل " + nice(r[1]) + (i === 0 ? " — " + inDays(n2) : ""), money(r[2], f.cur)));
      });
      if (list.childNodes.length) { wrap.appendChild(list); }
    });
    var actions = el("div", null, "fee-actions");
    actions.appendChild(button("كيف أدفع؟", "", function () { choose("pay"); }));
    if (b.kids.length > 1 && cur.kid >= 0) { actions.appendChild(button("كل الأبناء", "secondary", function () { cur.kid = -1; render(); })); }
    box.appendChild(actions);
    markSeen(shown().map(function (k) { return "fee" + k.n; }));
  }
  function planRow(ic, tone, title, sub, amount) {
    var row = el("div", null, "plan-row"), i = el("span", null, "ic " + tone), t = el("span", null, "tx");
    i.appendChild(icon(ic));
    row.appendChild(i);
    t.appendChild(el("b", title));
    t.appendChild(el("small", sub));
    row.appendChild(t);
    row.appendChild(el("span", amount, "amt ltr"));
    return row;
  }
  // ------------------------------------------------------------- what the family needs (D-088)
  function readWays() {
    Array.from(document.querySelectorAll("#ways-data li")).forEach(function (li) {
      ways[li.dataset.code] = { wa: li.dataset.wa || "", tel: li.dataset.tel || "", shown: li.dataset.shown || "",
                                title: li.dataset.title || "", reply: li.dataset.reply || "", hours: li.dataset.hours || "" };
    });
  }
  function choose(code) {
    need = code;
    Array.from(document.querySelectorAll("#need button")).forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.need === code ? "true" : "false");
    });
    var body = opened && opened.body, canSend = body && body.inbox && body.inbox.key && body.inbox.wa;
    var w = ways[code] || {}, call = $("need-call");
    $("write-card").hidden = true;
    $("pay-card").hidden = true;
    call.hidden = true;
    if (!code || !body) { return; }
    if (code === "pay") {
      if (body.pay_on && body.pay && canSend) {
        if (cur.view !== "fees") { cur.view = "fees"; render(); }
        $("pay-card").hidden = false;
        $("pay-card").scrollIntoView({ block: "start" });
        return;
      }
      if (cur.view !== "msgs") { cur.view = "msgs"; render(); }
      callBox("تُدفع الرسوم في مكتب المدرسة. المدرسة لا تطلب أي مال عبر الموقع أو الرسائل.", w);
      return;
    }
    if (cur.view !== "msgs") { cur.view = "msgs"; render(); }
    if (code === "emergency" || !(body.msg_on && canSend)) {
      callBox(code === "emergency" ? "أمر عاجل يخص سلامة طالب: اتصل الآن بالمدرسة، ولا تكتفِ برسالة."
        : w.title + ": " + w.reply + (w.hours ? " (" + w.hours + ")" : "") + ".", w);
      return;
    }
    $("w-title").textContent = "رسالة: " + w.title;
    $("w-when").textContent = "تصل رسالتك إلى المسؤول عنها في المدرسة حسب ما تختاره أدناه، و" + w.reply +
      "، ويظهر الرد في هذه الصفحة بعد تحديثها اليومي.";
    fillSubs(code);
    $("write-card").hidden = false;
    $("write-card").scrollIntoView({ block: "start" });
  }
  function callBox(text, w) {
    $("need-call-text").textContent = text;
    $("need-tel").hidden = !w.tel;
    $("need-wa").hidden = !w.wa;
    if (w.tel) { $("need-tel").href = "tel:+" + w.tel; $("need-tel").textContent = "اتصال: " + w.shown; }
    if (w.wa) { $("need-wa").href = "https://wa.me/" + w.wa; }
    $("need-call").hidden = !(w.tel || w.wa || text);
  }
  function reply(m) {
    replyTo = { id: m.id, d: m.d };
    choose("info");
    $("w-re-text").textContent = "ردًّا على رسالة المدرسة بتاريخ " + ltr(m.d) + ": «" + (m.t.length > 50 ? m.t.slice(0, 50) + "…" : m.t) + "»";
    $("w-re").hidden = false;
  }
  function noReply() { replyTo = null; $("w-re").hidden = true; $("w-re-text").textContent = ""; }
  // what the family picks under each need: the school's system sends it to the person in charge (next update)
  var SUBS = {
    absence: [["absent", "غياب"], ["late", "تأخر"], ["early", "انصراف مبكر"]],
    info: [["subject", "سؤال عن مادة"], ["behaviour", "سلوك أو متابعة"], ["general", "سؤال عام"]],
    requests: [["certificate", "شهادة أو وثيقة"], ["move", "نقل طالب"], ["complaint", "شكوى"], ["meeting", "مقابلة المدير"]]
  };
  var TOPIC = { absent: "absence", late: "absence", early: "absence", subject: "study", behaviour: "study", general: "general",
                certificate: "request", move: "request", complaint: "request", meeting: "request" };
  var ABSENT_WORDS = /(غائب|غياب|يغيب|سيغيب|تغيب|ستغيب|متأخر|تأخر|يتأخر)/;
  function topicOf(code) {
    var sub = $("w-topic").value;
    return TOPIC[sub] || (code === "absence" ? "absence" : code === "requests" ? "request" : "general");
  }
  function fillSubs(code) {
    var sel = $("w-topic"), list = SUBS[code] || [];
    sel.textContent = "";
    list.forEach(function (it) { sel.appendChild(el("option", it[1])).value = it[0]; });
    $("w-topic-box").hidden = !list.length;
    subChanged();
  }
  function kidOf() {
    var n = Number($("w-kid").value || 0), kids = (opened && opened.body.kids) || [];
    return n ? kids[n - 1] : null;
  }
  function subChanged() {
    var sub = $("w-topic").value, kid = kidOf(), list = (kid && kid.subj) || [], sel = $("w-subj");
    var wantsSubject = sub === "subject" || sub === "complaint";
    sel.textContent = "";
    if (sub === "complaint") { sel.appendChild(el("option", "لا تخص مادة")).value = ""; }
    list.forEach(function (it) { sel.appendChild(el("option", it[1])).value = String(it[0]); });
    $("w-subj-box").hidden = !(wantsSubject && list.length);
    $("w-about-box").hidden = sub !== "complaint";
    if (sub !== "complaint") { $("w-about").value = ""; }
    hint();
  }
  function hint() {  // a message about an absence written under another need: offer to move it (next update)
    var show = need && need !== "absence" && ways.absence && ABSENT_WORDS.test($("w-text").value);
    $("w-hint").hidden = !show;
    if (show) {
      $("w-hint-text").textContent = "يبدو أن رسالتك عن غياب أو تأخر. انقلها إلى «" + ways.absence.title +
        "» لتصل إلى رائد فصل ابنك مباشرة؟";
    }
  }
  function moveToAbsence() {
    var text = $("w-text").value;
    choose("absence");
    $("w-text").value = text;
    $("w-hint").hidden = true;
  }
  function refOf(id) { return "M-" + String(id).slice(0, 6).toUpperCase(); }  // the same as the school's FamilyNote.ref
  var sealedNow = null;  // the message just sealed: kept as «أُرسلت» once it is sent or copied
  function markSent() {
    if (!sealedNow || !opened) { return; }
    var it = sealedNow;
    sealedNow = null;
    keep(function (m) {
      var old = Date.now() - 30 * 864e5;
      m.sent = (m.sent || []).filter(function (x) { return x && x.r !== it.r && Date.parse(x.d) > old; }).concat([it]).slice(-20);
    });
  }

  // ------------------------------------------------------------- next year (D-088)
  var ANSWERS = [["stay", "سيستمر في المدرسة"], ["leave", "سينتقل من المدرسة"], ["unsure", "لم نقرر بعد"]];
  function showReenrol(body) {
    var card = $("re-card"), canSend = body.inbox && body.inbox.key && body.inbox.wa;
    card.hidden = !(body.re_on && canSend);
    if (card.hidden) { return; }
    $("re-year").textContent = body.re_on.y;
    var box = $("re-kids");
    box.textContent = "";
    body.kids.forEach(function (k) {
      var f = el("fieldset", null, "choice");
      f.appendChild(el("legend", k.label + (k.grade ? " — " + k.grade : "")));
      if (k.re) { f.appendChild(el("p", "إجابتكم السابقة: " + k.re[1] + " (" + ltr(k.re[2]) + ")", "small muted")); }
      ANSWERS.forEach(function (a) {
        var lab = el("label"), input = el("input");
        input.type = "radio";
        input.name = "re-" + k.n;
        input.value = a[0];
        input.checked = !!(k.re && k.re[0] === a[0]);
        lab.appendChild(input);
        lab.appendChild(document.createTextNode(a[1]));
        f.appendChild(lab);
      });
      var note = el("input");
      note.maxLength = 200;
      note.placeholder = "ملاحظة (اختيارية)";
      note.id = "re-note-" + k.n;
      note.setAttribute("aria-label", "ملاحظة عن " + k.label);
      f.appendChild(note);
      box.appendChild(f);
    });
  }
  function reenrol(ev) {
    ev.preventDefault();
    var body = opened.body, answers = [], words = [];
    body.kids.forEach(function (k) {
      var got = document.querySelector('input[name="re-' + k.n + '"]:checked');
      if (got) {
        answers.push({ c: k.n, v: got.value, m: ($("re-note-" + k.n).value || "").trim().slice(0, 200) });
        words.push(k.label + ": " + ANSWERS.filter(function (a) { return a[0] === got.value; })[0][1]);
      }
    });
    if (!answers.length) { formError("re", "اختر إجابة لابن واحد على الأقل."); return; }
    formError("re", "");
    seal({ v: 1, kind: "reenrol", id: randomId(), t: Date.now(), y: body.re_on.y, a: answers }).then(function (token) {
      out("re", token, "ما جهّزته: " + words.join(" — "));
    });
  }
  // ------------------------------------------------------------- a new child (next update)
  function ageMonths(born, on) {
    var m = (on.getFullYear() - born.getFullYear()) * 12 + on.getMonth() - born.getMonth();
    return on.getDate() < born.getDate() ? m - 1 : m;
  }
  function ageWords(m) { var y = Math.floor(m / 12), r = m % 12; return y + " سنوات" + (r ? " و" + r + " أشهر" : ""); }
  function showNewChild(body) {
    var card = $("nc-card"), info = index && index.reg, canSend = body.inbox && body.inbox.key && body.inbox.wa;
    card.hidden = !(body.reg_on && info && info.grades && info.grades.length && canSend);
    if (card.hidden) { return; }
    $("nc-year").textContent = info.y || "";
    var regs = $("nc-regs");
    regs.textContent = "";
    (body.regs || []).forEach(function (r) {  // [ref, grade, words, day]: what the school did with each request
      var p = el("p", null, "result ok");
      p.appendChild(el("strong", r[0], "ltr"));
      p.appendChild(document.createTextNode(" — " + r[1] + ": " + r[2].replace("{d}", r[3] ? nice(r[3], true) : "")));
      regs.appendChild(p);
    });
    var gr = $("nc-gr");
    gr.textContent = "";
    gr.appendChild(el("option", "—")).value = "";
    info.grades.forEach(function (g) { var o = el("option", g[1]); o.value = g[0]; gr.appendChild(o); });
    var w = $("nc-w");
    w.textContent = "";
    w.appendChild(el("option", "لا أحدد الآن")).value = "";
    (info.days || []).forEach(function (d) { var o = el("option", nice(d, true)); o.value = d; w.appendChild(o); });
    $("nc-form").hidden = true;
    $("nc-open").hidden = false;
  }
  function newChildGrade() {
    var info = index.reg, id = $("nc-gr").value, box = $("nc-info"), warn = $("nc-age");
    var g = info.grades.filter(function (x) { return String(x[0]) === id; })[0];
    box.textContent = "";
    warn.hidden = true;
    box.hidden = !g;
    if (!g) { return; }
    if (g[3]) { box.appendChild(el("p", "رسوم " + g[1] + " للعام: " + money(g[3], info.cur))); }
    var kids = opened.body.kids.length;
    if (kids >= 1 && info.sib) {  // the brothers' and sisters' discount, as the school's fee rules give it
      box.appendChild(el("p", "خصم الإخوة: الابن الثاني " + info.sib[0] + "٪، والثالث فأكثر " + info.sib[1] +
        "٪ (يُطبَّق على الأقل رسومًا). مع هذا الطفل يصبح أبناؤك في المدرسة " + (kids + 1) + "."));
    }
    if (info.docs && info.docs.length) {
      box.appendChild(el("h3", "الوثائق التي تُحضرها عند زيارة المدرسة"));
      var ul = el("ul", null, "docs");
      info.docs.forEach(function (d) { ul.appendChild(el("li", d)); });
      box.appendChild(ul);
    }
    if (g[2] && $("nc-b").value && info.start) {
      var age = ageMonths(dayOf($("nc-b").value), dayOf(info.start));
      if (age < g[2]) {
        warn.textContent = "سيكون عمر الطفل في أول يوم من العام " + ageWords(Math.max(age, 0)) + "، وأصغر عمر يقبله " +
          g[1] + " هو " + ageWords(g[2]) + ". يمكنك المتابعة، والقرار للمدرسة.";
        warn.hidden = false;
      }
    }
  }
  function newChild(ev) {
    ev.preventDefault();
    var n = { f: $("nc-f").value.trim(), g: $("nc-g").value, b: $("nc-b").value, gr: $("nc-gr").value,
              ps: $("nc-ps").value.trim(), nt: $("nc-nt").value.trim().slice(0, 150) };
    var miss = [["f", "اسم الطفل"], ["g", "الجنس"], ["b", "تاريخ الميلاد"], ["gr", "الصف"]]
      .filter(function (x) { return !n[x[0]]; }).map(function (x) { return x[1]; });
    if (miss.length) { formError("nc", "أكمل: " + miss.join("، ")); return; }
    if (n.b > today()) { formError("nc", "تاريخ الميلاد بعد اليوم: صحّحه"); return; }
    formError("nc", "");
    var id = randomId(), msg = { v: 1, kind: "reg", id: id, t: Date.now(), n: n };
    if ($("nc-w").value) { msg.w = $("nc-w").value; }
    seal(msg).then(function (token) {
      $("nc-ref").textContent = "R-" + id.slice(0, 6).toUpperCase();
      out("nc", token, "ما جهّزته: تسجيل " + n.f + " في " + $("nc-gr").selectedOptions[0].textContent);
    });
  }
  function status(kind, text) {
    var s = $("status");
    s.className = "result " + kind;
    s.textContent = text;
    s.hidden = !text;
  }
  function formError(prefix, text) {  // the word stays beside the button the family just pressed (C37)
    var e = $(prefix + "-err");
    e.textContent = text || "";
    e.hidden = !text;
    if (text) { e.scrollIntoView({ block: "nearest" }); }
  }
  function latin(text) {  // Arabic and Persian digits as 0-9; the separators of an Arabic keyboard dropped
    return Array.from(text).map(function (c) { var i = DIGITS.indexOf(c); return i < 0 ? c : String(i % 10); })
      .join("").replace(/\u066B/g, ".").replace(/[,\s\u060C\u066C]/g, "");
  }
  function today() {  // the phone's own day (toISOString would give the day in Greenwich before 3 in the morning)
    var d = new Date();
    return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
  }
  function out(prefix, token, summary) {
    var box = opened.body.inbox, code = prefix === "w" ? need || "info" : NEED_OF[prefix];
    var to = (ways[code] && ways[code].wa) || (ways.info && ways.info.wa) || box.wa;  // the need's own number
    $(prefix + "-sum").textContent = summary || "";  // what the family prepared, in words: it stays on this phone
    $(prefix + "-token").value = token;
    $(prefix + "-wa").href = "https://wa.me/" + to + "?text=" + encodeURIComponent(HEAD[prefix] + "\n" + token);
    $(prefix + "-out").hidden = false;
  }

  // ------------------------------------------------------------- actions
  function run(ev) {
    if (ev) { ev.preventDefault(); }
    var typed = $("code").value, hash = typed.indexOf("#");
    var code = canonical(hash >= 0 ? typed.slice(hash + 1) : typed);  // the whole link pasted from WhatsApp
    if (code.length !== 20) { status("bad", "رمز العائلة من عشرين حرفًا ورقمًا، كما في ورقة المدرسة."); return; }
    $("code").value = pretty(code);
    if (!window.crypto || !crypto.subtle) { status("bad", "هذا المتصفح لا يدعم فتح الصفحة؛ جرّب متصفحًا أحدث."); return; }
    status("", "جارٍ الفتح…");
    open(code).then(function (found) {
      if (!found) {
        opened = null;
        $("family").hidden = true;
        status("bad", "لم نجد عائلة بهذا الرمز. تأكد من كتابته كما في الورقة؛ وإن كانت الورقة جديدة فقد تظهر بعد التحديث اليومي للموقع. الورقة القديمة تتوقف عند طباعة ورقة جديدة.");
        return;
      }
      opened = found;
      $("code").value = "";
      status("", "");
      showFamily(found.body);
    }, function () { status("bad", "تعذّر الاتصال بالموقع؛ حاول بعد قليل."); });
  }
  function write(ev) {
    ev.preventDefault();
    var text = $("w-text").value.trim();
    if (!text) { formError("w", "اكتب الرسالة أولًا."); return; }
    formError("w", "");
    var about = $("w-kid").selectedOptions[0], code = need || "info", w = ways[code] || {};
    var sub = $("w-topic").value, subOpt = $("w-topic").selectedOptions[0];
    var subjOpt = $("w-subj-box").hidden ? null : $("w-subj").selectedOptions[0];
    if (sub === "subject" && !(subjOpt && subjOpt.value)) {
      formError("w", kidOf() ? "اختر المادة." : "اختر الابن أولًا، ثم المادة.");
      return;
    }
    var topicName = (subOpt ? subOpt.textContent : w.title) + (subjOpt && subjOpt.value ? " (" + subjOpt.textContent + ")" : "");
    var summary = "ما جهّزته: " + (topicName || "") + (about ? " — " + about.textContent : "") +
      (replyTo ? " — ردًّا على رسالة " + ltr(replyTo.d) : "") + " — «" + (text.length > 60 ? text.slice(0, 60) + "…" : text) + "»";
    var inner = { v: 1, kind: "msg", id: randomId(), t: Date.now(), c: Number($("w-kid").value), k: topicOf(code),
                  m: text.slice(0, 600) };
    if (sub) { inner.s = sub; }
    if (subjOpt && subjOpt.value) { inner.j = Number(subjOpt.value); }
    if (sub === "complaint" && $("w-about").value) { inner.o = $("w-about").value; }
    if (replyTo) { inner.r = replyTo.id; }
    seal(inner).then(function (token) {
      $("w-text").value = "";
      $("w-hint").hidden = true;
      noReply();
      // the reference only: the message itself is never kept on the phone
      sealedNow = { r: refOf(inner.id), d: today(), k: subOpt ? subOpt.textContent : (w.title || "") };
      $("w-ref").textContent = sealedNow.r;
      out("w", token, summary);
    });
  }
  function pay(ev) {
    ev.preventDefault();
    var no = latin($("p-no").value), digits = latin($("p-amount").value);
    if (no.length < 4) { formError("p", "اكتب رقم عملية التحويل كما في إشعار البنك."); return; }
    if (!/^\d+(\.\d{1,2})?$/.test(digits) || Number(digits) <= 0) {
      formError("p", "اكتب المبلغ أرقامًا فقط، مثل 115000.");
      return;
    }
    if (!$("p-date").value) { formError("p", "اختر تاريخ التحويل."); return; }
    formError("p", "");
    var summary = "ما جهّزته: تحويل " + money(digits, opened.body.pay.cur) + " — " + $("p-way").value +
      " — رقم العملية " + no + " — بتاريخ " + $("p-date").value;
    seal({ v: 1, kind: "pay", id: randomId(), t: Date.now(), w: $("p-way").value, n: no, a: digits,
           d: $("p-date").value }).then(function (token) {
      $("p-no").value = "";
      $("p-amount").value = "";
      out("p", token, summary);
    });
  }
  function copy(prefix) {
    var t = $(prefix + "-token");
    t.select();
    // a phone may refuse the clipboard (no permission): the text stays selected, and the old way copies it
    if (navigator.clipboard) {
      navigator.clipboard.writeText(t.value).catch(function () { document.execCommand("copy"); });
    } else { document.execCommand("copy"); }
  }
  function closeAll() {
    opened = null;
    $("family").hidden = true;
    document.body.classList.remove("fam-open");
    ["kids", "attn", "grid", "chips", "today-box", "att-box", "exams-box", "msgs", "fees-box"].forEach(function (id) { $(id).textContent = ""; });
    ["w", "p", "re", "nc"].forEach(function (p) { $(p + "-out").hidden = true; $(p + "-token").value = ""; formError(p, ""); });
    noReply();
    choose("");
    $("re-card").hidden = true;
    $("nc-card").hidden = true;
    $("nc-form").reset();
    status("", "");
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("open").addEventListener("submit", run);
    $("write").addEventListener("submit", write);
    $("pay").addEventListener("submit", pay);
    $("w-copy").addEventListener("click", function () { copy("w"); });
    $("p-copy").addEventListener("click", function () { copy("p"); });
    $("re-copy").addEventListener("click", function () { copy("re"); });
    $("re-form").addEventListener("submit", reenrol);
    $("nc-form").addEventListener("submit", newChild);
    $("nc-copy").addEventListener("click", function () { copy("nc"); });
    $("nc-open").addEventListener("click", function () { $("nc-form").hidden = false; $("nc-open").hidden = true; $("nc-f").focus(); });
    $("nc-gr").addEventListener("change", newChildGrade);
    $("nc-b").addEventListener("change", newChildGrade);
    $("w-re-cancel").addEventListener("click", noReply);
    $("w-topic").addEventListener("change", subChanged);
    $("w-kid").addEventListener("change", subChanged);
    $("w-text").addEventListener("input", hint);
    $("w-hint-go").addEventListener("click", moveToAbsence);
    $("w-wa").addEventListener("click", markSent);
    $("w-copy").addEventListener("click", markSent);
    readWays();
    Array.from(document.querySelectorAll("#need button")).forEach(function (b) {
      b.addEventListener("click", function () { if (b.dataset.need !== "info") { noReply(); } choose(b.dataset.need); });
    });
    $("close").addEventListener("click", closeAll);
    $("back").addEventListener("click", function () { go("home"); });
    $("forget").addEventListener("click", forget);
    Array.from(document.querySelectorAll("#bar button")).forEach(function (b) {
      b.addEventListener("click", function () { if (opened) { go(b.dataset.go); } });
    });
    fromLink();
    window.addEventListener("hashchange", fromLink);  // a second link opened in the same tab
  });
  function fromLink() {
    var code;
    try { code = canonical(decodeURIComponent(location.hash.slice(1))); } catch (e) { code = ""; }  // a broken link
    if (location.hash) { history.replaceState(null, "", location.pathname); }  // the code is not left in the address
    if (code) { $("code").value = code; run(); }
  }
})();
