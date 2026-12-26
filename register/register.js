/* The pre-registration page (D-080, next update): three short steps on the family's own phone. What they type is
   kept on this phone only (to finish later; wiped after 30 days or with «امسح»). «جهّز الطلب» seals it for the
   school's key (ECDH P-256, HKDF-SHA256, AES-GCM), so the square code and the WhatsApp message read as nothing to
   whoever sees them; only the school server opens it. Inside goes a random secret this phone keeps: the school's
   answer is published under a line only that secret finds and opens («متابعة طلبك»). Nothing is sent by the page. */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var enc = new TextEncoder(), dec = new TextDecoder();
  var FIELDS = ["f", "fa", "gf", "fm", "g", "b", "gr", "ps", "gn", "gp", "sb", "nt"];
  var LABELS = { f: "الاسم الأول", fa: "اسم الأب", gf: "اسم الجد", fm: "اللقب", g: "الجنس", b: "تاريخ الميلاد",
                 gr: "الصف المطلوب", ps: "المدرسة السابقة", gn: "اسم ولي الأمر", gp: "رقم الجوال", sb: "إخوة في المدرسة",
                 nt: "ملاحظات" };
  var STEP_NEEDS = { 1: ["f", "fa", "fm", "g", "b", "gr"], 2: ["gn", "gp"] };
  var DAYS = ["الأحد", "الاثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت"];
  var MONTHS = ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"];
  var DRAFT = "cps.reg.draft", SENT = "cps.reg.sent", DRAFT_DAYS = 30, SENT_DAYS = 180, DAY_MS = 864e5;

  function store(key, value) {
    try { if (value === null) { localStorage.removeItem(key); } else { localStorage.setItem(key, JSON.stringify(value)); } }
    catch (e) { /* private mode: nothing kept, the page still works */ }
  }
  function load(key) { try { return JSON.parse(localStorage.getItem(key) || "null"); } catch (e) { return null; } }
  function dayOf(iso) { var p = String(iso).split("-"); return new Date(+p[0], +p[1] - 1, +(p[2] || 1)); }
  function isoOf(d) { return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); }
  function nice(iso) { var d = dayOf(iso); return DAYS[d.getDay()] + " " + d.getDate() + " " + MONTHS[d.getMonth()]; }
  function hex(buf) { return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(""); }
  function b64(s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); }
  function toB64(bytes) { var s = ""; new Uint8Array(bytes).forEach(function (b) { s += String.fromCharCode(b); }); return btoa(s); }
  function toB64url(bytes) { return toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
  function fromB64url(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) { s += "="; } return b64(s); }
  function hmac(keyBytes, text) {
    return crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
      .then(function (k) { return crypto.subtle.sign("HMAC", k, enc.encode(text)); });
  }

  // ---------------------------------------------------------------- the draft on this phone
  function values() {
    var d = {};
    FIELDS.forEach(function (k) { var v = $(k).value.trim(); if (v) { d[k] = v; } });
    return d;
  }
  function saveDraft() { store(DRAFT, { at: Date.now(), d: values() }); }
  function restoreDraft() {
    var draft = load(DRAFT);
    if (!draft || !draft.d) { return; }
    if (Date.now() - draft.at > DRAFT_DAYS * DAY_MS) { store(DRAFT, null); return; }
    FIELDS.forEach(function (k) { if (draft.d[k]) { $(k).value = draft.d[k]; } });
  }
  function wipe() {
    store(DRAFT, null);
    FIELDS.forEach(function (k) { $(k).value = ""; });
    gradeChanged();
    show(1);
  }

  // ---------------------------------------------------------------- steps
  var step = 1;
  function show(n) {
    step = n;
    [1, 2, 3].forEach(function (i) { $("s" + i).hidden = i !== n; });
    Array.from($("steps").children).forEach(function (li) {
      var s = +li.dataset.s;
      li.classList.toggle("on", s === n);
      li.classList.toggle("done", s < n);
    });
    $("err").hidden = true;
    if (n === 3) { review(); }
    $("steps").scrollIntoView({ block: "nearest" });
  }
  function missing(n) {
    var d = values(), miss = (STEP_NEEDS[n] || []).filter(function (k) { return !d[k]; });
    if (miss.length) { return "أكمل: " + miss.map(function (k) { return LABELS[k]; }).join("، "); }
    if (n === 1 && dayOf(d.b) > new Date()) { return "تاريخ الميلاد بعد اليوم: صحّحه"; }
    if (n === 2 && !/^[0-9+\s٠-٩-]{7,20}$/.test(d.gp)) { return "اكتب رقم الجوال أرقامًا فقط"; }
    return "";
  }
  function go(n) {
    var why = missing(n - 1);
    $("err").textContent = why;
    $("err").hidden = !why;
    if (!why) { show(n); }
  }
  function review() {
    var d = values(), box = $("review");
    box.textContent = "";
    FIELDS.forEach(function (k) {
      if (!d[k]) { return; }
      var v = d[k];
      if (k === "g") { v = v === "m" ? "ذكر" : "أنثى"; }
      if (k === "gr") { v = $("gr").selectedOptions[0].textContent; }
      if (k === "b") { v = d.b; }
      var dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = LABELS[k];
      dd.textContent = v;
      if (k === "b" || k === "gp") { dd.className = "ltr"; }
      box.appendChild(dt);
      box.appendChild(dd);
    });
  }

  // ---------------------------------------------------------------- the grade: age, fees and documents
  function ageMonths(born, on) {
    var m = (on.getFullYear() - born.getFullYear()) * 12 + on.getMonth() - born.getMonth();
    return on.getDate() < born.getDate() ? m - 1 : m;
  }
  function years(m) {
    var y = Math.floor(m / 12), r = m % 12;
    return y + " سنوات" + (r ? " و" + r + " أشهر" : "");
  }
  function gradeChanged() {
    var opt = $("gr").selectedOptions[0], id = $("gr").value, info = $("grade-info");
    if (info) {
      info.hidden = !id;
      Array.from(info.querySelectorAll(".gfee")).forEach(function (el) { el.hidden = el.dataset.g !== id; });
    }
    var warn = $("age-warn"), form = $("reg");
    warn.hidden = true;
    if (!id || !opt.dataset.min || !$("b").value || !form.dataset.start) { return; }
    var age = ageMonths(dayOf($("b").value), dayOf(form.dataset.start)), min = +opt.dataset.min;
    if (age < min) {
      warn.textContent = "سيكون عمر الطالب في أول يوم من العام " + years(Math.max(age, 0)) + "، وأصغر عمر يقبله " +
        opt.textContent.replace(/\s*\(.*\)$/, "") + " هو " + years(min) + ". يمكنك المتابعة، والقرار للمدرسة.";
      warn.hidden = false;
    }
  }

  // ---------------------------------------------------------------- sealing
  function seal(plain) {
    var form = $("reg"), gen = +form.dataset.gen, curve = { name: "ECDH", namedCurve: "P-256" };
    return Promise.all([
      crypto.subtle.importKey("raw", b64(form.dataset.key), curve, false, []),
      crypto.subtle.generateKey(curve, true, ["deriveBits"])
    ]).then(function (keys) {
      return Promise.all([
        crypto.subtle.deriveBits({ name: "ECDH", public: keys[0] }, keys[1].privateKey, 256),
        crypto.subtle.exportKey("raw", keys[1].publicKey)
      ]);
    }).then(function (got) {
      var ephRaw = new Uint8Array(got[1]);
      return crypto.subtle.importKey("raw", got[0], "HKDF", false, ["deriveKey"]).then(function (hk) {
        return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: ephRaw, info: enc.encode("cps-reg-v1") },
                                       hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
      }).then(function (k) {
        var iv = crypto.getRandomValues(new Uint8Array(12));
        return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: enc.encode("CPSREG2:" + gen) }, k,
                                     enc.encode(JSON.stringify(plain))).then(function (ct) {
          var out = new Uint8Array(1 + 65 + 12 + ct.byteLength);
          out[0] = gen;
          out.set(ephRaw, 1);
          out.set(iv, 66);
          out.set(new Uint8Array(ct), 78);
          return "CPSREG2." + toB64url(out);
        });
      });
    });
  }
  function drawCode(code) {
    var box = $("qr"), qr = window.CPSQR.make(code, { ecc: "M" });
    if (qr.version > 22) { qr = window.CPSQR.make(code, { ecc: "L" }); }  // a long request: a lighter code still reads
    box.textContent = "";
    box.appendChild(window.CPSQR.svg(qr, document));
    box.dataset.code = code;
  }
  function make(ev) {
    ev.preventDefault();
    var why = missing(1) || missing(2);
    if (why) { $("err").textContent = why; $("err").hidden = false; return; }
    if (!window.crypto || !crypto.subtle) { $("err").textContent = "هذا المتصفح لا يستطيع قفل الطلب؛ جرّب متصفحًا أحدث."; $("err").hidden = false; return; }
    var id = hex(crypto.getRandomValues(new Uint8Array(16))), secret = crypto.getRandomValues(new Uint8Array(16));
    var plain = { v: 2, id: id, t: Date.now(), s: toB64url(secret), d: values() };
    if ($("w").value) { plain.w = $("w").value; }
    seal(plain).then(function (code) {
      var ref = "R-" + id.slice(0, 6).toUpperCase(), form = $("reg");
      drawCode(code);
      $("ref").textContent = ref;
      $("token").value = code;
      var wa = $("wa");
      if (wa && form.dataset.wa) {
        wa.href = "https://wa.me/" + form.dataset.wa + "?text=" +
          encodeURIComponent("طلب تسجيل مبدئي — رقم المرجع " + ref + "\n" + code);
      }
      var sent = (load(SENT) || []).filter(function (x) { return Date.now() - x.at < SENT_DAYS * DAY_MS; });
      sent.unshift({ r: ref, s: toB64url(secret), c: code, at: Date.now(), g: $("gr").selectedOptions[0].textContent });
      store(SENT, sent.slice(0, 5));
      form.hidden = true;
      $("steps").hidden = true;
      $("out").hidden = false;
      $("out").scrollIntoView();
      track();
    }, function () {
      $("err").textContent = "تعذّر قفل الطلب على هذا الهاتف؛ جرّب متصفحًا آخر.";
      $("err").hidden = false;
    });
  }
  function copy() {
    var t = $("token");
    var done = function () { $("copy").textContent = "نُسخ — الصقه في رسالة واتساب إلى المدرسة"; };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t.value).then(done, function () { t.select(); document.execCommand("copy"); done(); });
    } else { t.select(); document.execCommand("copy"); done(); }
  }

  // ---------------------------------------------------------------- following the request
  function track() {
    var sent = (load(SENT) || []).filter(function (x) { return Date.now() - x.at < SENT_DAYS * DAY_MS; });
    store(SENT, sent.length ? sent : null);
    var card = $("track"), list = $("track-list");
    card.hidden = !sent.length;
    if (!sent.length) { return; }
    fetch("status.json", { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" })
      .then(function (r) { return r.ok ? r.json() : { l: {} }; }, function () { return { l: {} }; })
      .then(function (file) {
        return Promise.all(sent.map(function (x) { return openLine(file.l || {}, x); }));
      }).then(function (found) {
        list.textContent = "";
        found.forEach(function (st, i) { list.appendChild(row(sent[i], st)); });
        var draft = load(DRAFT);
        if (found[0] && draft && draft.at <= sent[0].at) {  // the school has it: what was typed is no longer needed
          store(DRAFT, null);
          FIELDS.forEach(function (k) { $(k).value = ""; });
          gradeChanged();
        }
      });
  }
  function openLine(lines, item) {
    var secret = fromB64url(item.s);
    return Promise.all([hmac(secret, "cps-reg-id"), hmac(secret, "cps-reg-key")]).then(function (keys) {
      var lookup = hex(keys[0]).slice(0, 32), line = lines[lookup];
      if (!line) { return null; }
      var raw = b64(line);
      return crypto.subtle.importKey("raw", keys[1], "AES-GCM", false, ["decrypt"]).then(function (k) {
        return crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: enc.encode(lookup) },
                                     k, raw.slice(12));
      }).then(function (plain) { return JSON.parse(dec.decode(plain)); }, function () { return null; });
    });
  }
  function row(item, st) {
    var li = document.createElement("li"), head = document.createElement("strong"), p = document.createElement("p");
    li.className = st ? "st-" + st.s : "st-wait";
    head.className = "ltr";
    head.textContent = item.r;
    li.appendChild(head);
    li.appendChild(document.createTextNode(" — " + (item.g || "").replace(/\s*\(.*\)$/, "")));
    p.textContent = st ? st.w.replace("{d}", st.d ? nice(st.d) : "")
      : "أُعدّ يوم " + nice(isoOf(new Date(item.at))) +
        ". لم يصل إلى المدرسة بعد، أو لم يُحدَّث الموقع منذ وصوله. أرسله أو اعرضه في المكتب.";
    li.appendChild(p);
    var again = document.createElement("button"), drop = document.createElement("button");
    again.type = drop.type = "button";
    again.className = drop.className = "linkish";
    again.textContent = "اعرض الرمز";
    drop.textContent = "احذفه من هذا الهاتف";
    again.addEventListener("click", function () {
      drawCode(item.c);
      $("ref").textContent = item.r;
      $("token").value = item.c;
      $("reg").hidden = true;
      $("steps").hidden = true;
      $("out").hidden = false;
      $("out").scrollIntoView();
    });
    drop.addEventListener("click", function () {
      store(SENT, (load(SENT) || []).filter(function (x) { return x.r !== item.r; }));
      track();
    });
    var tools = document.createElement("p");
    tools.className = "tools";
    tools.appendChild(again);
    tools.appendChild(document.createTextNode(" · "));
    tools.appendChild(drop);
    li.appendChild(tools);
    return li;
  }

  document.addEventListener("DOMContentLoaded", function () {
    var form = $("reg");
    restoreDraft();
    gradeChanged();
    form.addEventListener("input", function () { saveDraft(); $("err").hidden = true; });
    form.addEventListener("change", saveDraft);
    $("gr").addEventListener("change", gradeChanged);
    $("b").addEventListener("change", gradeChanged);
    $("go2").addEventListener("click", function () { go(2); });
    $("go3").addEventListener("click", function () { go(3); });
    Array.from(document.querySelectorAll("[data-back]")).forEach(function (b) {
      b.addEventListener("click", function () { show(+b.dataset.back); });
    });
    form.addEventListener("submit", make);
    $("wipe").addEventListener("click", wipe);
    $("copy").addEventListener("click", copy);
    $("edit").addEventListener("click", function () {
      $("out").hidden = true;
      form.hidden = false;
      $("steps").hidden = false;
      show(1);
    });
    track();
  });
})();
