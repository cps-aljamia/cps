/* Checks a document's code on the visitor's own device (D-080). The code never leaves the page: it is turned into
   the name of one locked line and its key (PBKDF2-SHA256), the page fetches the small file that holds lines starting
   with the same two letters, and opens the line (AES-GCM). The line says only: the kind, the issue date, whether the
   document stands. No name is asked for or kept. The same steps are in apps/printing/public.py. */
(function () {
  "use strict";
  var enc = new TextEncoder();
  var $ = function (id) { return document.getElementById(id); };
  // a date after Arabic words keeps its order (2026-12-23), as everywhere else on the site
  var ltr = function (s) { return "\u2066" + s + "\u2069"; };
  var DIGITS = "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹";
  var STATES = {
    valid: ["ok", "الرمز صحيح: المدرسة أصدرت وثيقة بهذا الرمز"],
    superseded: ["warn", "صادرة من المدرسة، لكن توجد نسخة أحدث منها"],
    revoked: ["bad", "ملغاة: لم تعد هذه الوثيقة سارية"]
  };
  var index = null;

  function westernDigits(s) {
    return Array.from(s).map(function (c) { var i = DIGITS.indexOf(c); return i < 0 ? c : String(i % 10); }).join("");
  }
  function canonical(code) {  // as verify.normalise(): letters and digits only, upper case
    return Array.from(westernDigits(code || "").toUpperCase()).filter(function (c) { return /[A-Z0-9]/.test(c); }).join("");
  }
  function hex(buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  function b64(s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); }
  function hmac(keyBytes, text) {
    return crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
      .then(function (k) { return crypto.subtle.sign("HMAC", k, enc.encode(text)); });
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
      if (d.format !== "cps-verify" || d.v !== 1) { throw new Error("format"); }
      index = d;
      return d;
    });
  }

  function check(code) {
    return loadIndex().then(function (ix) {
      return crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveBits"]).then(function (base) {
        return crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64(ix.kdf.salt),
                                          iterations: ix.kdf.iterations }, base, 512);
      }).then(function (bits) {
        var master = new Uint8Array(bits), key = master.slice(32);
        return hmac(master.slice(0, 32), "cps-verify-id").then(function (id) {
          var lookup = hex(id).slice(0, 32);
          return fetchJson("data/" + lookup.slice(0, 2) + ".json").then(function (shard) {
            var line = shard[lookup];
            if (!line) { return null; }
            var raw = b64(line);
            return crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]).then(function (k) {
              return crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: enc.encode(lookup) },
                                           k, raw.slice(12));
            }).then(function (plain) {
              var body = JSON.parse(new TextDecoder().decode(plain));
              body.kind = (ix.kinds || {})[body.k] || "";
              return body;
            }, function () { return null; });
          });
        });
      });
    });
  }

  function row(dl, label, value, cls) {
    var dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = value;
    if (cls) { dd.className = cls; }
    dl.appendChild(dt);
    dl.appendChild(dd);
  }
  function show(kind, title, fill) {
    var box = $("result");
    box.textContent = "";
    box.className = "result " + kind;
    var h = document.createElement("h2");
    h.textContent = title;
    box.appendChild(h);
    if (fill) { fill(box); }
    box.hidden = false;
  }
  function showBody(body) {
    var st = STATES[body.s] || ["bad", "حالة غير معروفة"];
    show(st[0], st[1], function (box) {
      var dl = document.createElement("dl");
      if (body.kind) { row(dl, "نوع الوثيقة", body.kind); }
      row(dl, "تاريخ الإصدار", body.d, "ltr");
      if (body.r) { row(dl, "تاريخ الإلغاء", body.r, "ltr"); }
      box.appendChild(dl);
      var match = document.createElement("p");  // a true code copied onto a forged paper must not pass (C37)
      match.textContent = "طابِق نوع الوثيقة وتاريخ إصدارها مع الورقة التي بين يديك. هذه الصفحة لا تعرض الأسماء ولا الدرجات؛ فإن شككت في محتوى الورقة فاطلب من المدرسة أن تطابقه مع نسختها.";
      box.appendChild(match);
      if (body.s === "superseded") {
        var p = document.createElement("p");
        p.textContent = "أصدرت المدرسة نسخة أحدث من هذه الوثيقة؛ اطلب من صاحبها النسخة الأحدث.";
        box.appendChild(p);
      }
    });
  }
  function notFound() {
    show("bad", "لم نجد وثيقة بهذا الرمز", function (box) {
      var p = document.createElement("p");
      p.textContent = "تأكد من كتابة الرمز كما هو مطبوع. إن كانت الوثيقة صادرة في الأيام الأخيرة فقد تظهر بعد التحديث القادم للموقع. وللتأكد تواصل مع المدرسة.";
      box.appendChild(p);
    });
  }

  function run(ev) {
    if (ev) { ev.preventDefault(); }
    var code = canonical($("code").value);
    if (code.length !== 8) { show("bad", "الرمز من ثمانية أحرف وأرقام، مثل AB12-CD34"); return; }
    $("code").value = code.slice(0, 4) + "-" + code.slice(4);
    if (!window.crypto || !crypto.subtle) { show("bad", "هذا المتصفح لا يدعم التحقق؛ جرّب متصفحًا أحدث."); return; }
    $("check").disabled = true;
    show("", "جارٍ التحقق…");
    check(code).then(function (body) {
      if (body) { showBody(body); } else { notFound(); }
    }, function () {
      show("bad", "تعذّر التحقق الآن؛ تأكد من الاتصال بالإنترنت ثم أعد المحاولة.");
    }).then(function () { $("check").disabled = false; });
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("form").addEventListener("submit", run);
    loadIndex().then(function (ix) {
      if (ix.made_at) { $("updated").textContent = "آخر تحديث لبيانات التحقق: " + ltr(ix.made_at.slice(0, 10)); }
    }, function () {});
    fromLink();
    window.addEventListener("hashchange", fromLink);  // a second code scanned while this page is open
  });
  function fromLink() {
    var code;
    try { code = decodeURIComponent((location.hash || "").slice(1)); } catch (e) { return; }  // a broken link
    if (canonical(code).length === 8) { $("code").value = code; run(); }
  }
})();
