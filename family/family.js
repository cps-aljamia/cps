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
  var ltr = function (s) { return "\u2066" + s + "\u2069"; };
  var ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  var DIGITS = "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹";
  var OLD_DAYS = 4;
  var index = null, opened = null;
  var ways = {}, need = "", replyTo = null;  // the school's ways from this signed page (D-088), the chosen need
  // what the person at the school reads above the sealed text on WhatsApp (D-088): what it is and what to do with it
  var HEAD = { w: "رسالة مقفلة من صفحة العائلة: الصقها في نظام المدرسة لتُفتح",
               p: "إشعار تحويل مقفل من صفحة العائلة: الصقه في نظام المدرسة، ثم أصدر السند بعد التأكد من وصول المبلغ",
               re: "إجابة مقفلة عن العام القادم من صفحة العائلة: الصقها في نظام المدرسة لتُفتح" };
  var NEED_OF = { w: "info", p: "pay", re: "admission" };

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

  // ------------------------------------------------------------- showing
  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined && text !== null) { e.textContent = text; }
    if (cls) { e.className = cls; }
    return e;
  }
  function money(v, cur) {
    var n = Number(v);
    return (isFinite(n) ? n.toLocaleString("en-US", { maximumFractionDigits: 2 }) : v) + " " + (cur || "");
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
  function kidCard(kid, open) {
    var card = el("details", null, "card kid"), head = el("summary");
    card.open = !!open;
    head.appendChild(el("h2", kid.label + (kid.grade ? " — " + kid.grade + (kid.sec ? " " + kid.sec : "") : "")));
    if (kid.fee && Number(kid.fee.due) > 0) { head.appendChild(el("span", "مستحق الآن", "due")); }
    card.appendChild(head);
    if (kid.held) {
      card.appendChild(el("p", "النتائج محجوبة الآن؛ راجع المدرسة.", "notice"));
    } else if (kid.res && kid.res.length) {
      kid.res.forEach(function (term) {
        card.appendChild(el("h3", "النتائج: " + term.t));
        card.appendChild(table(["المادة", "الدرجة", "من"], term.rows.map(function (r) { return [r[0], r[1], r[2]]; })
          .concat([["المجموع", term.sum, term.max]]), [1, 2]));
      });
    } else {
      card.appendChild(el("p", "لا نتائج منشورة بعد.", "muted small"));
    }
    if (kid.hw && kid.hw.length) {
      card.appendChild(el("h3", "الواجبات"));
      card.appendChild(table(["المادة", "الواجب", "التفاصيل", "التسليم"], kid.hw.map(function (h) {
        return [h[0], h[1], h[2], h[3]];
      })));
    }
    if (kid.tt) {
      card.appendChild(el("h3", "الجدول الأسبوعي"));
      card.appendChild(el("p", "على الهاتف: اسحب الجدول جانبًا لترى بقية الأيام.", "small muted swipe"));
      var head = ["الحصة"].concat(kid.tt.days.map(function (d) { return d[1]; }));
      card.appendChild(table(head, kid.tt.periods.map(function (p) {
        return [p[0] + " (" + p[1] + ")"].concat(kid.tt.days.map(function (d) { return kid.tt.cells[d[0] + "-" + p[0]] || ""; }));
      })));
    }
    if (kid.att) {
      card.appendChild(el("h3", "الحضور منذ " + ltr(kid.att.from)));
      var at = el("dl", null, "facts");
      [["غياب دون إذن", kid.att.abs], ["غياب بإذن", kid.att.exc], ["حضور جزئي", kid.att.part], ["تأخر", kid.att.late]]
        .forEach(function (r) { at.appendChild(el("dt", r[0])); at.appendChild(el("dd", String(r[1]))); });
      card.appendChild(at);
      if (kid.att.last && kid.att.last.length) {
        card.appendChild(el("p", "آخر أيام الغياب: " + kid.att.last.map(ltr).join("، "), "small muted"));
      }
    }
    (kid.ex || []).forEach(function (x) {
      card.appendChild(el("h3", "الاختبارات: " + x.p));
      if (x.seat) {
        card.appendChild(el("p", "اللجنة " + x.seat.c + " — " + x.seat.r + " — رقم الجلوس " + x.seat.n, "notice"));
      }
      if (x.rows && x.rows.length) {
        card.appendChild(table(["اليوم", "من", "إلى", "المادة"], x.rows.map(function (r) { return [r[0], r[1], r[2], r[3]]; })));
      }
    });
    if (kid.bus) {
      card.appendChild(el("h3", "الباص"));
      var bus = el("dl", null, "facts");
      [["الخط", kid.bus.r], ["المحطة", kid.bus.s], ["المرور صباحًا", kid.bus.m], ["مغادرة المدرسة", kid.bus.b]]
        .forEach(function (r) { if (r[1]) { bus.appendChild(el("dt", r[0])); bus.appendChild(el("dd", r[1])); } });
      card.appendChild(bus);
    }
    if (kid.fee) {
      card.appendChild(el("h3", "الرسوم"));
      var dl = el("dl", null, "facts");
      dl.appendChild(el("dt", "المتبقي"));
      dl.appendChild(el("dd", money(kid.fee.bal, kid.fee.cur)));
      dl.appendChild(el("dt", "المستحق الآن"));
      dl.appendChild(el("dd", money(kid.fee.due, kid.fee.cur)));
      if (kid.fee.next) {
        dl.appendChild(el("dt", "القسط القادم"));
        dl.appendChild(el("dd", money(kid.fee.next.a, kid.fee.cur) + "، آخر موعد " + ltr(kid.fee.next.d)));
      }
      card.appendChild(dl);
      if (kid.fee.paid && kid.fee.paid.length) {
        card.appendChild(el("h3", "آخر ما دُفع"));
        card.appendChild(table(["التاريخ", "رقم السند", "المبلغ"], kid.fee.paid.map(function (r) {
          return [r[0], r[1], money(r[2], kid.fee.cur)];
        }), [2]));
      }
    }
    return card;
  }
  function showFamily(body) {
    var kids = $("kids");
    kids.textContent = "";
    body.kids.forEach(function (k, i) { kids.appendChild(kidCard(k, i === 0)); });
    var made = new Date(body.made), days = (Date.now() - made.getTime()) / 864e5;
    $("made").textContent = "آخر تحديث: " + ltr(body.made.replace("T", " ").slice(0, 16)) +
      (days > OLD_DAYS ? " — قديم: لم يُحدَّث الموقع منذ أيام، فقد لا تكون البيانات الأخيرة." : "");
    $("made").className = days > OLD_DAYS ? "notice" : "note";
    var msgs = $("msgs");
    msgs.textContent = "";
    var canSend = body.inbox && body.inbox.key && body.inbox.wa;
    (body.msgs || []).slice().reverse().forEach(function (m) {
      var p = el("div", null, "msg");
      p.appendChild(el("div", m.d + (m.re ? " — ردًّا على رسالتكم (" + m.re[0] + "، " + m.re[1] + ")" : ""), "small muted ltr-date"));
      p.appendChild(el("p", m.t, "pre"));
      if (body.msg_on && canSend && m.id) {  // «رد»: the school sees which of its messages this answers (D-088)
        var b = el("button", "رد", "secondary reply");
        b.type = "button";
        b.addEventListener("click", function () { reply(m); });
        p.appendChild(b);
      }
      msgs.appendChild(p);
    });
    $("msgs-card").hidden = !(body.msgs && body.msgs.length);
    $("write-card").hidden = true;
    $("pay-card").hidden = true;
    choose("");
    if (body.msg_on && canSend) {
      var sel = $("w-kid");
      sel.textContent = "";
      sel.appendChild(el("option", "العائلة كلها")).value = "0";
      body.kids.forEach(function (k) { sel.appendChild(el("option", k.label + " — " + k.grade)).value = String(k.n); });
      var notes = $("notes");
      notes.textContent = "";
      if (body.notes && body.notes.length) {
        notes.appendChild(el("h3", "رسائلكم الأخيرة"));
        notes.appendChild(table(["التاريخ", "الموضوع", "الحالة"], body.notes.slice().reverse()));
      }
    }
    if (body.pay_on && body.pay && canSend) {
      $("pay-ref").textContent = body.pay.ref;
      var ways = $("p-way");
      ways.textContent = "";
      body.pay.ways.forEach(function (w) { ways.appendChild(el("option", w)).value = w; });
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
    $("family").hidden = false;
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
      if (body.pay_on && body.pay && canSend) { $("pay-card").hidden = false; $("pay-card").scrollIntoView({ block: "start" }); return; }
      callBox("تُدفع الرسوم في مكتب المدرسة. المدرسة لا تطلب أي مال عبر الموقع أو الرسائل.", w);
      return;
    }
    if (code === "emergency" || !(body.msg_on && canSend)) {
      callBox(code === "emergency" ? "أمر عاجل يخص سلامة طالب: اتصل الآن بالمدرسة، ولا تكتفِ برسالة."
        : w.title + ": " + w.reply + (w.hours ? " (" + w.hours + ")" : "") + ".", w);
      return;
    }
    $("w-title").textContent = "رسالة: " + w.title;
    $("w-when").textContent = "تصل رسالتك إلى الموظفين المسؤولين عن «" + w.title + "»، و" + w.reply +
      "، ويظهر الرد في هذه الصفحة بعد تحديثها اليومي.";
    $("w-topic-box").hidden = code !== "info";
    if (code !== "info") { $("w-topic").value = "general"; }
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
  function topicOf(code) { return code === "absence" ? "absence" : code === "requests" ? "request" : $("w-topic").value; }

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
    var topicName = code === "info" ? ($("w-topic").selectedOptions[0] || {}).textContent : w.title;
    var summary = "ما جهّزته: " + (topicName || "") + (about ? " — " + about.textContent : "") +
      (replyTo ? " — ردًّا على رسالة " + ltr(replyTo.d) : "") + " — «" + (text.length > 60 ? text.slice(0, 60) + "…" : text) + "»";
    var inner = { v: 1, kind: "msg", id: randomId(), t: Date.now(), c: Number($("w-kid").value), k: topicOf(code),
                  m: text.slice(0, 600) };
    if (replyTo) { inner.r = replyTo.id; }
    seal(inner).then(function (token) {
      $("w-text").value = "";
      noReply();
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
    if (navigator.clipboard) { navigator.clipboard.writeText(t.value); } else { document.execCommand("copy"); }
  }
  function closeAll() {
    opened = null;
    $("family").hidden = true;
    $("kids").textContent = "";
    ["w", "p", "re"].forEach(function (p) { $(p + "-out").hidden = true; $(p + "-token").value = ""; formError(p, ""); });
    noReply();
    choose("");
    $("re-card").hidden = true;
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
    $("w-re-cancel").addEventListener("click", noReply);
    readWays();
    Array.from(document.querySelectorAll("#need button")).forEach(function (b) {
      b.addEventListener("click", function () { if (b.dataset.need !== "info") { noReply(); } choose(b.dataset.need); });
    });
    $("close").addEventListener("click", closeAll);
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
