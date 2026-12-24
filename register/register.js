/* The pre-registration form (D-080): what the parent types becomes one square code on their own phone; nothing is
   kept or sent by the page. The code is "CPSREG1." and the data as base64url JSON, letters a scanner can type. */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var FIELDS = ["f", "fa", "gf", "fm", "g", "b", "gr", "ps", "gn", "gp", "sb", "nt"];
  var REQUIRED = { f: "الاسم الأول", fa: "اسم الأب", fm: "اللقب", g: "الجنس", b: "تاريخ الميلاد", gr: "الصف المطلوب",
                   gn: "اسم ولي الأمر", gp: "رقم الجوال" };

  function b64url(text) {
    var bin = Array.from(new TextEncoder().encode(text), function (b) { return String.fromCharCode(b); }).join("");
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function payload() {
    var data = { v: 1 };
    FIELDS.forEach(function (k) { var v = $(k).value.trim(); if (v) { data[k] = v; } });
    return data;
  }
  function problems(data) {
    var miss = Object.keys(REQUIRED).filter(function (k) { return !data[k]; }).map(function (k) { return REQUIRED[k]; });
    if (miss.length) { return "أكمل: " + miss.join("، "); }
    if (!/^[0-9+\s٠-٩-]{7,20}$/.test(data.gp)) { return "اكتب رقم الجوال أرقامًا فقط"; }
    return "";
  }
  document.addEventListener("DOMContentLoaded", function () {
    var form = $("reg");
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var data = payload(), why = problems(data);
      $("err").hidden = !why;
      $("err").textContent = why;
      if (why) { return; }
      var code = "CPSREG1." + b64url(JSON.stringify(data)), box = $("qr");
      box.textContent = "";
      box.appendChild(window.CPSQR.svg(window.CPSQR.make(code, { ecc: "M" }), document));
      box.dataset.code = code;
      var wa = $("wa");
      if (wa && form.dataset.wa) {
        wa.href = "https://wa.me/" + form.dataset.wa + "?text=" + encodeURIComponent("طلب تسجيل مبدئي\n" + code);
      }
      form.hidden = true;
      $("out").hidden = false;
      $("out").scrollIntoView();
    });
    $("edit").addEventListener("click", function () { $("out").hidden = true; form.hidden = false; });
  });
})();
