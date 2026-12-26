/* Next update (owner, 2026-12-25): the website as an app. The helper (sw.js) keeps a copy for when there is no
   internet; the card offers to install the website where the browser can (a button), on iPhone and iPad (the share
   menu) and elsewhere (the browser's menu). Nothing leaves the device; «ليس الآن» is remembered here for 30 days.
   Loaded only while the app is on (a page without it simply stays a website). */
(function () {
  "use strict";
  var manifest = document.querySelector('link[rel="manifest"]');
  if (!manifest) return;
  if ("serviceWorker" in navigator && window.isSecureContext) {
    navigator.serviceWorker.register(new URL("sw.js", manifest.href).href).catch(function () { /* stays a website */ });
  }
  var $ = function (id) { return document.getElementById(id); };
  function get(k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } }
  function set(k, v) { try { window.localStorage.setItem(k, v); } catch (e) { /* private mode */ } }
  var LATER = "cps.install.later", DONE = "cps.install.done", DAY = 86400000;
  var standalone = (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
    window.navigator.standalone === true;
  if (standalone) { document.documentElement.classList.add("as-app"); }

  // no internet: one line under the warning, with the date of this copy (it is the page's own date). The helper
  // shows it on a page it gave from the copy; the browser's own word is only a second hint (a phone can look online
  // with no internet behind it)
  var line = $("offline-line");
  var fromCopy = !!(line && !line.hidden);
  function net() { if (line) { line.hidden = !(fromCopy || window.navigator.onLine === false); } }
  window.addEventListener("online", net);
  window.addEventListener("offline", net);
  net();

  // the page for no internet: «try again» goes back to the page that was asked for, never to another site
  var again = $("offline-again");
  if (again) {
    var to = new URLSearchParams(window.location.search).get("to") || "";
    if (/^[A-Za-z0-9_\-\/.]*$/.test(to) && to.indexOf("..") < 0 && to.charAt(0) !== "/") {
      again.href = new URL("../" + to, window.location.href).href;
    }
    if ("caches" in window) {  // mark the pages this device has kept
      Array.prototype.forEach.call(document.querySelectorAll("#saved-list a"), function (a) {
        var u = new URL(a.href);
        var page = u.origin + u.pathname.replace(/\/index\.html$/, "/");
        window.caches.match(page).then(function (found) {
          if (!found) { a.parentNode.classList.add("not-saved"); return; }
          var mark = document.createElement("span");
          mark.className = "kept";
          mark.textContent = "محفوظة في جهازك";
          a.parentNode.appendChild(mark);
        });
      });
    }
  }

  var card = $("install");
  var note = $("installed-note");
  if (standalone) { if (note) { note.hidden = false; } return; }
  if (!card) return;
  var always = card.getAttribute("data-always") === "1";
  var ua = window.navigator.userAgent || "";
  var ios = /iPad|iPhone|iPod/.test(ua) || (window.navigator.platform === "MacIntel" && window.navigator.maxTouchPoints > 1);
  var android = /Android/i.test(ua);
  var macSafari = !ios && /Macintosh/.test(ua) && /Version\/1[7-9]|Version\/[2-9]\d/.test(ua) && !/Chrome|Chromium|Edg|Firefox/.test(ua);
  var deferred = null;
  function show(way) {
    if (get(DONE) === "1" && !always) return;
    if (!always && Number(get(LATER) || 0) > Date.now()) return;
    ["install-do", "install-ios", "install-android", "install-mac"].forEach(function (id) { $(id).hidden = id !== way; });
    card.hidden = false;
  }
  function hide() { card.hidden = true; }
  window.addEventListener("beforeinstallprompt", function (ev) {  // Chrome, Edge, Samsung Internet: our own button
    ev.preventDefault();
    deferred = ev;
    show("install-do");
  });
  window.addEventListener("appinstalled", function () { set(DONE, "1"); deferred = null; if (!always) { hide(); } });
  $("install-btn").addEventListener("click", function () {
    if (!deferred) return;
    deferred.prompt();
    var asked = deferred;
    deferred = null;
    asked.userChoice.then(function (choice) {
      if (choice && choice.outcome === "accepted") { set(DONE, "1"); hide(); }
    }).catch(function () { return null; });
  });
  $("install-later").addEventListener("click", function () { set(LATER, String(Date.now() + 30 * DAY)); hide(); });
  $("install-added").addEventListener("click", function () { set(DONE, "1"); hide(); });
  if (ios) { show("install-ios"); }
  else if (macSafari) { show("install-mac"); }
  else if (android && !("onbeforeinstallprompt" in window)) { show("install-android"); }  // Firefox and others
})();
