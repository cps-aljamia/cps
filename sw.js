/* The website's helper on the family's phone or computer (next update): it keeps a copy of the pages and files this
   device has opened, so the website opens without the internet too, with the date of the copy at the bottom of each
   page. It always asks the website first: a page the school changed, or its stop page, shows at once. The copy is
   used only when the internet is out, or slower than a few seconds while a copy is at hand (the page from the
   internet then still replaces the copy for next time).
   It reads this website's own files only: never a link to WhatsApp or to another site, never the family's code
   (it stays after «#» and never leaves the device), never the signed list the watcher reads, never the
   verification lines (a document is always checked against the website of today, not an old copy), and never the
   payment page: a bank account is read from the website of today only. On a family page from the copy the account
   is hidden too (the class from-copy), with a word to open the page with the internet.
   A new version of the website's code wipes the older copy. The school's stop folder brings a helper that wipes it
   all and removes itself. */
"use strict";
var VERSION = "c10123ca9d8a";
var SHELL = ["./", "offline/", "site.css", "site.js", "app.js", "icons/icon-192.png"];  // kept at once: the home page, the page for no internet, the style, the scripts, the icon
var CACHE = "cps-site-" + VERSION;
var SLOW_MS = 6000;
var BASE = new URL("./", self.location.href).pathname;  // the folder the website lives in
var NEVER = [BASE + "guard/", BASE + "verify/data/", BASE + "pay/", BASE + "sw.js"];

function key(request) {  // one copy per page: verify/ and verify/index.html are the same page
  var url = new URL(request.url);
  var path = url.pathname.replace(/\/index\.html$/, "/");
  return url.origin + path + (request.mode === "navigate" ? "" : url.search);
}

function copyOf(response) {  // only a whole answer from this website; a followed redirect is kept as a plain page
  if (!response || !response.ok || response.type !== "basic") { return null; }
  var copy = response.clone();
  if (!copy.redirected) { return copy; }
  return new Response(copy.body, { status: copy.status, statusText: copy.statusText, headers: copy.headers });
}

self.addEventListener("install", function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) {
    return Promise.all(SHELL.map(function (path) {
      var request = new Request(new URL(path, self.location.href).href, { cache: "no-store", credentials: "omit" });
      return fetch(request).then(function (response) {
        var copy = copyOf(response);
        return copy ? cache.put(key(request), copy) : null;
      }).catch(function () { return null; });  // no internet now: kept the next time
    }));
  }).then(function () { return self.skipWaiting(); }));
});

self.addEventListener("activate", function (event) {
  event.waitUntil(caches.keys().then(function (names) {
    return Promise.all(names.filter(function (name) { return name !== CACHE; })
      .map(function (name) { return caches.delete(name); }));
  }).then(function () { return self.clients.claim(); }));
});

function marked(copy, request) {  // a page from the copy says so at its top, with the copy's date (its own date)
  var type = copy.headers.get("Content-Type") || "";
  if (request.mode !== "navigate" || type.indexOf("text/html") < 0) { return Promise.resolve(copy); }
  return copy.text().then(function (html) {
    var headers = new Headers(copy.headers);
    headers.delete("Content-Length");
    html = html.replace('id="offline-line" role="status" hidden', 'id="offline-line" role="status"')
      .replace('<html lang="ar" dir="rtl">', '<html lang="ar" dir="rtl" class="from-copy">');
    return new Response(html, { status: copy.status, statusText: copy.statusText, headers: headers });
  });
}

function offline(request, cache) {  // a page never opened on this device: the page that says there is no internet
  if (request.mode !== "navigate") { return Promise.resolve(null); }
  var page = new URL("offline/", self.registration.scope).href;
  return cache.match(page).then(function (found) {
    if (!found) { return null; }
    var wanted = new URL(request.url);
    return Response.redirect(page + "?to=" + encodeURIComponent(wanted.pathname.slice(BASE.length)), 302);
  });
}

self.addEventListener("fetch", function (event) {
  var request = event.request;
  if (request.method !== "GET") { return; }
  var url = new URL(request.url);
  if (url.origin !== self.location.origin || url.pathname.indexOf(BASE) !== 0) { return; }
  if (NEVER.some(function (prefix) { return url.pathname.indexOf(prefix) === 0; })) { return; }
  var opened = caches.open(CACHE);
  var network = fetch(request);
  // the copy is taken the moment the answer arrives, before the page reads it
  event.waitUntil(network.then(function (response) {
    var copy = copyOf(response);
    return copy && opened.then(function (cache) { return cache.put(key(request), copy); });
  }).catch(function () { return null; }));
  var saved = opened.then(function (cache) { return cache.match(key(request)); });
  event.respondWith(new Promise(function (resolve, reject) {
    var done = false;
    function give(response) {
      if (!done && response) { done = true; resolve(response); }
    }
    function fallback(answer) {  // no internet, or the host failing: the saved copy, else the page that says so
      saved.then(function (copy) {
        if (copy) { marked(copy, request).then(give); return; }
        if (answer) { give(answer); return; }
        opened.then(function (cache) { return offline(request, cache); }).then(function (page) {
          if (page) { give(page); } else if (!done) { done = true; reject(new TypeError("offline")); }
        });
      });
    }
    network.then(function (response) {
      if (response.status >= 500) { fallback(response); } else { give(response); }
    }, function () { fallback(null); });
    saved.then(function (copy) {  // the internet is very slow: the copy now, the website's answer for next time
      if (copy) { setTimeout(function () { if (!done) { marked(copy, request).then(give); } }, SLOW_MS); }
    });
  }));
});
