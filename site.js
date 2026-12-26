// The school's fixed warning (D-088): open at the top when the website opens, until the visitor taps «فهمت»;
// then one line for the rest of the visit, which opens again with a tap. Nothing leaves the phone.
(function () {
  "use strict";
  var box = document.getElementById("always");
  var ok = document.getElementById("always-ok");
  if (!box || !ok) return;
  var KEY = "school-warning-seen";
  var seen = false;
  try { seen = window.sessionStorage.getItem(KEY) === "1"; } catch (e) { seen = false; }
  if (seen) box.removeAttribute("open");
  ok.hidden = false;
  ok.addEventListener("click", function () {
    try { window.sessionStorage.setItem(KEY, "1"); } catch (e) { /* private mode: hide on this page only */ }
    box.removeAttribute("open");
  });
})();

// Next update (home page): a need chosen on the home page opens its way on the contact page (#way-…), and the next
// event of the calendar is left out once its day has passed (a page kept on the phone may be some days old).
(function () {
  "use strict";
  function openTarget() {
    var id = decodeURIComponent((window.location.hash || "").slice(1));
    if (!/^way-[a-z]+$/.test(id)) return;
    var box = document.getElementById(id);
    if (box && box.tagName === "DETAILS") { box.open = true; box.scrollIntoView(); }
  }
  openTarget();
  window.addEventListener("hashchange", openTarget);
  var now = new Date();
  var today = now.getFullYear() + "-" + ("0" + (now.getMonth() + 1)).slice(-2) + "-" + ("0" + now.getDate()).slice(-2);
  var past = document.querySelectorAll("[data-until]");
  for (var i = 0; i < past.length; i++) {
    if (past[i].getAttribute("data-until") < today) past[i].hidden = true;
  }
})();
