// Adds a "Generate report" bar to the Analytics page
setInterval(function () {
  var old = document.getElementById("report-bar");
  if (location.pathname !== "/analytics") { if (old) old.remove(); return; }
  var title = Array.prototype.find.call(document.querySelectorAll("h1,h2"), function (h) {
    return h.textContent.trim() === "Analytics";
  });
  if (old || !title) return;
  var now = new Date();
  var today = new Date(now - now.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
  var field = "background:#14171c;color:#e6e8eb;border:1px solid #333a45;border-radius:8px;padding:6px 10px;color-scheme:dark";
  var bar = document.createElement("form");
  bar.id = "report-bar";
  bar.action = "/reports/download";
  bar.method = "get";
  bar.style.cssText = "display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin:0 0 16px;padding:12px 16px;border:1px solid #262b33;border-radius:12px;color:#e6e8eb";
  bar.innerHTML = '<b>Generate report</b><label>From <input type="date" name="from" required></label>' +
    '<label>To <input type="date" name="to" required></label><button type="submit">Download PDF</button>';
  bar.querySelectorAll("input").forEach(function (i) { i.value = today; i.style.cssText = field; });
  bar.querySelector("button").style.cssText = "background:#3987e5;color:#fff;border:0;border-radius:8px;padding:8px 16px;cursor:pointer";
  title.parentElement.insertAdjacentElement("afterend", bar);
}, 500);
