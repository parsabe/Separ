/* Separ documentation — theme, menu, copy buttons, search, table of contents. No dependencies. */
(function () {
  "use strict";
  var root = document.documentElement;

  function store(key, value) {
    try { if (value === undefined) return localStorage.getItem(key); localStorage.setItem(key, value); }
    catch (e) { return null; }
  }

  // theme: follows the system until the reader chooses
  var themeBtn = document.querySelector(".theme-btn");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var dark = root.dataset.theme
        ? root.dataset.theme === "dark"
        : window.matchMedia("(prefers-color-scheme: dark)").matches;
      root.dataset.theme = dark ? "light" : "dark";
      store("separ-docs-theme", root.dataset.theme);
    });
  }

  // mobile navigation
  var menuBtn = document.querySelector(".menu-btn");
  if (menuBtn) {
    menuBtn.addEventListener("click", function () {
      var open = document.body.classList.toggle("nav-open");
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("click", function (e) {
      if (document.body.classList.contains("nav-open") && !e.target.closest(".sidebar, .menu-btn")) {
        document.body.classList.remove("nav-open");
        menuBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  // copy buttons
  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var pre = btn.closest(".codeblock").querySelector("pre");
      var text = Array.prototype.map.call(pre.querySelectorAll(".line"), function (line) {
        var clone = line.cloneNode(true);
        clone.querySelectorAll(".p").forEach(function (p) { p.remove(); });
        return clone.textContent;
      }).join("\n");
      if (!text) text = pre.textContent;
      var done = function () {
        var label = btn.querySelector("span");
        var old = label.textContent;
        label.textContent = "Copied";
        setTimeout(function () { label.textContent = old; }, 1400);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {});
      } else {
        var area = document.createElement("textarea");
        area.value = text; document.body.appendChild(area); area.select();
        try { document.execCommand("copy"); done(); } catch (e) { /* nothing */ }
        area.remove();
      }
    });
  });

  // search over page titles and section headings (assets/search-index.js)
  var input = document.querySelector(".search input");
  var box = document.querySelector(".search-results");
  var index = window.SEPAR_SEARCH || [];
  var base = document.body.dataset.base || "";
  var active = -1;
  function esc(s) {
    return s.replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; });
  }
  function render(query) {
    var q = query.trim().toLowerCase();
    if (!q) { box.classList.remove("open"); return; }
    var words = q.split(/\s+/);
    var hits = index.map(function (item) {
      var hay = (item.t + " " + item.p + " " + (item.k || "")).toLowerCase();
      var score = 0;
      for (var i = 0; i < words.length; i++) {
        if (hay.indexOf(words[i]) < 0) return null;
        if (item.t.toLowerCase().indexOf(words[i]) >= 0) score += 3;
        if (item.t.toLowerCase().indexOf(words[i]) === 0) score += 2;
      }
      if (!item.h) score += 1;
      return { item: item, score: score };
    }).filter(Boolean).sort(function (a, b) { return b.score - a.score; }).slice(0, 12);
    active = hits.length ? 0 : -1;
    box.innerHTML = hits.length
      ? hits.map(function (h, i) {
          return '<a href="' + base + h.item.u + '"' + (i === 0 ? ' class="active"' : "") + ">" +
            esc(h.item.t) + "<small>" + esc(h.item.p) + "</small></a>";
        }).join("")
      : '<div class="empty">No results for “' + esc(query) + '”</div>';
    box.classList.add("open");
  }
  if (input && box) {
    input.addEventListener("input", function () { render(input.value); });
    input.addEventListener("focus", function () { if (input.value) render(input.value); });
    input.addEventListener("keydown", function (e) {
      var links = box.querySelectorAll("a");
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        if (!links.length) return;
        e.preventDefault();
        if (links[active]) links[active].classList.remove("active");
        active = (active + (e.key === "ArrowDown" ? 1 : -1) + links.length) % links.length;
        links[active].classList.add("active");
        links[active].scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter" && links[active]) {
        window.location.href = links[active].getAttribute("href");
      } else if (e.key === "Escape") {
        box.classList.remove("open"); input.blur();
      }
    });
    document.addEventListener("click", function (e) {
      if (!e.target.closest(".search")) box.classList.remove("open");
    });
    document.addEventListener("keydown", function (e) {
      var typing = e.target.closest && e.target.closest("input, textarea, select, [contenteditable]");
      if (e.key === "/" && !typing) { e.preventDefault(); input.focus(); }
    });
  }

  // table of contents: highlight the section in view
  var tocLinks = document.querySelectorAll(".toc a");
  if (tocLinks.length && "IntersectionObserver" in window) {
    var byId = {};
    tocLinks.forEach(function (a) { byId[a.getAttribute("href").slice(1)] = a; });
    var visible = {};
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) { visible[entry.target.id] = entry.isIntersecting; });
      var first = null;
      document.querySelectorAll(".doc h2[id]").forEach(function (h) { if (!first && visible[h.id]) first = h.id; });
      if (first) {
        tocLinks.forEach(function (a) { a.classList.remove("active"); });
        if (byId[first]) byId[first].classList.add("active");
      }
    }, { rootMargin: "-70px 0px -60% 0px" });
    document.querySelectorAll(".doc h2[id]").forEach(function (h) { observer.observe(h); });
  }
})();
