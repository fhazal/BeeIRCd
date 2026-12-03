// beeircd.org/docs: search, version menu, phone menu, copy buttons,
// the file <-> table highlight and the "On this page" marker.
(function () {
  /* Light / dark switch: same saved choice as the home page (applied before paint in <head>) */
  var root = document.documentElement, DARK = window.matchMedia('(prefers-color-scheme: dark)'), tb = document.querySelector('.themebtn');
  function mode() { return root.getAttribute('data-theme') || (DARK.matches ? 'dark' : 'light'); }
  function labels() { var t = mode() === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'; tb.setAttribute('aria-label', t); tb.title = t; }
  if (tb) {
    tb.addEventListener('click', function () {
      var n = mode() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', n);
      try { localStorage.setItem('beeircd-theme', n); } catch (e) {}
      labels();
    });
    DARK.addEventListener('change', labels);
    labels();
  }

  "use strict";
  var body = document.body, base = body.dataset.base || "/docs/";

  // ---- phone menu
  var menu = document.querySelector(".menu"), scrim = document.querySelector(".scrim");
  function nav(open) {
    body.classList.toggle("nav-open", open);
    menu.setAttribute("aria-expanded", open ? "true" : "false");
    menu.setAttribute("aria-label", open ? "Close the menu" : "Open the menu");
    scrim.hidden = !open;
  }
  menu.addEventListener("click", function () { nav(!body.classList.contains("nav-open")); });
  scrim.addEventListener("click", function () { nav(false); });
  var side = document.querySelector(".side"), on = side.querySelector("a.on");
  if (on) side.scrollTop = Math.max(0, on.offsetTop - side.clientHeight / 2);
  side.addEventListener("click", function (e) { if (e.target.closest("a")) nav(false); });

  // ---- version menu
  var vb = document.querySelector(".ver > button"), vm = document.querySelector(".vmenu");
  function vopen(o) { vm.hidden = !o; vb.setAttribute("aria-expanded", o ? "true" : "false"); }
  vb.addEventListener("click", function (e) { e.stopPropagation(); vopen(vm.hidden); });
  document.addEventListener("click", function (e) { if (!vm.hidden && !vm.contains(e.target)) vopen(false); });

  // ---- copy buttons
  document.querySelectorAll(".copy").forEach(function (b) {
    b.addEventListener("click", function () {
      var box = b.closest(".code, .conf"), text;
      if (box.classList.contains("conf")) {
        text = Array.prototype.map.call(box.querySelectorAll(".l > span"), function (s) { return s.textContent; }).join("\n");
      } else {
        text = box.querySelector("pre").textContent;
      }
      var done = function () {
        var label = b.querySelector("span");
        b.classList.add("done"); label.textContent = "Copied";
        setTimeout(function () { b.classList.remove("done"); label.textContent = "Copy"; }, 1600);
      };
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, function () {});
      else {
        var ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand("copy"); done(); } catch (e) {}
        ta.remove();
      }
    });
  });

  // ---- the annotated file and the settings table light up together
  function mark(id) {
    document.querySelectorAll(".conf .l.hot, tr.hot").forEach(function (x) { x.classList.remove("hot"); });
    if (!id) return;
    document.querySelectorAll('.conf .l[data-k="' + id + '"]').forEach(function (x) { x.classList.add("hot"); });
    var row = document.getElementById(id);
    if (row && row.tagName !== "TR") row = row.closest("tr");
    if (row) row.classList.add("hot");
  }
  function tocTo(id) {
    var hit = null;
    document.querySelectorAll(".toc a").forEach(function (a) { if (decodeURIComponent(a.hash.slice(1)) === id) hit = a; });
    if (hit) document.querySelectorAll(".toc a").forEach(function (a) { a.classList.toggle("on", a === hit); });
  }
  window.addEventListener("hashchange", function () { var id = decodeURIComponent(location.hash.slice(1)); mark(id); setTimeout(function () { tocTo(id); }, 120); });
  if (location.hash) mark(decodeURIComponent(location.hash.slice(1)));
  document.querySelectorAll("table.set tr[id]").forEach(function (tr) {
    tr.addEventListener("mouseenter", function () {
      document.querySelectorAll('.conf .l[data-k="' + tr.id + '"]').forEach(function (x) { x.classList.add("hot"); });
    });
    tr.addEventListener("mouseleave", function () {
      if (decodeURIComponent(location.hash.slice(1)) === tr.id) return;
      document.querySelectorAll('.conf .l[data-k="' + tr.id + '"]').forEach(function (x) { x.classList.remove("hot"); });
    });
  });

  // ---- "On this page": mark the heading being read
  var links = Array.prototype.slice.call(document.querySelectorAll(".toc a"));
  if (links.length && "IntersectionObserver" in window) {
    var targets = links.map(function (a) { return document.getElementById(decodeURIComponent(a.hash.slice(1))); });
    var seen = new Map();
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { seen.set(e.target, e.isIntersecting); });
      var first = -1;
      for (var i = 0; i < targets.length; i++) if (targets[i] && seen.get(targets[i])) { first = i; break; }
      if (first < 0) return;
      links.forEach(function (a, i) { a.classList.toggle("on", i === first); });
    }, { rootMargin: "-60px 0px -55% 0px" });
    targets.forEach(function (t) { if (t) io.observe(t); });
  }

  // ---- search: one small index, searched in the page
  if (window.matchMedia("(max-width: 480px)").matches) document.querySelector(".sbox input").placeholder = "Search";
  var input = document.querySelector(".sbox input"), box = document.querySelector(".results"), index = null, sel = -1;
  function load() {
    if (index) return Promise.resolve(index);
    return fetch(base + "search.json").then(function (r) { return r.json(); }).then(function (j) { index = j; return j; });
  }
  function escH(s) { return s.replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function hi(s, words) {
    var out = escH(s);
    words.forEach(function (w) {
      if (w.length < 2) return;
      out = out.replace(new RegExp("(" + w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "ig"), "<mark>$1</mark>");
    });
    return out;
  }
  function find(q) {
    var words = q.toLowerCase().split(/\s+/).filter(Boolean), res = [];
    index.forEach(function (p) {
      var t = p.t.toLowerCase(), x = p.x.toLowerCase(), score = 0, ok = true, head = null;
      words.forEach(function (w) {
        var s = 0;
        if (t.indexOf(w) >= 0) s += 30;
        p.h.forEach(function (h) { if (h[1].toLowerCase().indexOf(w) >= 0) { s += 12; if (!head) head = h; } });
        var at = x.indexOf(w);
        if (at >= 0) s += 3 + Math.min(6, x.split(w).length - 1);
        if (!s) ok = false;
        score += s;
      });
      if (!ok) return;
      var at = x.indexOf(words[0]), snip = "";
      if (at >= 0) snip = (at > 50 ? "…" : "") + p.x.substr(Math.max(0, at - 50), 140) + "…";
      res.push({ p: p, score: score, head: head, snip: snip });
    });
    res.sort(function (a, b) { return b.score - a.score; });
    return { words: words, res: res.slice(0, 10) };
  }
  function show() {
    var q = input.value.trim();
    if (!q) { box.hidden = true; return; }
    load().then(function () {
      var f = find(q);
      sel = f.res.length ? 0 : -1;
      if (!f.res.length) { box.innerHTML = '<div class="none">Nothing found for “' + escH(q) + '”. Try one word, like a setting or command name.</div>'; box.hidden = false; return; }
      box.innerHTML = f.res.map(function (r, i) {
        var url = r.p.u + (r.head ? "#" + r.head[0] : "");
        return '<a role="option" href="' + url + '"' + (i === 0 ? ' class="sel"' : "") + '><b>' + hi(r.p.t, f.words) +
          (r.head ? ' <small>› ' + hi(r.head[1], f.words) + '</small>' : "") + '</b><small>' + escH(r.p.g) + '</small>' +
          (r.snip ? "<span>" + hi(r.snip, f.words) + "</span>" : "") + "</a>";
      }).join("");
      box.hidden = false;
    });
  }
  function move(d) {
    var as = box.querySelectorAll("a"); if (!as.length) return;
    sel = (sel + d + as.length) % as.length;
    as.forEach(function (a, i) { a.classList.toggle("sel", i === sel); });
    as[sel].scrollIntoView({ block: "nearest" });
  }
  input.addEventListener("input", show);
  input.addEventListener("focus", function () { load(); if (input.value.trim()) show(); });
  input.addEventListener("keydown", function (e) {
    if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); move(-1); }
    else if (e.key === "Enter") { var a = box.querySelectorAll("a")[sel]; if (a) { e.preventDefault(); location.href = a.href; box.hidden = true; } }
    else if (e.key === "Escape") { box.hidden = true; input.blur(); }
  });
  box.addEventListener("click", function () { box.hidden = true; });
  document.addEventListener("click", function (e) { if (!e.target.closest(".search")) box.hidden = true; });
  document.addEventListener("keydown", function (e) {
    var tag = (document.activeElement && document.activeElement.tagName) || "";
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(tag) && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); input.focus(); input.select(); }
    if (e.key === "Escape") { nav(false); vopen(false); }
  });
})();
