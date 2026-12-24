/* The opening of Elucetic Home, played once each time Elucetic starts: the Wing
 * unfolds in the light of the Elucetic wallpaper, a glint runs along its
 * feathers, and it flies to its place in the header while the page appears.
 * A click or a key skips to the end. index.html decides whether it plays (class
 * "intro" on <html>) and shows the page after a few seconds even if this fails. */
(function () {
  "use strict";
  var root = document.documentElement;
  if (!root.classList.contains("intro")) return;
  var UNFOLD = 0.25, GLINT = 1.35, FLY = 2.55, LAND = 3.45, END = 3.75; // seconds
  var TAU = Math.PI * 2, HUB = [30, 104];
  var FOLDED = [50, 24, 0, -22, -45]; // degrees that close each feather onto the middle one
  var mark = document.querySelector(".mark"), markSvg = mark.querySelector("svg"), word = document.querySelector(".word");
  var feathers = [].map.call(markSvg.querySelectorAll("path"), function (p) { return new Path2D(p.getAttribute("d")); });

  function el(tag, css, parent) { var e = document.createElement(tag); e.style.cssText = css; parent.appendChild(e); return e; }
  var box = el("div", "position:fixed;inset:0;z-index:60;overflow:hidden;cursor:pointer", document.body);
  box.setAttribute("aria-hidden", "true");
  var full = "position:absolute;inset:0;width:100%;height:100%;";
  var sky = el("canvas", full + "background:#0b0914", box), air = el("canvas", full, box);
  var name = el("div", "position:absolute;left:0;top:0;transform-origin:0 0;white-space:nowrap;opacity:0", box);
  "Elucetic".split("").forEach(function (ch) { el("span", "display:inline-block", name).textContent = ch; });
  var cs = getComputedStyle(word);
  name.style.font = cs.font; name.style.letterSpacing = cs.letterSpacing; name.style.lineHeight = cs.lineHeight;
  var glow = document.createElement("canvas"); glow.width = glow.height = 220;
  var S = sky.getContext("2d"), A = air.getContext("2d"), G = glow.getContext("2d");

  var grain = document.createElement("canvas"); grain.width = grain.height = 256; // keeps the soft light free of bands
  (function () {
    var g = grain.getContext("2d"), d = g.createImageData(256, 256);
    for (var i = 0; i < d.data.length; i += 4) { d.data[i] = d.data[i + 1] = d.data[i + 2] = Math.random() * 255; d.data[i + 3] = 5; }
    g.putImageData(d, 0, 0);
  })();
  var sparks = [];
  for (var i = 0; i < 70; i++) sparks.push({ a: -1.75 + Math.random() * 1.95, r: 0.25 + Math.random() * 1.15, z: 0.35 + Math.random(), d: Math.random() * 0.7, w: Math.random() * TAU });
  var motes = [];
  for (i = 0; i < 60; i++) motes.push({ x: Math.random(), y: Math.random(), z: Math.pow(Math.random(), 1.7), p: Math.random() });

  function clamp(x) { return x < 0 ? 0 : x > 1 ? 1 : x; }
  function part(t, a, b) { return clamp((t - a) / (b - a)); }
  function mix(a, b, k) { return a + (b - a) * k; }
  function inOut(x) { return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }
  function out(x) { return 1 - Math.pow(1 - x, 3); }
  function back(x) { var c = 1.25; return 1 + (c + 1) * Math.pow(x - 1, 3) + c * Math.pow(x - 1, 2); }

  // The Wing in its own units (viewBox -2 0 122 122). It turns from violet to the header's white as it lands.
  function wing(c, t, fly, glint) {
    var calm = 1 - fly, white = part(fly, 0.94, 1);
    feathers.forEach(function (f, i) {
      var k = part(t, UNFOLD + i * 0.09, UNFOLD + 0.95 + i * 0.09), open = k ? back(k) : 0;
      if (!k) return;
      var sway = (1.9 * Math.sin(t * 1.9 - i * 0.62)) * calm * part(t, 0.9, 1.8);
      var size = mix(0.12, 1, out(k));
      c.save();
      c.globalAlpha *= part(k, 0, 0.35);
      c.translate(HUB[0], HUB[1]); c.rotate(((1 - open) * FOLDED[i] + sway) * Math.PI / 180); c.scale(size, size); c.translate(-HUB[0], -HUB[1]);
      var g = c.createLinearGradient(8, 8, 104, 122), w = function (r, gr, b) { return "rgb(" + [mix(r, 255, white), mix(gr, 255, white), mix(b, 255, white)].map(Math.round) + ")"; };
      g.addColorStop(0, w(189, 168, 255)); g.addColorStop(0.45, w(143, 110, 255)); g.addColorStop(1, w(92, 54, 242));
      c.fillStyle = g; c.fill(f);
      var q = part(t, GLINT + i * 0.07, GLINT + 0.75 + i * 0.07);
      if (glint && q > 0 && q < 1) {
        var at = mix(-0.2, 1.2, q), l = c.createRadialGradient(HUB[0], HUB[1], 0, HUB[0], HUB[1], 130);
        [[-0.2, 0], [-0.08, 0.35], [0, 0.95], [0.05, 0.45], [0.13, 0]].forEach(function (s) {
          var o = at + s[0]; l.addColorStop(clamp(o), "rgba(250,246,255," + (o < 0 || o > 1 ? 0 : s[1]) + ")");
        });
        c.fillStyle = l; c.fill(f);
      }
      c.restore();
    });
  }

  function drawSky(t, W, H) {
    S.globalAlpha = 1; S.globalCompositeOperation = "source-over";
    var b = S.createLinearGradient(0, 0, 0, H); b.addColorStop(0, "#0c0918"); b.addColorStop(1, "#09080d");
    S.fillStyle = b; S.fillRect(0, 0, W, H);
    S.globalCompositeOperation = "lighter";
    var up = out(part(t, 0, 1.3)), burst = 0.35 * Math.sin(Math.PI * part(t, 0.5, 1.7));
    [[0.5, 0.48, 0.36, 0.5, "104,62,240", 0.42 * up * (1 + burst), 0], [0.8, 0.16, 0.36, 0.38, "78,50,225", 0.28 * up, 1.7],
     [0.16, 0.84, 0.38, 0.38, "92,40,200", 0.25 * up, 3.1], [0.68, 0.92, 0.28, 0.28, "20,120,170", 0.10 * up, 4.4]].forEach(function (o) {
      var x = (o[0] + 0.04 * Math.sin(t * 0.7 + o[6])) * W, y = (o[1] + 0.04 * Math.cos(t * 0.7 + o[6])) * H, r = 1.5;
      S.save(); S.translate(x, y); S.scale(o[2] * W * r, o[3] * H * r);
      var g = S.createRadialGradient(0, 0, 0, 0, 0, 1);
      for (var k = 0; k <= 8; k++) g.addColorStop(k / 8, "rgba(" + o[4] + "," + (o[5] * (Math.exp(-3.6 * k * k / 64) - Math.exp(-3.6)) / (1 - Math.exp(-3.6))).toFixed(4) + ")");
      S.fillStyle = g; S.fillRect(-1, -1, 2, 2); S.restore();
    });
    motes.forEach(function (m) {
      var l = (m.p + t / 9) % 1, a = Math.sin(Math.PI * l) * (0.15 + 0.5 * m.z) * up;
      S.fillStyle = "rgba(190,170,255," + a.toFixed(3) + ")"; S.beginPath();
      S.arc((m.x + 0.015 * Math.sin(TAU * l + m.p * 9)) * W, (m.y * 1.1 - 0.12 * l) * H, (0.7 + 1.6 * m.z) * H / 1080, 0, TAU); S.fill();
    });
    S.globalCompositeOperation = "source-over"; S.fillStyle = S.createPattern(grain, "repeat"); S.fillRect(0, 0, W, H);
  }

  function draw(t) {
    var vw = box.clientWidth, vh = box.clientHeight, d = Math.min(window.devicePixelRatio || 1, 2), W = Math.round(vw * d), H = Math.round(vh * d);
    if (air.width !== W || air.height !== H) { air.width = sky.width = W; air.height = sky.height = H; }
    var fly = inOut(part(t, FLY, LAND)), leave = part(t, FLY + 0.1, LAND);
    if (leave < 1) drawSky(t, W, H);
    sky.style.opacity = 1 - inOut(leave);

    // From the middle of the screen to the logo in the header, on a slight curve.
    var m = markSvg.getBoundingClientRect(), big = Math.min(vh * 0.4, vw * 0.4, 420);
    var size = big * Math.pow(m.width / big, fly), x = mix(vw / 2, m.left + m.width / 2, fly);
    var y = mix(vh * 0.43, m.top + m.height / 2, fly) - Math.sin(Math.PI * fly) * vh * 0.05, k = size / 122;
    A.setTransform(1, 0, 0, 1, 0, 0); A.clearRect(0, 0, W, H);
    var shine = (1 - fly) * part(t, UNFOLD, 1.2) * (1 + 0.45 * Math.sin(Math.PI * part(t, GLINT, GLINT + 1)));
    if (shine > 0.01) {
      G.setTransform(1, 0, 0, 1, 0, 0); G.clearRect(0, 0, 220, 220);
      G.filter = "blur(14px)"; G.setTransform(0.9, 0, 0, 0.9, 110 - 59 * 0.9, 110 - 61 * 0.9); wing(G, t, 0, false); G.filter = "none";
      var gs = size * 2;
      A.setTransform(d, 0, 0, d, 0, 0); A.globalCompositeOperation = "lighter"; A.globalAlpha = Math.min(1, 0.62 * shine);
      A.drawImage(glow, x - gs / 2, y - gs / 2, gs, gs); A.globalAlpha = 1;
      sparks.forEach(function (s) { // thrown off the feathers as they open
        var q = part(t, UNFOLD + 0.2 + s.d * 0.6, UNFOLD + 1.7 + s.d * 0.6); if (!q || q === 1) return;
        var r = out(q) * s.r * size * 0.95 + size * 0.1, px = x - 29 * k + Math.cos(s.a) * r, py = y + 43 * k + Math.sin(s.a) * r + 6 * Math.sin(q * 4 + s.w);
        A.fillStyle = "rgba(200,182,255," + (Math.sin(Math.PI * Math.sqrt(q)) * 0.8 * (1 - fly)).toFixed(3) + ")";
        A.beginPath(); A.arc(px, py, s.z * size / 300, 0, TAU); A.fill();
      });
      A.globalCompositeOperation = "source-over";
    }
    A.setTransform(d * k, 0, 0, d * k, d * (x - 59 * k), d * (y - 61 * k)); wing(A, t, fly, true);

    // The name: letters rise one by one, then it shrinks into the header beside the Wing.
    var to = word.getBoundingClientRect(), z = mix(Math.min(2.5, vw * 0.5 / to.width), 1, fly);
    name.style.opacity = 1;
    name.style.color = "color-mix(in srgb, #f3f1fb " + Math.round(100 * (1 - fly)) + "%, " + getComputedStyle(root).getPropertyValue("--text") + ")";
    name.style.transform = "translate(" + (mix(vw / 2 - to.width * z / 2, to.left, fly)) + "px," + (mix(vh * 0.43 + big * 0.62, to.top, fly) - Math.sin(Math.PI * fly) * vh * 0.05) + "px) scale(" + z + ")";
    [].forEach.call(name.children, function (c, i) {
      var q = out(part(t, 1.0 + i * 0.045, 1.55 + i * 0.045)); c.style.opacity = q; c.style.transform = q < 1 ? "translateY(" + (1 - q) * 14 + "px)" : "none";
    });
    if (t >= FLY + 0.5) root.classList.add("intro-out");
    if (t >= LAND) root.classList.add("intro-landed");
  }

  var t0 = 0, skip = 0, over = false;
  function finish() {
    if (over) return;
    over = true; box.remove(); root.classList.remove("intro", "intro-out", "intro-landed");
    removeEventListener("keydown", jump, true);
  }
  function now(ts) { return (ts - t0) / 1000 + skip; }
  function jump(e) {
    if (e && e.type === "keydown" && (e.ctrlKey || e.altKey || e.metaKey)) return; // browser shortcuts keep working
    if (e) { e.preventDefault(); e.stopPropagation(); }
    var t = t0 ? now(performance.now()) : 0;
    if (t < FLY) skip += Math.max(FLY, 0) - t;
  }
  box.addEventListener("pointerdown", jump); addEventListener("keydown", jump, true);
  function step(ts) {
    if (over) return;
    if (!t0) t0 = ts;
    var t = now(ts);
    try { if (t < END) draw(t); } catch (e) { t = END; }
    if (t >= END) return finish();
    requestAnimationFrame(step);
  }
  window.__introDone = finish; // index.html's safety net
  // Wait for the font, briefly, so the name doesn't change shape halfway.
  Promise.race([document.fonts ? document.fonts.load("800 28px Inter") : 0, new Promise(function (r) { setTimeout(r, 400); })])
    .catch(function () {}).then(function () { requestAnimationFrame(step); });
})();
