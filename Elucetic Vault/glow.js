/* The purple light behind Elucetic. A CSS gradient this wide and this dark has
 * fewer shades than the screen has room for, so its steps show as rings. Here the
 * graphics card works the light out exactly, and noise of one shade at most spreads
 * every step until no edge is left. Without WebGL 2 the CSS gradient stays. */
(function () {
  "use strict";
  var FRAG = "#version 300 es\nprecision highp float; precision highp int; out vec4 o;" +
    "uniform vec2 size; uniform vec3 top, bottom; uniform vec4 place[5], light[5]; uniform uint seed;" +
    "uvec3 noise(uvec3 v){v=v*1664525u+1013904223u;v.x+=v.y*v.z;v.y+=v.z*v.x;v.z+=v.x*v.y;v^=v>>16u;v.x+=v.y*v.z;v.y+=v.z*v.x;v.z+=v.x*v.y;return v;}" +
    "void main(){ vec2 p=vec2(gl_FragCoord.x,size.y-gl_FragCoord.y); vec3 c=mix(top,bottom,p.y/size.y);" +
    " for(int i=0;i<5;i++){ float q=1.-min(1.,length((p-place[i].xy)/max(place[i].zw,1.))); c=mix(c,light[i].rgb,light[i].a*q*q*(3.-2.*q)); }" +
    " vec3 a=vec3(noise(uvec3(gl_FragCoord.xy,seed)))/4294967295., b=vec3(noise(uvec3(gl_FragCoord.xy,seed+7919u)))/4294967295.;" +
    " o=vec4(c+(a+b-1.)/255.,1.); }";

  // Returns draw(width, height, top, bottom, lights, seed), or null without WebGL 2.
  // Colours are [r, g, b] from 0 to 255; a light is [x, y, radius x, radius y, colour, strength], in pixels.
  window.eluceticGlow = function (canvas) {
    var g = canvas.getContext("webgl2", { alpha: false, antialias: false, depth: false, powerPreference: "low-power" });
    if (!g) return null;
    var prog = g.createProgram();
    [[g.VERTEX_SHADER, "#version 300 es\nvoid main(){gl_Position=vec4(vec2(gl_VertexID%2*4-1,gl_VertexID/2*4-1),0,1);}"], [g.FRAGMENT_SHADER, FRAG]].forEach(function (s) {
      var sh = g.createShader(s[0]); g.shaderSource(sh, s[1]); g.compileShader(sh); g.attachShader(prog, sh);
    });
    g.linkProgram(prog);
    if (!g.getProgramParameter(prog, g.LINK_STATUS)) return null;
    g.useProgram(prog); g.disable(g.DITHER);
    var at = {}; ["size", "top", "bottom", "place", "light", "seed"].forEach(function (n) { at[n] = g.getUniformLocation(prog, n); });
    return function (w, h, top, bottom, lights, seed) {
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
      var place = new Float32Array(20), light = new Float32Array(20);
      lights.forEach(function (l, i) { place.set(l.slice(0, 4), i * 4); light.set([l[4][0] / 255, l[4][1] / 255, l[4][2] / 255, l[5]], i * 4); });
      g.viewport(0, 0, w, h); g.uniform2f(at.size, w, h); g.uniform1ui(at.seed, seed || 0);
      g.uniform3f(at.top, top[0] / 255, top[1] / 255, top[2] / 255); g.uniform3f(at.bottom, bottom[0] / 255, bottom[1] / 255, bottom[2] / 255);
      g.uniform4fv(at.place, place); g.uniform4fv(at.light, light);
      g.drawArrays(g.TRIANGLES, 0, 3);
    };
  };

  // The page's own background, in the colours --bg, --glow and --glow2. The script tag says where the lights are, as in
  // the page's CSS gradients: data-lights="x y radius-x radius-y, ...", x and y from 0 to 1, the radii in CSS pixels.
  var canvas, draw, lights = document.currentScript.dataset.lights.split(",").map(function (l) { return l.trim().split(/\s+/).map(Number); });
  function colour(name) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    if (v[0] === "#") return [1, 3, 5].map(function (i) { return parseInt(v.slice(i, i + 2), 16); }).concat(1);
    return v.match(/[\d.]+/g).map(Number);
  }
  function paint() {
    var r = canvas.getBoundingClientRect(), d = window.devicePixelRatio || 1, w = Math.round(r.width * d), h = Math.round(r.height * d);
    if (!w || !h) return;
    var bg = colour("--bg");
    draw(w, h, bg, bg, lights.map(function (l, i) {
      var c = colour("--glow" + (i ? i + 1 : "")); return [w * l[0], h * l[1], l[2] * 0.7 * d, l[3] * 0.7 * d, c, c[3]]; // the gradients end at 70%
    }));
  }
  function start() {
    if (canvas) canvas.remove();
    canvas = document.createElement("canvas"); canvas.className = "glow"; canvas.setAttribute("aria-hidden", "true");
    try { draw = window.eluceticGlow(canvas); } catch (e) { draw = null; }
    if (!draw) return;
    document.body.prepend(canvas);
    canvas.addEventListener("webglcontextlost", function () { canvas.remove(); setTimeout(start, 1000); }, { once: true }); // e.g. a graphics driver update
    paint();
  }
  start();
  if (!draw) return;
  addEventListener("resize", function () { if (canvas.isConnected) paint(); });
  new MutationObserver(function () { if (canvas.isConnected) paint(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
})();
