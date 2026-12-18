/* Shared chrome for every CyberNova page: the film grain, and the header nav. */
(function () {
  var still = matchMedia("(prefers-reduced-motion:reduce)").matches;

  /* ---- film grain over the whole page ---- */
  var cv = document.createElement("canvas");
  cv.id = "grain"; cv.setAttribute("aria-hidden", "true");
  var ctx = cv.getContext("2d");
  var tile = document.createElement("canvas"), tc = tile.getContext("2d");
  tile.width = tile.height = 160;
  var img = tc.createImageData(160, 160);
  function noise() {
    var d = img.data;
    for (var i = 0; i < d.length; i += 4) { var v = Math.random() * 255 | 0; d[i] = d[i + 1] = d[i + 2] = v; d[i + 3] = 255; }
    tc.putImageData(img, 0, 0);
  }
  function size() { cv.width = innerWidth; cv.height = innerHeight; }
  size(); addEventListener("resize", size);
  var lastN = 0;
  function grainFrame(now) {
    if (now - lastN > 90) {
      lastN = now; noise();
      ctx.fillStyle = ctx.createPattern(tile, "repeat");
      ctx.fillRect(0, 0, cv.width, cv.height);
    }
    if (!still) requestAnimationFrame(grainFrame);
  }

  /* ---- header nav ----
     Each link becomes a raised tile holding two copies of its label: the visible one rolls
     up out of sight on hover while the second rolls in over a white circle that grows from
     below. A small dot springs across to whichever item is the page you are on. */
  var bar = null, dot = null, raf = 0, last = 0;
  var at = { x: 0, y: 0, v: 0, alpha: 0 };

  function navItems() {
    if (!bar) return [];
    return [].filter.call(bar.querySelectorAll(".navitem"), function (el) { return el.offsetParent !== null; });
  }

  function dress() {
    if (!bar) return;
    var all = bar.querySelectorAll("a,button");
    for (var i = 0; i < all.length; i++) {
      var el = all[i];
      if (el.closest("[data-no-nav]")) continue;          // dropdown panels keep their plain look
      el.classList.add("navitem");
      var label = (el.querySelector(".face") || el).textContent.trim();
      if (el.dataset.label !== label || !el.querySelector(".face")) {
        el.dataset.label = label;
        el.textContent = "";
        var fill = document.createElement("span"); fill.className = "fill"; fill.setAttribute("aria-hidden", "true");
        var face = document.createElement("span"); face.className = "face"; face.textContent = label;
        var alt = document.createElement("span"); alt.className = "face-alt"; alt.setAttribute("aria-hidden", "true");
        alt.textContent = label;
        el.appendChild(fill); el.appendChild(face); el.appendChild(alt);
      }
      var w = el.offsetWidth, h = el.offsetHeight;
      if (w && h) {
        el.style.setProperty("--reach", Math.ceil(2 * Math.sqrt((w / 2) * (w / 2) + h * h)) + 2 + "px");
        el.style.setProperty("--roll", (h / 2 + 0.7 * parseFloat(getComputedStyle(el).fontSize)).toFixed(1) + "px");
      }
    }
  }

  function here() {
    var items = navItems();
    for (var i = 0; i < items.length; i++) if (items[i].hasAttribute("aria-current")) return items[i];
    return null;
  }

  function paint() {
    if (!dot) return;
    var pull = Math.min(2.2, Math.abs(at.v) / 700);
    dot.style.transform = "translate3d(" + at.x.toFixed(1) + "px," + at.y.toFixed(1) + "px,0) scaleX(" + (1 + pull).toFixed(2) + ")";
    dot.style.opacity = at.alpha.toFixed(3);
  }

  function step(now) {
    raf = 0;
    var dt = last ? Math.min(0.05, (now - last) / 1000) : 1 / 60;
    last = now;
    var item = here(), busy = false;
    if (item) {
      var x = item.offsetLeft + item.offsetWidth / 2;
      at.y = item.offsetTop + item.offsetHeight - 6;
      if (at.alpha < 0.02 || still) { at.x = x; at.v = 0; }
      else {
        var k = 360, n = Math.ceil(dt / (1 / 240)), h = dt / n;
        for (var i = 0; i < n; i++) {
          at.v += (-k * (at.x - x) - 2 * 0.75 * Math.sqrt(k) * at.v) * h;
          at.x += at.v * h;
        }
      }
      at.alpha += (1 - at.alpha) * (still ? 1 : 1 - Math.exp(-dt / 0.1));
      busy = Math.abs(at.x - x) > 0.05 || Math.abs(at.v) > 0.5 || at.alpha < 0.999;
    } else {
      at.alpha += (0 - at.alpha) * (still ? 1 : 1 - Math.exp(-dt / 0.1));
      if (at.alpha > 0.002) busy = true; else at.alpha = 0;
    }
    paint();
    if (busy) raf = requestAnimationFrame(step);
  }

  function wake() { if (!raf) { last = 0; raf = requestAnimationFrame(step); } }

  function sync() { dress(); wake(); }

  function initNav() {
    bar = document.querySelector(".hdr .right");
    if (!bar) return;
    dot = document.createElement("span");
    dot.className = "navdot";
    dot.setAttribute("aria-hidden", "true");
    bar.appendChild(dot);
    sync();
    addEventListener("resize", sync);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(sync).catch(function () {});
  }

  function start() {
    // the app pages are a flat colour with no texture over it; only the entry pages get grain
    if (!document.body.classList.contains("app")) {
      document.body.appendChild(cv);
      requestAnimationFrame(grainFrame);
    }
    initNav();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();

  // pages call this after they fill in the header from the session
  window.cnNav = { sync: sync };
})();

/* ---- specular button: a light that rides the edge of the glass and leans toward the cursor.
       Ported from the React component to plain JS, drawn with WebGL2 like the original. ---- */
(function () {
  var PAD = 24, TAU = Math.PI * 2;
  var VERTEX = "#version 300 es\nin vec2 aPosition;\nvoid main(){gl_Position=vec4(aPosition,0.0,1.0);}";
  var FRAGMENT = "#version 300 es\n" +
"precision highp float;\n" +
"uniform vec2 uCenter;uniform vec2 uHalf;uniform float uRadius;uniform float uPx;uniform float uSpot;\n" +
"uniform vec2 uEntry;uniform vec3 uLineColor;uniform vec3 uBaseColor;uniform float uIntensity;\n" +
"uniform vec2 uWindow;uniform float uThickness;uniform float uGlow;\n" +
"out vec4 outColor;\n" +
"float roundedBox(vec2 p, vec2 b, float r){vec2 q=abs(p)-b+r;return length(max(q,0.0))+min(max(q.x,q.y),0.0)-r;}\n" +
"float loopPosition(vec2 p, vec2 b, float r){vec2 inner=b-r;float arc=1.5707963*r;float quarter=inner.x+inner.y+arc;\n" +
" vec2 a=abs(p);vec2 q=a-inner;\n" +
" float s=q.x>0.0&&q.y>0.0?inner.y+atan(q.y,q.x)*r:(q.x>q.y?min(a.y,inner.y):inner.y+arc+inner.x-min(a.x,inner.x));\n" +
" if(p.x<0.0)s=p.y>=0.0?2.0*quarter-s:2.0*quarter+s;else if(p.y<0.0)s=4.0*quarter-s;\n" +
" return s/max(4.0*quarter,0.0001);}\n" +
"float lobe(float position,float center){float gap=abs(fract(position-center+0.5)-0.5);\n" +
" return 1.0-smoothstep(uWindow.x,uWindow.x+uWindow.y,gap);}\n" +
"void main(){vec2 p=gl_FragCoord.xy-uCenter;float d=roundedBox(p,uHalf,uRadius);\n" +
" float position=loopPosition(p,uHalf,uRadius);float key=lobe(position,uSpot);float back=lobe(position,uSpot+0.5);\n" +
" float streak=key+back*0.45;float width=max(uThickness*uPx*mix(1.0,max(key,back),0.6),0.35);\n" +
" float band=smoothstep(-width-0.6,-width+0.6,d)*(1.0-smoothstep(-0.6,0.6,d));\n" +
" float hair=smoothstep(-uPx-0.6,-uPx+0.6,d)*(1.0-smoothstep(-0.6,0.6,d));\n" +
" float inside=1.0-smoothstep(-0.6,0.6,d);vec2 pool=(p-uEntry)/(uHalf.y*vec2(1.6,1.1));\n" +
" float glow=streak*0.2*exp(-abs(d+width*0.5)/(5.0*uPx))+inside*0.08*exp(-dot(pool,pool));\n" +
" float light=clamp((band*streak+glow*uGlow)*uIntensity,0.0,1.0);\n" +
" vec4 base=vec4(uBaseColor,1.0)*hair*0.6;\n" +
" outColor=vec4(uLineColor,1.0)*light+base*(1.0-light);}";
  var NAMES = ["uCenter","uHalf","uRadius","uPx","uSpot","uEntry","uLineColor","uBaseColor","uIntensity","uWindow","uThickness","uGlow"];
  var clamp = function (v, a, b) { return Math.min(b, Math.max(a, v)); };
  var wrap = function (v) { return v - Math.floor(v); };

  function loopPosition(x, y, hx, hy, r) {
    var ix = hx - r, iy = hy - r, arc = (Math.PI / 2) * r, quarter = ix + iy + arc;
    var ax = Math.abs(x), ay = Math.abs(y), qx = ax - ix, qy = ay - iy, s;
    if (qx > 0 && qy > 0) s = iy + Math.atan2(qy, qx) * r;
    else if (qx > qy) s = Math.min(ay, iy);
    else s = iy + arc + ix - Math.min(ax, ix);
    if (x < 0) s = y >= 0 ? 2 * quarter - s : 2 * quarter + s;
    else if (y < 0) s = 4 * quarter - s;
    return wrap(s / Math.max(4 * quarter, 0.0001));
  }

  function rimPoint(position, hx, hy, r) {
    var ix = hx - r, iy = hy - r, arc = (Math.PI / 2) * r, quarter = ix + iy + arc;
    var s = wrap(position) * 4 * quarter, sx = 1, sy = 1;
    if (s > 3 * quarter) { s = 4 * quarter - s; sy = -1; }
    else if (s > 2 * quarter) { s -= 2 * quarter; sx = -1; sy = -1; }
    else if (s > quarter) { s = 2 * quarter - s; sx = -1; }
    var x = ix - (s - iy - arc), y = hy;
    if (s <= iy) { x = hx; y = s; }
    else if (s <= iy + arc) { var a = (s - iy) / Math.max(r, 0.0001); x = ix + Math.cos(a) * r; y = iy + Math.sin(a) * r; }
    return [x * sx, y * sy];
  }

  function compile(gl, type, src) {
    var sh = gl.createShader(type);
    gl.shaderSource(sh, src); gl.compileShader(sh);
    if (gl.getShaderParameter(sh, gl.COMPILE_STATUS)) return sh;
    gl.deleteShader(sh); return null;
  }

  window.cnSpecular = function (el, opt) {
    opt = opt || {};
    var radius = opt.radius || 12, thickness = opt.thickness || 1.2, glowAmt = opt.glow == null ? 1 : opt.glow;
    var idle = opt.idleIntensity == null ? 0.35 : opt.idleIntensity, proximity = opt.proximity || 250;
    var shineSize = opt.shineSize || 10, shineFade = opt.shineFade || 34;
    var line = opt.lineColor || [1, 1, 1], base = opt.baseColor || [0.32, 0.32, 0.32];
    var canvas = document.createElement("canvas");
    canvas.className = "glint"; canvas.setAttribute("aria-hidden", "true");
    var gl = canvas.getContext("webgl2", {alpha: true, premultipliedAlpha: true, antialias: false, depth: false, stencil: false});
    if (!gl) return;
    var vs = compile(gl, gl.VERTEX_SHADER, VERTEX), fs = compile(gl, gl.FRAGMENT_SHADER, FRAGMENT);
    var program = gl.createProgram();
    if (!vs || !fs) return;
    gl.attachShader(program, vs); gl.attachShader(program, fs);
    gl.bindAttribLocation(program, 0, "aPosition"); gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return;
    el.insertBefore(canvas, el.firstChild);
    var u = {};
    for (var i = 0; i < NAMES.length; i++) u[NAMES[i]] = gl.getUniformLocation(program, NAMES[i]);
    var buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);

    var reduce = matchMedia("(prefers-reduced-motion:reduce)").matches;
    var view = {w: 1, h: 1, ratio: 1};
    var ptr = {x: 0, y: 0, known: false};
    var st = {spot: 0, level: 0, press: 0, ready: false};
    var raf = 0, last = 0;

    function corner() { return Math.min(radius, view.w / 2, view.h / 2); }
    function restSpot() {
      var r = corner(), inset = r * (1 - Math.SQRT1_2);
      return loopPosition(inset - view.w / 2, view.h / 2 - inset, view.w / 2, view.h / 2, r);
    }
    function aim() {
      if (!ptr.known) return null;
      var rect = el.getBoundingClientRect();
      var scale = rect.width / view.w || 1, hx = view.w / 2, hy = view.h / 2;
      var x = (ptr.x - rect.left - rect.width / 2) / scale;
      var y = (rect.top + rect.height / 2 - ptr.y) / scale;
      var dist = Math.hypot(Math.max(Math.abs(x) - hx, 0), Math.max(Math.abs(y) - hy, 0));
      var t = clamp(1 - dist / proximity, 0, 1), near = t * t * (3 - 2 * t);
      var nearest = loopPosition(x, y, hx, hy, corner());
      if (dist > 0) return {spot: nearest, near: near};
      var depth = clamp(Math.min(hx - Math.abs(x), hy - Math.abs(y)) / (hy * 0.8), 0, 1);
      var sway = restSpot() - (x / hx) * 0.06 - (y / hy) * 0.02;
      var off = sway - nearest - Math.round(sway - nearest);
      return {spot: wrap(nearest + off * depth * depth * (3 - 2 * depth)), near: near};
    }
    function draw() {
      var sx = canvas.width / (view.w + PAD * 2), sy = canvas.height / (view.h + PAD * 2);
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
      gl.useProgram(program);
      gl.uniform2f(u.uCenter, (PAD + view.w / 2) * sx, (PAD + view.h / 2) * sy);
      gl.uniform2f(u.uHalf, (view.w / 2) * sx, (view.h / 2) * sy);
      gl.uniform1f(u.uRadius, corner() * sx);
      gl.uniform1f(u.uPx, view.ratio);
      var pt = rimPoint(st.spot, view.w / 2, view.h / 2, corner());
      var len = Math.hypot(pt[0], pt[1]);
      var pull = 1 - Math.min(0.35 * (view.h / 2), len) / Math.max(len, 0.0001);
      gl.uniform1f(u.uSpot, st.spot);
      gl.uniform2f(u.uEntry, pt[0] * pull * sx, pt[1] * pull * sy);
      gl.uniform3fv(u.uLineColor, line);
      gl.uniform3fv(u.uBaseColor, base);
      gl.uniform1f(u.uIntensity, st.level + st.press * 0.8);
      gl.uniform2f(u.uWindow, shineSize / 360 + st.press * 0.06, shineFade / 360 + 0.0001);
      gl.uniform1f(u.uThickness, thickness);
      gl.uniform1f(u.uGlow, glowAmt);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
    function frame(now) {
      raf = 0;
      var dt = last ? Math.min(0.05, (now - last) / 1000) : 1 / 60;
      last = now;
      var target = aim(), steering = !!target && target.near > 0;
      if (!st.ready) { st.spot = restSpot(); st.level = idle; st.ready = true; }
      var diff = (steering ? target.spot : restSpot()) - st.spot;
      diff -= Math.round(diff);
      st.spot = wrap(st.spot + diff * (1 - Math.exp(-dt * 8)));
      var level = idle + (1 - idle) * (target ? target.near : 0);
      st.level += (level - st.level) * (1 - Math.exp(-dt * 7));
      st.press *= Math.exp(-dt * 5);
      draw();
      if (Math.abs(diff) > 0.0002 || Math.abs(level - st.level) > 0.001 || st.press > 0.002) raf = requestAnimationFrame(frame);
      else last = 0;
    }
    function wake() { if (!raf) raf = requestAnimationFrame(frame); }
    function measure() {
      view.w = Math.max(1, el.offsetWidth);
      view.h = Math.max(1, el.offsetHeight);
      view.ratio = Math.min(devicePixelRatio || 1, 3);
      canvas.width = Math.max(1, Math.round((view.w + PAD * 2) * view.ratio));
      canvas.height = Math.max(1, Math.round((view.h + PAD * 2) * view.ratio));
      if (st.ready) draw();
      wake();
    }
    new ResizeObserver(measure).observe(el);
    if (!reduce) {
      addEventListener("pointermove", function (e) { ptr.x = e.clientX; ptr.y = e.clientY; ptr.known = true; wake(); }, {passive: true});
      document.documentElement.addEventListener("pointerleave", function () { ptr.known = false; wake(); });
      el.addEventListener("pointerdown", function (e) { ptr.x = e.clientX; ptr.y = e.clientY; ptr.known = true; st.press = 1; wake(); });
    }
    measure();
  };

  function dressBrand() {
    var brand = document.querySelector(".hdr .brand");
    if (brand && !brand.querySelector(".glint")) window.cnSpecular(brand, {radius: 12});
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", dressBrand);
  else dressBrand();
})();

/* ---- permission card for an access request. Ported from the React component to plain JS:
       the folder art, the Allow / Deny pair, and a receipt you can still undo. ---- */
(function () {
  var FOLDER =
    '<svg width="50" height="50" viewBox="0 0 52 52" aria-hidden="true">' +
    '<path fill="currentColor" d="M4 13a5 5 0 015-5h10c4 0 4 5 8 5h16a5 5 0 015 5v21a5 5 0 01-5 5H9a5 5 0 01-5-5Z"/>' +
    '<path fill="#000" opacity=".16" d="M4 13a5 5 0 015-5h10c4 0 4 5 8 5h16a5 5 0 015 5v21a5 5 0 01-5 5H9a5 5 0 01-5-5Z"/>' +
    '<g class="gate__paper">' +
    '<rect x="8" y="16" width="36" height="24" rx="3" fill="#ffefc9" transform="rotate(-4 26 28)"/>' +
    '<rect x="10" y="15" width="33" height="23" rx="3" fill="white" transform="rotate(5 26 27)"/>' +
    '<path d="M15 19h12m-12 3h19" stroke="#cbcbd0" stroke-linecap="round"/></g>' +
    '<path class="gate__lid" fill="currentColor" d="M3 25a4 4 0 014-4h13c4 0 4-3 8-3h17a4 4 0 014 4l-1.6 17a6 6 0 01-6 5H10.6a6 6 0 01-6-5Z"/>' +
    '</svg>';
  var TICK = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4L19 7"/></svg>';
  var CROSS = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 6l12 12M18 6L6 18"/></svg>';
  var UNDO = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 9h11a5 5 0 010 10h-4"/><path d="M8 5L4 9l4 4"/></svg>';

  var esc = function (s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
    });
  };

  /* opts: title, description, allowed (receipt line), denied (receipt line),
     grace (ms before the decision is sent), commit(decision) -> Promise, onError(msg) */
  window.cnGate = function (opts) {
    var el = document.createElement("div");
    el.className = "gate";
    el.setAttribute("role", "group");
    el.innerHTML =
      '<div class="gate__head">' +
        '<div class="gate__art">' + FOLDER + '<span class="gate__seal"></span></div>' +
        '<div class="gate__copy" role="status" aria-atomic="true">' +
          '<div class="gate__title"></div><div class="gate__desc"></div>' +
        '</div>' +
        '<button type="button" class="gate__undo" aria-label="Undo decision">' + UNDO + '</button>' +
      '</div>' +
      '<div class="gate__clip"><div class="gate__actions">' +
        '<button type="button" class="gate__deny">Deny</button>' +
        '<button type="button" class="gate__allow">Allow</button>' +
      '</div></div>';
    var q = function (s) { return el.querySelector(s); };
    var title = q(".gate__title"), desc = q(".gate__desc"), seal = q(".gate__seal");
    var clip = q(".gate__clip"), undo = q(".gate__undo");
    title.textContent = opts.title || "";
    desc.textContent = opts.description || "";
    var timer = 0, settled = null, done = false;

    function openHeight() { clip.style.height = clip.scrollHeight + "px"; }
    function fold(shut) {
      openHeight();
      requestAnimationFrame(function () {
        clip.style.opacity = shut ? "0" : "1";
        clip.style.height = shut ? "0px" : clip.scrollHeight + "px";
      });
    }

    function receipt(decision) {
      settled = decision;
      el.setAttribute("data-settled", "");
      seal.style.background = decision === "allow" ? "#149766" : "#df554e";
      seal.innerHTML = decision === "allow" ? TICK : CROSS;
      title.textContent = decision === "allow" ? "Access allowed" : "Access denied";
      desc.textContent = decision === "allow" ? (opts.allowed || "Granted") : (opts.denied || "No access granted");
      fold(true);
      undo.focus({preventScroll: true});
    }

    function send() {
      timer = 0;
      undo.remove();
      done = true;
      Promise.resolve(opts.commit(settled)).catch(function (x) {
        if (opts.onError) opts.onError(x && x.message ? x.message : String(x));
      });
    }

    function decide(decision) {
      if (settled || done) return;
      receipt(decision);
      timer = setTimeout(send, opts.grace == null ? 5000 : opts.grace);
    }

    q(".gate__allow").addEventListener("click", function () { decide("allow"); });
    q(".gate__deny").addEventListener("click", function () { decide("deny"); });
    undo.addEventListener("click", function () {
      if (!timer) return;
      clearTimeout(timer); timer = 0; settled = null;
      el.removeAttribute("data-settled");
      title.textContent = opts.title || "";
      desc.textContent = opts.description || "";
      fold(false);
      q(".gate__allow").focus({preventScroll: true});
    });

    requestAnimationFrame(openHeight);
    return el;
  };
  window.cnGateEscape = esc;
})();
