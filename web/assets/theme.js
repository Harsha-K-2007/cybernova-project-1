/* Shared chrome: the film grain, and the header's sign-out button. Loaded by every page. */
(function () {
  var still = matchMedia("(prefers-reduced-motion:reduce)").matches;

  // ---- film grain over the whole page ----
  var cv = document.createElement("canvas");
  cv.id = "grain"; cv.setAttribute("aria-hidden", "true");
  document.addEventListener("DOMContentLoaded", function () { document.body.appendChild(cv); });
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
  function frame(now) {
    if (now - lastN > 90) {
      lastN = now; noise();
      ctx.fillStyle = ctx.createPattern(tile, "repeat");
      ctx.fillRect(0, 0, cv.width, cv.height);
    }
    if (!still) requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
})();
