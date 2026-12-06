export function createCanvasScene(canvas) {
  const ctx = canvas.getContext("2d", { alpha: false });
  if (!ctx) throw new Error("Canvas 2D context unavailable");

  // Worker-safe offscreen surface factory (HTMLCanvasElement on main thread, OffscreenCanvas in worker).
  function makeSurface(width, height) {
    if (canvas.ownerDocument) {
      const el = canvas.ownerDocument.createElement("canvas");
      el.width = width;
      el.height = height;
      return el;
    }
    return new OffscreenCanvas(width, height);
  }

  // Reuse two city-light sprites. Only their projected position and brightness change.
  function cityLight(hot) {
    const size = hot ? 64 : 14;
    const sprite = makeSurface(size, size);
    const center = size / 2;
    const light = sprite.getContext("2d");
    if (hot) {
      const halo = light.createRadialGradient(center, center, 0, center, center, 6 * 5.2);
      halo.addColorStop(0, "rgba(255, 210, 125, 0.75)");
      halo.addColorStop(0.5, "rgba(245, 166, 35, 0.25)");
      halo.addColorStop(1, "rgba(245, 166, 35, 0)");
      light.fillStyle = halo;
      light.fillRect(0, 0, size, size);
    }
    light.fillStyle = hot ? "#ffe09b" : "rgba(245, 166, 35, 0.9)";
    light.beginPath();
    light.arc(center, center, 6, 0, Math.PI * 2);
    light.fill();
    return sprite;
  }
  const warmLight = cityLight(false);
  const brightLight = cityLight(true);

  // Pre-rendered radial glow sprites reused across scenes (zero per-frame CanvasGradient allocations).
  function makeRadialGlowSprite(stops) {
    const size = 192;
    const half = size / 2;
    const sprite = makeSurface(size, size);
    const gCtx = sprite.getContext("2d");
    const grad = gCtx.createRadialGradient(half, half, 0, half, half, half);
    for (const [offset, color] of stops) grad.addColorStop(offset, color);
    gCtx.fillStyle = grad;
    gCtx.fillRect(0, 0, size, size);
    return sprite;
  }
  const cubeGlowSprite = makeRadialGlowSprite([
    [0, "rgba(255, 220, 145, 0.65)"],
    [0.32, "rgba(245, 166, 35, 0.24)"],
    [1, "rgba(5, 7, 11, 0)"],
  ]);
  const hubGlowSprite = makeRadialGlowSprite([
    [0, "rgba(255, 214, 130, 0.50)"],
    [0.4, "rgba(245, 166, 35, 0.14)"],
    [1, "rgba(5, 7, 11, 0)"],
  ]);
  const fieldGlowSprite = makeRadialGlowSprite([
    [0, "rgba(245, 166, 35, 0.14)"],
    [1, "rgba(5, 7, 11, 0)"],
  ]);

  // Cached offscreen architectural grid (rebuilt only on viewport resize).
  const gridCache = { surface: null, w: 0, h: 0, dpr: 0 };
  function getGridBackdrop(w, h, dpr) {
    if (gridCache.surface && gridCache.w === w && gridCache.h === h && gridCache.dpr === dpr) {
      return gridCache.surface;
    }
    const surface = makeSurface(w, h);
    const gCtx = surface.getContext("2d", { alpha: false });
    gCtx.fillStyle = "#05070b";
    gCtx.fillRect(0, 0, w, h);
    const step = 48 * dpr;
    gCtx.strokeStyle = "rgba(180, 196, 220, 0.028)";
    gCtx.lineWidth = 1;
    gCtx.beginPath();
    for (let x = 0; x < w; x += step) {
      gCtx.moveTo(x, 0);
      gCtx.lineTo(x, h);
    }
    for (let y = 0; y < h; y += step) {
      gCtx.moveTo(0, y);
      gCtx.lineTo(w, y);
    }
    gCtx.stroke();
    gridCache.surface = surface;
    gridCache.w = w;
    gridCache.h = h;
    gridCache.dpr = dpr;
    return surface;
  }

  // Cached offscreen globe aura + sphere + crescent rim stroke (rebuilt only when R or dpr changes).
  const globeCache = { auraCanvas: null, rimCanvas: null, rKey: 0, dpr: 0, half: 0 };
  function getGlobeSprites(R, dpr) {
    const rKey = Math.round(R);
    if (globeCache.auraCanvas && globeCache.rKey === rKey && globeCache.dpr === dpr) {
      return globeCache;
    }
    const half = Math.ceil(R * 1.52);
    const dim = Math.max(4, half * 2);
    const auraCanvas = makeSurface(dim, dim);
    const aCtx = auraCanvas.getContext("2d");
    const rimAura = aCtx.createRadialGradient(
      half - R * 0.38,
      half - R * 0.34,
      R * 0.55,
      half,
      half,
      R * 1.48
    );
    rimAura.addColorStop(0, "rgba(180, 205, 240, 0.16)");
    rimAura.addColorStop(0.55, "rgba(245, 166, 35, 0.10)");
    rimAura.addColorStop(1, "rgba(5, 7, 11, 0)");
    aCtx.fillStyle = rimAura;
    aCtx.beginPath();
    aCtx.arc(half, half, R * 1.48, 0, Math.PI * 2);
    aCtx.fill();

    const sph = aCtx.createRadialGradient(half - R * 0.55, half - R * 0.52, R * 0.08, half, half, R);
    sph.addColorStop(0, "rgba(44, 58, 82, 0.85)");
    sph.addColorStop(0.52, "rgba(11, 16, 26, 0.94)");
    sph.addColorStop(1, "rgba(5, 7, 11, 0.98)");
    aCtx.fillStyle = sph;
    aCtx.beginPath();
    aCtx.arc(half, half, R, 0, Math.PI * 2);
    aCtx.fill();

    const rimCanvas = makeSurface(dim, dim);
    const rCtx = rimCanvas.getContext("2d");
    const rimStroke = rCtx.createLinearGradient(half - R, half - R, half + R * 0.8, half + R * 0.8);
    rimStroke.addColorStop(0, "rgba(235, 244, 255, 0.88)");
    rimStroke.addColorStop(0.38, "rgba(245, 166, 35, 0.45)");
    rimStroke.addColorStop(1, "rgba(245, 166, 35, 0.14)");
    rCtx.strokeStyle = rimStroke;
    rCtx.lineWidth = 1.8 * dpr;
    rCtx.beginPath();
    rCtx.arc(half, half, R, 0, Math.PI * 2);
    rCtx.stroke();

    globeCache.auraCanvas = auraCanvas;
    globeCache.rimCanvas = rimCanvas;
    globeCache.rKey = rKey;
    globeCache.dpr = dpr;
    globeCache.half = half;
    return globeCache;
  }

  // Pre-generate realistic clustered golden city-light points on sphere continents
  const clusterCenters = [
    { lat: 48, lon: 14, spread: 24, count: 48 },   // Europe
    { lat: 38, lon: -95, spread: 28, count: 44 },  // North America
    { lat: 31, lon: 112, spread: 26, count: 46 },  // East Asia
    { lat: 21, lon: 78, spread: 20, count: 32 },   // South Asia
    { lat: -22, lon: -46, spread: 18, count: 24 }, // South America
    { lat: 5, lon: 22, spread: 22, count: 22 },    // Africa
  ];
  const cityDots = [];
  let seed = 1337;
  const nextRand = () => {
    seed = (seed * 16807) % 2147483647;
    return (seed - 1) / 2147483646;
  };
  for (const c of clusterCenters) {
    for (let i = 0; i < c.count; i += 1) {
      const a = nextRand() * Math.PI * 2;
      const r = Math.pow(nextRand(), 0.72) * c.spread;
      const lat = ((c.lat + Math.sin(a) * r * 0.7) * Math.PI) / 180;
      const lon = ((c.lon + Math.cos(a) * r) * Math.PI) / 180;
      cityDots.push({
        x: Math.sin(lon) * Math.cos(lat),
        y: Math.sin(lat),
        z: Math.cos(lon) * Math.cos(lat),
        size: 0.9 + Math.pow(nextRand(), 2.2) * 2.4,
        phase: nextRand() * Math.PI * 2,
        sprite: nextRand() > 0.78 ? brightLight : warmLight,
      });
    }
  }

  const drawGlobe2d = (elapsed, cx, cy, R, dpr, mouseX) => {
    const sprites = getGlobeSprites(R, dpr);

    // Tilted orbital ring behind globe
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(-0.34 + mouseX * 0.06);
    ctx.strokeStyle = "rgba(245, 166, 35, 0.22)";
    ctx.lineWidth = 1.1 * dpr;
    ctx.setLineDash([4 * dpr, 6 * dpr]);
    ctx.beginPath();
    ctx.ellipse(0, 0, R * 1.36, R * 0.42, 0, 0, Math.PI * 2);
    ctx.stroke();
    ctx.setLineDash([]);
    const pktA = elapsed * 0.9;
    ctx.fillStyle = "#ffd07a";
    ctx.beginPath();
    ctx.arc(Math.cos(pktA) * R * 1.36, Math.sin(pktA) * R * 0.42, 2.8 * dpr, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();

    // Cached aura + obsidian sphere fill (1 blit instead of 2 per-frame radial gradients)
    ctx.drawImage(sprites.auraCanvas, cx - sprites.half, cy - sprites.half);

    // Clip inside sphere for batched lat/lon wireframe + city lights
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, Math.max(0, R - 1), 0, Math.PI * 2);
    ctx.clip();

    ctx.strokeStyle = "rgba(155, 175, 210, 0.11)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let i = -3; i <= 3; i += 1) {
      const yOff = (i / 4) * R;
      const rx = Math.sqrt(Math.max(0, R * R - yOff * yOff));
      ctx.moveTo(cx + rx, cy + yOff);
      ctx.ellipse(cx, cy + yOff, rx, rx * 0.18, 0, 0, Math.PI * 2);
    }
    for (let i = 0; i < 6; i += 1) {
      const ang = (i / 6) * Math.PI + elapsed * 0.14;
      const rx = Math.abs(Math.cos(ang)) * R;
      ctx.moveTo(cx + rx, cy);
      ctx.ellipse(cx, cy, rx, R, 0, 0, Math.PI * 2);
    }
    ctx.stroke();

    // Golden city-light clusters rotating smoothly
    const spin = elapsed * 0.18 + mouseX * 0.35;
    const sinSpin = Math.sin(spin);
    const cosSpin = Math.cos(spin);
    for (const dot of cityDots) {
      const z = dot.z * cosSpin - dot.x * sinSpin;
      if (z < -0.05) continue;
      const x = cx + (dot.x * cosSpin + dot.z * sinSpin) * R;
      const y = cy - dot.y * R * 0.92;
      const twinkle = 0.72 + 0.28 * Math.sin(elapsed * 2.4 + dot.phase);
      ctx.globalAlpha = Math.min(1, (0.25 + z * 0.8) * twinkle);
      const width = (dot.sprite.width * dot.size * dpr) / 6;
      ctx.drawImage(dot.sprite, x - width / 2, y - width / 2, width, width);
    }
    ctx.restore();

    // Cached crescent rim light stroke
    ctx.drawImage(sprites.rimCanvas, cx - sprites.half, cy - sprites.half);
  };

  const drawLayeredCube2d = (elapsed, cx, cy, size, dpr, mouseX) => {
    const rot = 0.78 + Math.sin(elapsed * 0.35) * 0.22 + mouseX * 0.25;
    const cosRot = Math.cos(rot);
    const sinRot = Math.sin(rot);
    const proj = (x, y, z) => {
      const rx = x * cosRot - z * sinRot;
      const rz = x * sinRot + z * cosRot;
      return [cx + rx * size, cy + y * size * 0.78 + rz * size * 0.38];
    };

    // Pre-rendered golden radial core bloom
    const glowR = size * 1.15;
    ctx.drawImage(cubeGlowSprite, cx - glowR, cy - glowR, glowR * 2, glowR * 2);

    // 3 stacked translucent glass planes
    for (const yLvl of [0.55, 0.0, -0.55]) {
      const corners = [
        proj(-0.78, yLvl, -0.78),
        proj(0.78, yLvl, -0.78),
        proj(0.78, yLvl, 0.78),
        proj(-0.78, yLvl, 0.78),
      ];
      ctx.beginPath();
      ctx.moveTo(corners[0][0], corners[0][1]);
      for (let i = 1; i < 4; i += 1) ctx.lineTo(corners[i][0], corners[i][1]);
      ctx.closePath();
      ctx.fillStyle = yLvl === 0 ? "rgba(245, 166, 35, 0.14)" : "rgba(160, 185, 220, 0.05)";
      ctx.fill();
      ctx.strokeStyle = yLvl === 0 ? "rgba(255, 208, 122, 0.72)" : "rgba(165, 185, 215, 0.30)";
      ctx.lineWidth = 1.1 * dpr;
      ctx.stroke();
    }

    // Batched vertical wireframe edges connecting top & bottom
    ctx.strokeStyle = "rgba(180, 196, 220, 0.22)";
    ctx.beginPath();
    for (const [x, z] of [[-0.78, -0.78], [0.78, -0.78], [0.78, 0.78], [-0.78, 0.78]]) {
      const a = proj(x, -0.55, z);
      const b = proj(x, 0.55, z);
      ctx.moveTo(a[0], a[1]);
      ctx.lineTo(b[0], b[1]);
    }
    ctx.stroke();

    // Bright center light shaft & diamond core
    const topC = proj(0, -0.75, 0);
    const botC = proj(0, 0.75, 0);
    ctx.strokeStyle = "rgba(255, 212, 128, 0.55)";
    ctx.lineWidth = 1.6 * dpr;
    ctx.beginPath();
    ctx.moveTo(topC[0], topC[1]);
    ctx.lineTo(botC[0], botC[1]);
    ctx.stroke();

    ctx.fillStyle = "#ffe5a8";
    ctx.beginPath();
    ctx.arc(cx, cy, 4.5 * dpr, 0, Math.PI * 2);
    ctx.fill();
  };

  const drawConstellation2d = (elapsed, cx, cy, R, dpr) => {
    // Pre-rendered glowing amber square hub aura
    const glowR = R * 0.75;
    ctx.drawImage(hubGlowSprite, cx - glowR, cy - glowR, glowR * 2, glowR * 2);

    const primaryNodes = [];
    const leafNodes = [];
    for (let i = 0; i < 6; i += 1) {
      const a = (i / 6) * Math.PI * 2 + elapsed * 0.16;
      const rad = R * (i % 2 === 0 ? 0.92 : 0.64);
      const nx = cx + Math.cos(a) * rad;
      const ny = cy + Math.sin(a) * rad * 0.62;
      primaryNodes.push({ nx, ny, i });
      for (const dir of [-1, 1]) {
        const la = a + dir * 0.55;
        leafNodes.push({
          nx,
          ny,
          lx: nx + Math.cos(la) * R * 0.38,
          ly: ny + Math.sin(la) * R * 0.28,
        });
      }
    }

    // Batched primary spoke edges
    ctx.strokeStyle = "rgba(245, 166, 35, 0.30)";
    ctx.lineWidth = 1.1 * dpr;
    ctx.beginPath();
    for (const n of primaryNodes) {
      ctx.moveTo(cx, cy);
      ctx.lineTo(n.nx, n.ny);
    }
    ctx.stroke();

    // Batched leaf branch edges
    ctx.strokeStyle = "rgba(155, 175, 210, 0.22)";
    ctx.beginPath();
    for (const l of leafNodes) {
      ctx.moveTo(l.nx, l.ny);
      ctx.lineTo(l.lx, l.ly);
    }
    ctx.stroke();

    // Batched traveling packets
    ctx.fillStyle = "#ffd07a";
    ctx.beginPath();
    for (const n of primaryNodes) {
      const pt = (elapsed * 0.35 + n.i * 0.17) % 1;
      const px = cx + (n.nx - cx) * pt;
      const py = cy + (n.ny - cy) * pt;
      ctx.moveTo(px + 2.2 * dpr, py);
      ctx.arc(px, py, 2.2 * dpr, 0, Math.PI * 2);
    }
    ctx.fill();

    ctx.strokeStyle = "rgba(255, 208, 122, 0.85)";
    ctx.fillStyle = "#f5a623";
    for (const n of primaryNodes) {
      ctx.strokeRect(n.nx - 6 * dpr, n.ny - 6 * dpr, 12 * dpr, 12 * dpr);
      ctx.fillRect(n.nx - 2.2 * dpr, n.ny - 2.2 * dpr, 4.4 * dpr, 4.4 * dpr);
    }

    ctx.strokeStyle = "rgba(180, 196, 220, 0.52)";
    ctx.fillStyle = "#ffd07a";
    for (const l of leafNodes) {
      ctx.strokeRect(l.lx - 4 * dpr, l.ly - 4 * dpr, 8 * dpr, 8 * dpr);
      ctx.fillRect(l.lx - 1.5 * dpr, l.ly - 1.5 * dpr, 3 * dpr, 3 * dpr);
    }

    ctx.strokeStyle = "#ffd07a";
    ctx.lineWidth = 1.6 * dpr;
    ctx.strokeRect(cx - 16 * dpr, cy - 16 * dpr, 32 * dpr, 32 * dpr);
    ctx.fillStyle = "#f5a623";
    ctx.fillRect(cx - 7 * dpr, cy - 7 * dpr, 14 * dpr, 14 * dpr);
  };

  let renderedScene = null;
  let renderedWidth = 0;
  let renderedHeight = 0;
  let outgoingFrame = null;

  return ({ elapsed, mouseX, mouseY, pulse, blend }, { w, h, dpr, scene }) => {
    const sameSize = renderedWidth === w && renderedHeight === h;
    if (blend >= 1 || !sameSize) {
      outgoingFrame = null;
    } else if (scene !== renderedScene) {
      // Copy the last composited frame once so the worker only draws one scene per frame.
      outgoingFrame ??= makeSurface(w, h);
      outgoingFrame.getContext("2d", { alpha: false }).drawImage(canvas, 0, 0);
    }

    ctx.save();
    ctx.drawImage(getGridBackdrop(w, h, dpr), 0, 0);

    const cx = w * (w < h ? 0.55 : 0.78) + mouseX * 14 * dpr;
    const cy = h * 0.38 - mouseY * 10 * dpr;
    const baseR = Math.min(w, h) * 0.34;

    if (scene === 0) {
      drawGlobe2d(elapsed, cx, cy, baseR, dpr, mouseX);
    } else if (scene === 1 || scene === 4) {
      drawLayeredCube2d(elapsed, cx, h * 0.48, baseR * 0.62, dpr, mouseX);
    } else if (scene === 3) {
      drawConstellation2d(elapsed, w * (w < h ? 0.55 : 0.72), h * 0.48, baseR * 0.78, dpr);
    } else {
      // Precision telemetry field for Analysis
      for (let i = 1; i <= 4; i += 1) {
        ctx.strokeStyle = `rgba(180, 196, 220, ${0.14 - i * 0.025})`;
        ctx.beginPath();
        ctx.arc(cx, h * 0.48, baseR * (i * 0.32), 0, Math.PI * 2);
        ctx.stroke();
      }
      const fR = baseR * 1.1;
      ctx.drawImage(fieldGlowSprite, cx - fR, h * 0.48 - fR, fR * 2, fR * 2);
    }

    if (pulse > 0.01) {
      ctx.strokeStyle = `rgba(255, 208, 122, ${pulse * 0.55})`;
      ctx.lineWidth = 2 * dpr;
      ctx.beginPath();
      ctx.arc(cx, h * 0.48, (1 - pulse) * Math.max(w, h) * 0.6, 0, Math.PI * 2);
      ctx.stroke();
    }

    if (outgoingFrame) {
      ctx.globalAlpha = 1 - blend * blend * (3 - 2 * blend);
      ctx.drawImage(outgoingFrame, 0, 0);
    }
    ctx.restore();
    renderedScene = scene;
    renderedWidth = w;
    renderedHeight = h;
  };
}
