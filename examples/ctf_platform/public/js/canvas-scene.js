export function createCanvasScene(canvas) {
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas 2D context unavailable");

  // Reuse two city-light sprites. Only their projected position and brightness change.
  function cityLight(hot) {
    const size = hot ? 64 : 14;
    let sprite;
    if (canvas.ownerDocument) {
      sprite = canvas.ownerDocument.createElement("canvas");
      sprite.width = sprite.height = size;
    } else {
      sprite = new OffscreenCanvas(size, size);
    }
    const center = sprite.width / 2;
    const light = sprite.getContext("2d");
    if (hot) {
      const halo = light.createRadialGradient(center, center, 0, center, center, 6 * 5.2);
      halo.addColorStop(0, "rgba(255, 210, 125, 0.75)");
      halo.addColorStop(0.5, "rgba(245, 166, 35, 0.25)");
      halo.addColorStop(1, "rgba(245, 166, 35, 0)");
      light.fillStyle = halo;
      light.fillRect(0, 0, sprite.width, sprite.height);
    }
    light.fillStyle = hot ? "#ffe09b" : "rgba(245, 166, 35, 0.9)";
    light.beginPath();
    light.arc(center, center, 6, 0, Math.PI * 2);
    light.fill();
    return sprite;
  }
  const warmLight = cityLight(false);
  const brightLight = cityLight(true);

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
    // Cool silver-white upper-left outer crescent aura + warm amber right glow
    const rimAura = ctx.createRadialGradient(cx - R * 0.38, cy - R * 0.34, R * 0.55, cx, cy, R * 1.48);
    rimAura.addColorStop(0, "rgba(180, 205, 240, 0.16)");
    rimAura.addColorStop(0.55, "rgba(245, 166, 35, 0.10)");
    rimAura.addColorStop(1, "rgba(5, 7, 11, 0)");
    ctx.fillStyle = rimAura;
    ctx.beginPath();
    ctx.arc(cx, cy, R * 1.48, 0, Math.PI * 2);
    ctx.fill();

    // Tilted orbital rings behind globe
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

    // Obsidian sphere fill with crescent rim shading
    const sph = ctx.createRadialGradient(cx - R * 0.55, cy - R * 0.52, R * 0.08, cx, cy, R);
    sph.addColorStop(0, "rgba(44, 58, 82, 0.85)");
    sph.addColorStop(0.52, "rgba(11, 16, 26, 0.94)");
    sph.addColorStop(1, "rgba(5, 7, 11, 0.98)");
    ctx.fillStyle = sph;
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fill();

    // Clip inside sphere for lat/lon wireframe + city lights
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, Math.max(0, R - 1), 0, Math.PI * 2);
    ctx.clip();

    ctx.strokeStyle = "rgba(155, 175, 210, 0.11)";
    ctx.lineWidth = 1;
    for (let i = -3; i <= 3; i += 1) {
      const yOff = (i / 4) * R;
      const rx = Math.sqrt(Math.max(0, R * R - yOff * yOff));
      ctx.beginPath();
      ctx.ellipse(cx, cy + yOff, rx, rx * 0.18, 0, 0, Math.PI * 2);
      ctx.stroke();
    }
    for (let i = 0; i < 6; i += 1) {
      const ang = (i / 6) * Math.PI + elapsed * 0.14;
      ctx.beginPath();
      ctx.ellipse(cx, cy, Math.abs(Math.cos(ang)) * R, R, 0, 0, Math.PI * 2);
      ctx.stroke();
    }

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
      const width = dot.sprite.width * dot.size * dpr / 6;
      ctx.drawImage(dot.sprite, x - width / 2, y - width / 2, width, width);
    }
    ctx.restore();

    // Bright crescent rim light stroke on upper-left arc
    const rimStroke = ctx.createLinearGradient(cx - R, cy - R, cx + R * 0.8, cy + R * 0.8);
    rimStroke.addColorStop(0, "rgba(235, 244, 255, 0.88)");
    rimStroke.addColorStop(0.38, "rgba(245, 166, 35, 0.45)");
    rimStroke.addColorStop(1, "rgba(245, 166, 35, 0.14)");
    ctx.strokeStyle = rimStroke;
    ctx.lineWidth = 1.8 * dpr;
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.stroke();
  };

  const drawLayeredCube2d = (elapsed, cx, cy, size, dpr, mouseX) => {
    const rot = 0.78 + Math.sin(elapsed * 0.35) * 0.22 + mouseX * 0.25;
    const proj = (x, y, z) => {
      const rx = x * Math.cos(rot) - z * Math.sin(rot);
      const rz = x * Math.sin(rot) + z * Math.cos(rot);
      return [cx + rx * size, cy + y * size * 0.78 + rz * size * 0.38];
    };

    // Golden radial core bloom
    const glow = ctx.createRadialGradient(cx, cy, 4 * dpr, cx, cy, size * 1.15);
    glow.addColorStop(0, "rgba(255, 220, 145, 0.65)");
    glow.addColorStop(0.32, "rgba(245, 166, 35, 0.24)");
    glow.addColorStop(1, "rgba(5, 7, 11, 0)");
    ctx.fillStyle = glow;
    ctx.beginPath();
    ctx.arc(cx, cy, size * 1.15, 0, Math.PI * 2);
    ctx.fill();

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

    // Vertical wireframe edges connecting top & bottom
    ctx.strokeStyle = "rgba(180, 196, 220, 0.22)";
    for (const [x, z] of [[-0.78, -0.78], [0.78, -0.78], [0.78, 0.78], [-0.78, 0.78]]) {
      const a = proj(x, -0.55, z);
      const b = proj(x, 0.55, z);
      ctx.beginPath();
      ctx.moveTo(a[0], a[1]);
      ctx.lineTo(b[0], b[1]);
      ctx.stroke();
    }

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
    // Nested glowing amber square hub
    const hubGlow = ctx.createRadialGradient(cx, cy, 4 * dpr, cx, cy, R * 0.75);
    hubGlow.addColorStop(0, "rgba(255, 214, 130, 0.50)");
    hubGlow.addColorStop(0.4, "rgba(245, 166, 35, 0.14)");
    hubGlow.addColorStop(1, "rgba(5, 7, 11, 0)");
    ctx.fillStyle = hubGlow;
    ctx.beginPath();
    ctx.arc(cx, cy, R * 0.75, 0, Math.PI * 2);
    ctx.fill();

    for (let i = 0; i < 6; i += 1) {
      const a = (i / 6) * Math.PI * 2 + elapsed * 0.16;
      const rad = R * (i % 2 === 0 ? 0.92 : 0.64);
      const nx = cx + Math.cos(a) * rad;
      const ny = cy + Math.sin(a) * rad * 0.62;

      ctx.strokeStyle = "rgba(245, 166, 35, 0.30)";
      ctx.lineWidth = 1.1 * dpr;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(nx, ny);
      ctx.stroke();

      // Traveling golden packet
      const pt = (elapsed * 0.35 + i * 0.17) % 1;
      ctx.fillStyle = "#ffd07a";
      ctx.beginPath();
      ctx.arc(cx + (nx - cx) * pt, cy + (ny - cy) * pt, 2.2 * dpr, 0, Math.PI * 2);
      ctx.fill();

      // Primary square relay
      ctx.strokeStyle = "rgba(255, 208, 122, 0.85)";
      ctx.strokeRect(nx - 6 * dpr, ny - 6 * dpr, 12 * dpr, 12 * dpr);
      ctx.fillStyle = "#f5a623";
      ctx.fillRect(nx - 2.2 * dpr, ny - 2.2 * dpr, 4.4 * dpr, 4.4 * dpr);

      // 2 branching leaf nodes
      for (const dir of [-1, 1]) {
        const la = a + dir * 0.55;
        const lx = nx + Math.cos(la) * R * 0.38;
        const ly = ny + Math.sin(la) * R * 0.28;
        ctx.strokeStyle = "rgba(155, 175, 210, 0.22)";
        ctx.beginPath();
        ctx.moveTo(nx, ny);
        ctx.lineTo(lx, ly);
        ctx.stroke();
        ctx.strokeStyle = "rgba(180, 196, 220, 0.52)";
        ctx.strokeRect(lx - 4 * dpr, ly - 4 * dpr, 8 * dpr, 8 * dpr);
        ctx.fillStyle = "#ffd07a";
        ctx.fillRect(lx - 1.5 * dpr, ly - 1.5 * dpr, 3 * dpr, 3 * dpr);
      }
    }

    ctx.strokeStyle = "#ffd07a";
    ctx.lineWidth = 1.6 * dpr;
    ctx.strokeRect(cx - 16 * dpr, cy - 16 * dpr, 32 * dpr, 32 * dpr);
    ctx.fillStyle = "#f5a623";
    ctx.fillRect(cx - 7 * dpr, cy - 7 * dpr, 14 * dpr, 14 * dpr);
  };

  return ({ elapsed, mouseX, mouseY, pulse }, { w, h, dpr, scene }) => {

    ctx.save();
    ctx.fillStyle = "#05070b";
    ctx.fillRect(0, 0, w, h);

    // Subtle architectural grid
    const step = 48 * dpr;
    ctx.strokeStyle = "rgba(180, 196, 220, 0.028)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let x = 0; x < w; x += step) {
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
    }
    for (let y = 0; y < h; y += step) {
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
    }
    ctx.stroke();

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
      const g = ctx.createRadialGradient(cx, h * 0.48, 0, cx, h * 0.48, baseR * 1.1);
      g.addColorStop(0, "rgba(245, 166, 35, 0.14)");
      g.addColorStop(1, "rgba(5, 7, 11, 0)");
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, w, h);
    }

    if (pulse > 0.01) {
      ctx.strokeStyle = `rgba(255, 208, 122, ${pulse * 0.55})`;
      ctx.lineWidth = 2 * dpr;
      ctx.beginPath();
      ctx.arc(cx, h * 0.48, (1 - pulse) * Math.max(w, h) * 0.6, 0, Math.PI * 2);
      ctx.stroke();
    }

    ctx.restore();
  };
}
