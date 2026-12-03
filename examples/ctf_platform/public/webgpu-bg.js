/**
 * FlagForge CyberLab — High-Detail Animated WebGPU Background Engine
 *
 * Full-screen procedural WGSL raymarching + analytic 3D shader engine delivering
 * cinematic obsidian-and-amber CyberLab visuals behind a translucent chamfered HUD:
 *   0 = events      -> High-detail 3D Orbital Cyber Globe (3D fBM night-lights,
 *                      luminous crescent limb, curved data arcs, dual orbital rings)
 *   1 = challenges  -> Layered Isometric Glass Cube (3 stacked translucent planes,
 *                      golden diamond core, vertical light shaft, corner reticles)
 *   2 = scoreboard  -> Deep Obsidian Atmospheric Telemetry Field & subtle horizon aura
 *   3 = teams       -> Multi-hop 3D Constellation Hub (nested glowing square core,
 *                      primary relay squares, secondary leaf nodes, traveling pulses)
 *   4 = organizer   -> Isometric Cyber-Lab Core + perspective scrolling floor grid
 *
 * Strictly WGSL-spec compliant (low < high smoothstep, explicit vector ops,
 * 16-byte uniform alignment) with a high-detail Canvas 2D fallback when no WebGPU
 * adapter is exposed.
 */

const SCENE_INDEX = {
  events: 0,
  challenges: 1,
  scoreboard: 2,
  teams: 3,
  account: 2,
  organizer: 4,
};

const COMPACT_FRAME_MS = 1000 / 20;
const COMPACT_PIXEL_BUDGET = 240_000;

const WGSL_SHADER = /* wgsl */ `
struct Uniforms {
  // x: time, y: width, z: height, w: pulse (0..1)
  u0: vec4<f32>,
  // x: mouseX (-1..1), y: mouseY (-1..1), z: targetScene, w: prevScene
  u1: vec4<f32>,
  // x: blend (0..1), y: activity (0..1), z: reducedMotion (0/1), w: aspect
  u2: vec4<f32>,
};

@group(0) @binding(0) var<uniform> uni: Uniforms;

struct VsOut {
  @builtin(position) pos: vec4<f32>,
  @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VsOut {
  var positions = array<vec2<f32>, 3>(
    vec2<f32>(-1.0, -1.0),
    vec2<f32>(3.0, -1.0),
    vec2<f32>(-1.0, 3.0)
  );
  var out: VsOut;
  let p = positions[vid];
  out.pos = vec4<f32>(p, 0.0, 1.0);
  out.uv = p * 0.5 + vec2<f32>(0.5, 0.5);
  return out;
}

const PI: f32 = 3.14159265359;
const TAU: f32 = 6.28318530718;

fn sstepDown(high: f32, low: f32, x: f32) -> f32 {
  return 1.0 - smoothstep(low, high, x);
}

fn hash21(p: vec2<f32>) -> f32 {
  let q = fract(p * vec2<f32>(123.34, 456.21));
  let d = dot(q, q + vec2<f32>(45.32, 45.32));
  let r = q + vec2<f32>(d, d);
  return fract(r.x * r.y);
}

fn hash31(p: vec3<f32>) -> f32 {
  var q = fract(p * 0.1031);
  let d = dot(q, q.yzx + vec3<f32>(33.33, 33.33, 33.33));
  q = q + vec3<f32>(d, d, d);
  return fract((q.x + q.y) * q.z);
}

fn noise3(p: vec3<f32>) -> f32 {
  let i = floor(p);
  let f = fract(p);
  let u = f * f * (vec3<f32>(3.0, 3.0, 3.0) - 2.0 * f);

  let n000 = hash31(i + vec3<f32>(0.0, 0.0, 0.0));
  let n100 = hash31(i + vec3<f32>(1.0, 0.0, 0.0));
  let n010 = hash31(i + vec3<f32>(0.0, 1.0, 0.0));
  let n110 = hash31(i + vec3<f32>(1.0, 1.0, 0.0));
  let n001 = hash31(i + vec3<f32>(0.0, 0.0, 1.0));
  let n101 = hash31(i + vec3<f32>(1.0, 0.0, 1.0));
  let n011 = hash31(i + vec3<f32>(0.0, 1.0, 1.0));
  let n111 = hash31(i + vec3<f32>(1.0, 1.0, 1.0));

  let nx00 = mix(n000, n100, u.x);
  let nx10 = mix(n010, n110, u.x);
  let nx01 = mix(n001, n101, u.x);
  let nx11 = mix(n011, n111, u.x);

  let nxy0 = mix(nx00, nx10, u.y);
  let nxy1 = mix(nx01, nx11, u.y);
  return mix(nxy0, nxy1, u.z);
}

fn fbm3(p: vec3<f32>) -> f32 {
  var v = 0.0;
  var amp = 0.52;
  var q = p;
  for (var i: i32 = 0; i < 4; i = i + 1) {
    v += amp * noise3(q);
    q = q * 2.07 + vec3<f32>(13.1, 7.7, 5.3);
    amp *= 0.5;
  }
  return v;
}

fn rot2(a: f32) -> mat2x2<f32> {
  let s = sin(a);
  let c = cos(a);
  return mat2x2<f32>(c, -s, s, c);
}

fn segDist(p: vec2<f32>, a: vec2<f32>, b: vec2<f32>) -> f32 {
  let pa = p - a;
  let ba = b - a;
  let h = clamp(dot(pa, ba) / max(dot(ba, ba), 0.00001), 0.0, 1.0);
  return length(pa - ba * h);
}

fn starDust(uv: vec2<f32>, t: f32) -> f32 {
  let grid = uv * vec2<f32>(34.0, 22.0) + vec2<f32>(t * 0.09, -t * 0.05);
  let id = floor(grid);
  let f = fract(grid) - vec2<f32>(0.5, 0.5);
  let rnd = hash21(id);
  if (rnd < 0.85) {
    return 0.0;
  }
  let offset = vec2<f32>(hash21(id + vec2<f32>(7.1, 2.3)), hash21(id + vec2<f32>(1.9, 9.7))) - vec2<f32>(0.5, 0.5);
  let d = length(f - offset * 0.62);
  let twinkle = 0.55 + 0.45 * sin(t * (1.5 + rnd * 2.8) + rnd * TAU);
  return sstepDown(0.07, 0.004, d) * twinkle * 0.34;
}

// Size the geometry against the short edge and keep its center in view in portrait.
fn scene_position(uv: vec2<f32>, center: vec2<f32>, aspect: f32) -> vec2<f32> {
  let anchor = vec2<f32>(select(center.x, 0.55, aspect < 1.0), center.y);
  return (uv - anchor) * vec2<f32>(aspect, 1.0) / min(aspect, 1.0);
}

/* ─── Scene 0: Photorealistic Orbital Cyber Globe (Overview) ─── */
fn scene_globe(uv: vec2<f32>, t: f32, mouse: vec2<f32>, aspect: f32) -> vec3<f32> {
  let amber = vec3<f32>(0.96, 0.63, 0.14);
  let gold = vec3<f32>(1.0, 0.86, 0.56);
  let coolRim = vec3<f32>(0.78, 0.86, 0.98);
  let slate = vec3<f32>(0.36, 0.46, 0.62);

  // Large dramatic globe positioned toward upper-right behind hero viewport
  let center = vec2<f32>(0.80, 0.60);
  let p = scene_position(uv, center, aspect);
  let r = 0.44;
  let dist = length(p);

  var col = vec3<f32>(0.0);

  // Outer atmospheric scattering: cool silver-white upper-left crescent + warm amber glow
  let rimDir = normalize(vec2<f32>(-0.72, 0.56));
  let pDir = p / max(dist, 0.0001);
  let crescent = pow(max(0.0001, dot(pDir, rimDir) * 0.5 + 0.5), 2.2);
  let outerHalo = exp(-max(dist - r * 0.94, 0.0) * 6.5);
  col += mix(amber * 0.22, coolRim * 0.34, crescent) * outerHalo;
  col += mix(amber, coolRim, crescent) * exp(-abs(dist - r) * 58.0) * (0.28 + 0.55 * crescent);

  // Outer fine orbital rings with animated traveling telemetry packets
  let r1p = rot2(-0.34 + mouse.x * 0.06) * p;
  let r1d = abs(length(vec2<f32>(r1p.x / 1.38, r1p.y / 0.46)) - r);
  let r1a = atan2(r1p.y / 0.46, r1p.x / 1.38);
  let r1Dash = smoothstep(0.0, 0.35, sin(r1a * 32.0 - t * 1.6));
  let r1Pkt = pow(max(0.0001, cos(r1a - t * 0.95)), 36.0);
  col += amber * sstepDown(0.0038, 0.0007, r1d) * (0.15 + 0.25 * r1Dash);
  col += gold * sstepDown(0.012, 0.0, r1d) * r1Pkt * 1.4;

  let r2p = rot2(0.36 - mouse.y * 0.05) * p;
  let r2d = abs(length(vec2<f32>(r2p.x / 1.24, r2p.y / 0.36)) - r);
  let r2a = atan2(r2p.y / 0.36, r2p.x / 1.24);
  let r2Pkt = pow(max(0.0001, cos(r2a + t * 0.72 + 1.8)), 34.0);
  col += slate * sstepDown(0.0032, 0.0006, r2d) * 0.24;
  col += amber * sstepDown(0.010, 0.0, r2d) * r2Pkt * 0.95;

  // Concentric technical outer range ring
  let outerRing = abs(dist - r * 1.18);
  col += slate * sstepDown(0.0028, 0.0006, outerRing) * 0.16;

  // Analytic 3D sphere surface
  if (dist < r) {
    let z = sqrt(max(0.0, r * r - dist * dist));
    let n = normalize(vec3<f32>(p.x, p.y, z));

    // Sun / rim lighting matching upper-left silver-white crescent + dark night side
    let sunDir = normalize(vec3<f32>(-0.68, 0.46, 0.42));
    let ndl = max(dot(n, sunDir), 0.0);
    let fresnel = pow(max(0.0001, 1.0 - n.z), 3.0);
    let limb = pow(max(0.0001, 1.0 - n.z), 6.5);

    // Deep obsidian ocean base
    var sphereCol = vec3<f32>(0.018, 0.025, 0.042) + vec3<f32>(0.06, 0.075, 0.105) * pow(max(0.0001, ndl), 1.6);

    // Rotate 3D sphere coordinates smoothly
    let tilt = 0.26 + mouse.y * 0.12;
    let nyz = rot2(tilt) * vec2<f32>(n.y, n.z);
    let nr1 = vec3<f32>(n.x, nyz.x, nyz.y);
    let spin = t * 0.12 + mouse.x * 0.32;
    let nxz = rot2(spin) * vec2<f32>(nr1.x, nr1.z);
    let sn = vec3<f32>(nxz.x, nr1.y, nxz.y);

    // 3D fBM continent height & coastal outline
    let cont = fbm3(sn * 2.55 + vec3<f32>(1.2, -0.4, 2.1));
    let land = smoothstep(0.47, 0.56, cont);
    let coast = smoothstep(0.45, 0.51, cont) * (1.0 - smoothstep(0.51, 0.58, cont));

    // Subtle dark landmass shading
    sphereCol += vec3<f32>(0.028, 0.036, 0.052) * land * (0.45 + 0.55 * ndl);
    sphereCol += amber * coast * 0.16;

    // NASA-style night city-light clusters: dense golden filaments + fine sparkling urban nodes
    let urbanNoise = fbm3(sn * 9.5 + vec3<f32>(4.2, 1.8, -3.1));
    let metroCluster = smoothstep(0.50, 0.72, urbanNoise) * land;
    let fineGrid = fbm3(sn * 24.0 + vec3<f32>(-2.1, 6.4, 1.7));
    let citySpark = smoothstep(0.54, 0.74, fineGrid) * land;

    // Fine cellular micro-lights on lat/lon grid for crisp pinpoint sparkle
    let lon = atan2(sn.x, sn.z);
    let lat = asin(clamp(sn.y, -1.0, 1.0));
    let cell = vec2<f32>((lon / TAU + 0.5) * 92.0, (lat / PI + 0.5) * 46.0);
    let cellId = floor(cell);
    let cellF = fract(cell) - vec2<f32>(0.5, 0.5);
    let rnd = hash21(cellId);
    let pinpoint = sstepDown(0.28, 0.03, length(cellF)) * step(0.45, rnd) * (metroCluster * 1.4 + coast * 0.9);
    let twinkle = 0.78 + 0.22 * sin(t * 2.6 + rnd * 24.0);

    // Warm golden glow across populated continents & bright coastal megacities
    let cityIntensity = (metroCluster * 0.72 + citySpark * 0.55 + pinpoint * 1.55) * twinkle;
    sphereCol += mix(amber, gold, clamp(cityIntensity * 0.75, 0.0, 1.0)) * cityIntensity * (0.65 + 0.35 * n.z);

    // Subtle orbital lat/lon wireframe grid overlaid faintly
    let latG = abs(fract((lat / PI + 0.5) * 12.0) - 0.5);
    let lonG = abs(fract((lon / TAU + 0.5) * 18.0) - 0.5);
    let latL = sstepDown(0.024, 0.006, latG);
    let lonL = sstepDown(0.024, 0.006, lonG) * sstepDown(1.48, 1.15, abs(lat));
    sphereCol += slate * max(latL, lonL) * 0.14;

    // Luminous silver-white crescent rim on upper-left + warm amber horizon rim
    sphereCol += coolRim * fresnel * (0.28 + 0.78 * ndl);
    sphereCol += vec3<f32>(1.0, 0.96, 0.88) * limb * (0.35 + 0.95 * ndl);
    sphereCol += amber * fresnel * (0.36 * (1.0 - ndl * 0.5));

    let edgeAA = sstepDown(r, r - 0.005, dist);
    col = mix(col, sphereCol, edgeAA);
  }

  return col;
}

/* ─── Scene 1: Stacked Translucent Isometric Glass Cube (Challenges) ─── */
fn sdBoxFrame(p: vec3<f32>, b: vec3<f32>, e: f32) -> f32 {
  let q0 = abs(p) - b;
  let q = abs(q0 + vec3<f32>(e)) - vec3<f32>(e);
  let d1 = length(max(vec3<f32>(q0.x, q.y, q.z), vec3<f32>(0.0))) + min(max(q0.x, max(q.y, q.z)), 0.0);
  let d2 = length(max(vec3<f32>(q.x, q0.y, q.z), vec3<f32>(0.0))) + min(max(q.x, max(q0.y, q.z)), 0.0);
  let d3 = length(max(vec3<f32>(q.x, q.y, q0.z), vec3<f32>(0.0))) + min(max(q.x, max(q.y, q0.z)), 0.0);
  return min(min(d1, d2), d3);
}

fn sdPlaneSlab(p: vec3<f32>, yOff: f32, halfW: f32) -> f32 {
  let q = abs(p - vec3<f32>(0.0, yOff, 0.0)) - vec3<f32>(halfW, 0.006, halfW);
  return length(max(q, vec3<f32>(0.0))) + min(max(q.x, max(q.y, q.z)), 0.0);
}

fn scene_cube(uv: vec2<f32>, t: f32, mouse: vec2<f32>, aspect: f32) -> vec3<f32> {
  let amber = vec3<f32>(0.96, 0.63, 0.14);
  let gold = vec3<f32>(1.0, 0.87, 0.56);
  let slate = vec3<f32>(0.42, 0.52, 0.68);

  let center = vec2<f32>(0.76, 0.52);
  let p = scene_position(uv, center, aspect);

  let ro = vec3<f32>(0.0, 0.0, 3.35);
  let rd = normalize(vec3<f32>(p, -1.75));

  var accum = vec3<f32>(0.0);
  var distTraveled = 0.0;

  let ay = 0.785 + sin(t * 0.25) * 0.24 + mouse.x * 0.35;
  let ax = 0.58 + cos(t * 0.19) * 0.07 + mouse.y * 0.16;
  let rY = rot2(ay);
  let rX = rot2(ax);

  for (var i: i32 = 0; i < 38; i = i + 1) {
    let pos = ro + rd * distTraveled;
    let pyz = rX * vec2<f32>(pos.y, pos.z);
    let p1 = vec3<f32>(pos.x, pyz.x, pyz.y);
    let pxz = rY * vec2<f32>(p1.x, p1.z);
    let q = vec3<f32>(pxz.x, p1.y, pxz.y);

    // Outer crisp wireframe cube
    let dOuter = sdBoxFrame(q, vec3<f32>(0.74), 0.010);

    // 3 stacked translucent isometric glass planes inside the cube
    let dTop = sdPlaneSlab(q, 0.36, 0.66);
    let dMid = sdPlaneSlab(q, 0.0, 0.66);
    let dBot = sdPlaneSlab(q, -0.36, 0.66);
    let dPlanes = min(min(dTop, dMid), dBot);

    // Glowing amber diamond core in center + vertical energy pillar
    let coreR = 0.14 + 0.018 * sin(t * 2.4);
    let dCore = (abs(q.x) + abs(q.y) + abs(q.z)) * 0.58 - coreR;
    let dPillar = length(q.xz) - 0.016;
    let pillarMask = sstepDown(0.75, 0.0, abs(q.y));

    let radFalloff = exp(-length(q.xz) * 2.2);
    accum += slate * (0.0022 / (abs(dOuter) + 0.016));
    accum += mix(slate * 0.45, amber, radFalloff) * (0.0026 / (abs(dPlanes) + 0.022));
    accum += amber * (0.0018 / (abs(dPillar) + 0.02)) * pillarMask;
    accum += gold * (0.0075 / (max(dCore, 0.001) * max(dCore, 0.001) * 9.0 + 0.036));

    let stepD = min(min(abs(dOuter), abs(dPlanes)), max(dCore, 0.04));
    distTraveled += clamp(stepD * 0.62, 0.032, 0.24);
    if (distTraveled > 5.8) {
      break;
    }
  }

  // Crisp subtle isometric corner reticle brackets framing the lab cube
  let bx = abs(p.x);
  let by = abs(p.y);
  let bracketX = sstepDown(0.003, 0.0007, abs(bx - 0.34)) * smoothstep(0.20, 0.28, by) * sstepDown(0.30, 0.28, by);
  let bracketY = sstepDown(0.003, 0.0007, abs(by - 0.30)) * smoothstep(0.24, 0.34, bx) * sstepDown(0.35, 0.34, bx);
  accum += amber * max(bracketX, bracketY) * 0.55;

  return accum * 0.50;
}

/* ─── Scene 2: Deep Atmospheric Telemetry Field (Analysis / Real Charts) ─── */
fn scene_telemetry_field(uv: vec2<f32>, t: f32, mouse: vec2<f32>, aspect: f32) -> vec3<f32> {
  let amber = vec3<f32>(0.96, 0.63, 0.14);
  let slate = vec3<f32>(0.34, 0.44, 0.62);

  let center = vec2<f32>(0.74 + mouse.x * 0.03, 0.52 + mouse.y * 0.03);
  let p = scene_position(uv, center, aspect);
  let r = length(p);
  let ang = atan2(p.y, p.x);

  var col = vec3<f32>(0.0);

  // Subtle concentric telemetry rings
  let rings = abs(fract(r * 5.0 - t * 0.05) - 0.5);
  col += slate * sstepDown(0.015, 0.003, rings) * exp(-r * 1.8) * 0.20;

  // Soft sweeping radar sector
  let sweepAng = fract((ang + t * 0.28) / TAU);
  let sweep = pow(max(0.0001, 1.0 - sweepAng), 10.0) * exp(-r * 1.5);
  col += amber * sweep * 0.18;
  col += amber * exp(-r * 2.5) * 0.09;

  return col;
}

/* ─── Scene 3: Multi-Hop 3D Constellation Hub (Network) ─── */
fn scene_constellation(uv: vec2<f32>, t: f32, mouse: vec2<f32>, aspect: f32) -> vec3<f32> {
  let amber = vec3<f32>(0.96, 0.63, 0.14);
  let gold = vec3<f32>(1.0, 0.87, 0.56);
  let slate = vec3<f32>(0.42, 0.52, 0.70);

  let center = vec2<f32>(0.72, 0.52);
  let p = scene_position(uv, center, aspect);

  var col = vec3<f32>(0.0);

  // Nested glowing CyberLab core hub square (outer brackets + amber frame + hot gold core)
  let hubD = max(abs(p.x), abs(p.y));
  col += amber * exp(-length(p) * 5.0) * 0.42;
  col += gold * sstepDown(0.004, 0.0008, abs(hubD - 0.048)) * 0.85;
  col += amber * sstepDown(0.0035, 0.0007, abs(hubD - 0.032)) * 0.70;
  col += gold * sstepDown(0.016, 0.003, hubD) * 1.05;

  // 6 Primary relay nodes + 2 secondary leaf nodes each (multi-hop graph)
  for (var i: i32 = 0; i < 6; i = i + 1) {
    let fi = f32(i);
    let speed = 0.14 + f32(i % 3) * 0.04;
    let a = fi * (TAU / 6.0) + t * speed + mouse.x * 0.25;
    let rad = 0.22 + f32(i % 2) * 0.09;
    let z = sin(a + fi * 0.7) * 0.25;
    let persp = 1.0 / (1.3 - z * 0.45);
    let np = vec2<f32>(cos(a) * rad, sin(a) * rad * 0.66 + mouse.y * 0.06) * persp;

    // Hub -> primary link
    let dLine = segDist(p, vec2<f32>(0.0), np);
    col += mix(slate, amber, 0.65) * sstepDown(0.0024, 0.0005, dLine) * 0.34;

    // Traveling golden data packet along hub -> primary
    let pkt = np * fract(t * 0.38 + fi * 0.19);
    col += gold * exp(-length(p - pkt) * 72.0) * 0.72;

    // Primary glowing amber square relay node
    let nBox = max(abs(p.x - np.x), abs(p.y - np.y));
    col += amber * exp(-length(p - np) * 20.0) * 0.32;
    col += gold * sstepDown(0.0028, 0.0007, abs(nBox - 0.017 * persp)) * 0.78;
    col += gold * sstepDown(0.006 * persp, 0.001, length(p - np)) * 0.90;

    // 2 secondary leaf nodes branching off each primary relay
    for (var j: i32 = 0; j < 2; j = j + 1) {
      let fj = f32(j);
      let la = a + (fj * 2.0 - 1.0) * 0.58 + sin(t * 0.2 + fi + fj) * 0.08;
      let lp = np + vec2<f32>(cos(la) * 0.15, sin(la) * 0.12);
      let dSub = segDist(p, np, lp);
      col += slate * sstepDown(0.0019, 0.0004, dSub) * 0.24;

      let lBox = max(abs(p.x - lp.x), abs(p.y - lp.y));
      col += slate * sstepDown(0.0024, 0.0006, abs(lBox - 0.010)) * 0.62;
      col += gold * sstepDown(0.0038, 0.0008, length(p - lp)) * 0.72;
    }
  }

  return col;
}

/* ─── Scene 4: Lab Studio Perspective Cyber-Grid & Floating Lab Cube ─── */
fn scene_lab_grid(uv: vec2<f32>, t: f32, mouse: vec2<f32>, aspect: f32) -> vec3<f32> {
  let amber = vec3<f32>(0.96, 0.63, 0.14);
  let slate = vec3<f32>(0.34, 0.44, 0.62);

  var col = vec3<f32>(0.0);
  let horizon = 0.52 + mouse.y * 0.03;

  // Scrolling perspective cyber-grid floor
  if (uv.y < horizon) {
    let dy = max(horizon - uv.y, 0.008);
    let z = 0.34 / dy;
    let x = (uv.x - 0.58 - mouse.x * 0.05) * aspect * z;
    let gx = abs(fract(x * 1.2) - 0.5);
    let gz = abs(fract(z * 1.1 - t * 0.42) - 0.5);
    let lineX = sstepDown(0.030, 0.006, gx);
    let lineZ = sstepDown(0.034, 0.006, gz);
    let fade = exp(-z * 0.30) * smoothstep(0.0, 0.08, dy);
    col += mix(slate, amber, 0.45) * max(lineX, lineZ) * fade * 0.34;
  }

  col += amber * exp(-abs(uv.y - horizon) * 32.0) * 0.14;
  col += scene_cube(uv, t * 0.85, mouse, aspect) * 0.82;
  return col;
}

fn eval_scene(id: i32, uv: vec2<f32>, t: f32, mouse: vec2<f32>, aspect: f32) -> vec3<f32> {
  if (id == 0) {
    return scene_globe(uv, t, mouse, aspect);
  }
  if (id == 1) {
    return scene_cube(uv, t, mouse, aspect);
  }
  if (id == 2) {
    return scene_telemetry_field(uv, t, mouse, aspect);
  }
  if (id == 3) {
    return scene_constellation(uv, t, mouse, aspect);
  }
  return scene_lab_grid(uv, t, mouse, aspect);
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
  let t = uni.u0.x;
  let pulse = uni.u0.w;
  let mouse = uni.u1.xy;
  let targetScene = i32(round(uni.u1.z));
  let prevScene = i32(round(uni.u1.w));
  let blend = clamp(uni.u2.x, 0.0, 1.0);
  let aspect = uni.u2.w;

  // Deep obsidian void + architectural hairline grid
  var col = vec3<f32>(0.017, 0.023, 0.038);
  let amber = vec3<f32>(0.96, 0.63, 0.14);

  let px = in.uv * uni.u0.yz;
  let gridX = sstepDown(1.0, 0.0, abs(fract(px.x / 48.0) - 0.5) * 48.0);
  let gridY = sstepDown(1.0, 0.0, abs(fract(px.y / 48.0) - 0.5) * 48.0);
  col += vec3<f32>(0.55, 0.64, 0.80) * max(gridX, gridY) * 0.020;

  // Subtle ambient warm glows
  let glowTR = exp(-length((in.uv - vec2<f32>(0.84, 0.84)) * vec2<f32>(aspect, 1.0)) * 2.0);
  let glowBL = exp(-length((in.uv - vec2<f32>(0.18, 0.10)) * vec2<f32>(aspect, 1.0)) * 2.3);
  col += amber * (glowTR * 0.065 + glowBL * 0.04);

  // Subtle drifting telemetry dust
  col += vec3<f32>(1.0, 0.84, 0.52) * starDust(in.uv, t);

  // Active 3D scene with smooth cubic cross-fade
  let sceneCur = eval_scene(targetScene, in.uv, t, mouse, aspect);
  if (blend < 0.999 && prevScene != targetScene) {
    let sceneOld = eval_scene(prevScene, in.uv, t, mouse, aspect);
    let smoothB = blend * blend * (3.0 - 2.0 * blend);
    col += mix(sceneOld, sceneCur, smoothB);
  } else {
    col += sceneCur;
  }

  // Reactive shockwave ring on verified solve / telemetry sync
  if (pulse > 0.005) {
    let cp = scene_position(in.uv, vec2<f32>(0.72, 0.54), aspect);
    let ringR = (1.0 - pulse) * 1.18;
    let ringD = abs(length(cp) - ringR);
    col += vec3<f32>(1.0, 0.84, 0.48) * sstepDown(0.030, 0.0, ringD) * pulse * 0.48;
  }

  // Subtle left sidebar contrast vignette
  let leftVignette = smoothstep(0.0, 0.24, in.uv.x);
  col *= mix(0.64, 1.0, leftVignette);

  // Filmic highlight roll-off
  col = col / (col + vec3<f32>(0.84, 0.84, 0.84));
  col = pow(max(col, vec3<f32>(0.0001, 0.0001, 0.0001)), vec3<f32>(0.93, 0.93, 0.93));

  return vec4<f32>(col, 1.0);
}
`;

export function createWebGpuBackground(canvas, { onBackendReady } = {}) {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const compact = window.matchMedia("(max-width: 960px), (pointer: coarse), (hover: none)");

  const engineState = {
    backend: "initializing",
    targetScene: 0,
    prevScene: 0,
    blend: 1.0,
    pulse: 0.0,
    activity: 0.25,
    mouseX: 0,
    mouseY: 0,
    targetMouseX: 0,
    targetMouseY: 0,
    paused: false,
    destroyed: false,
    elapsed: 0,
    lastFrame: performance.now(),
  };

  let drawFrame = null;
  let releaseGpu = null;
  let frameId = 0;
  let frameTimer = 0;
  function queueFrame() {
    if (drawFrame && !frameId && !document.hidden && !engineState.destroyed && !engineState.paused) {
      frameId = requestAnimationFrame(paint);
    }
  }
  function paint(now) {
    frameId = 0;
    if (document.hidden || engineState.destroyed || engineState.paused) return;
    const started = performance.now();
    drawFrame(now);
    if (reducedMotion.matches || frameId || !drawFrame || engineState.paused) return;
    if (compact.matches) {
      const drawMs = performance.now() - started;
      // Leave time for input and scrolling when a frame is expensive on this device.
      frameTimer = setTimeout(queueFrame, Math.max(COMPACT_FRAME_MS - drawMs, drawMs * 2));
    } else {
      queueFrame();
    }
  }
  function cancelFrame() {
    clearTimeout(frameTimer);
    cancelAnimationFrame(frameId);
    frameId = 0;
  }
  function redraw() {
    clearTimeout(frameTimer);
    queueFrame();
  }
  function syncMotion() {
    cancelFrame();
    engineState.lastFrame = performance.now();
    queueFrame();
  }
  document.addEventListener("visibilitychange", syncMotion);
  reducedMotion.addEventListener("change", syncMotion);

  function handlePointerMove(e) {
    if (reducedMotion.matches || !window.innerWidth || !window.innerHeight) return;
    engineState.targetMouseX = (e.clientX / window.innerWidth) * 2 - 1;
    engineState.targetMouseY = -((e.clientY / window.innerHeight) * 2 - 1);
  }
  window.addEventListener("pointermove", handlePointerMove, { passive: true });
  window.addEventListener("pointerdown", handlePointerMove, { passive: true });

  function setScene(viewName) {
    const next = SCENE_INDEX[viewName] ?? 0;
    if (next === engineState.targetScene) return;
    engineState.prevScene = engineState.targetScene;
    engineState.targetScene = next;
    engineState.blend = 0.0;
    redraw();
  }

  function pulse(intensity = 0.9) {
    if (reducedMotion.matches) return;
    engineState.pulse = Math.max(engineState.pulse, Math.min(1.0, intensity));
    redraw();
  }

  function setActivity(level) {
    engineState.activity = Math.max(0, Math.min(1, Number(level) || 0));
  }

  function stepClock(now) {
    const dt = Math.max(0, Math.min(0.1, (now - engineState.lastFrame) / 1000));
    engineState.lastFrame = now;
    if (reducedMotion.matches) {
      engineState.blend = 1;
      engineState.pulse = 0;
      return engineState.elapsed;
    }
    engineState.elapsed += dt;

    engineState.mouseX += (engineState.targetMouseX - engineState.mouseX) * Math.min(1, dt * 4.5);
    engineState.mouseY += (engineState.targetMouseY - engineState.mouseY) * Math.min(1, dt * 4.5);

    if (engineState.blend < 1.0) {
      engineState.blend = Math.min(1.0, engineState.blend + dt * 1.65);
    }
    if (engineState.pulse > 0.0) {
      engineState.pulse = Math.max(0.0, engineState.pulse - dt * 0.95);
    }
    return engineState.elapsed;
  }

  function measureViewport() {
    const width = Math.max(1, window.innerWidth);
    const height = Math.max(1, window.innerHeight);
    const limit = compact.matches ? Math.min(1, Math.sqrt(COMPACT_PIXEL_BUDGET / (width * height))) : 2;
    const dpr = Math.min(window.devicePixelRatio || 1, limit);
    return { w: Math.max(1, Math.floor(width * dpr)), h: Math.max(1, Math.floor(height * dpr)), dpr };
  }
  let viewport = measureViewport();
  function onResize() {
    viewport = measureViewport();
    redraw();
  }
  window.addEventListener("resize", onResize);
  compact.addEventListener("change", onResize);

  function sizeCanvas(target = canvas) {
    const { w, h } = viewport;
    if (target.width !== w || target.height !== h) {
      target.width = w;
      target.height = h;
    }
    return viewport;
  }

  /* ─────────────────────────── Native WebGPU Path ─────────────────────────── */
  async function initWebGpu() {
    const gpu = navigator.gpu;
    if (!gpu) return false;

    const adapter = await gpu.requestAdapter();
    if (!adapter || engineState.destroyed) return false;

    const device = await adapter.requestDevice();
    if (!device) return false;
    if (engineState.destroyed) {
      device.destroy();
      return false;
    }

    const context = canvas.getContext("webgpu");
    if (!context) {
      device.destroy();
      return false;
    }

    const format = gpu.getPreferredCanvasFormat();
    releaseGpu = () => {
      context.unconfigure();
      device.destroy();
    };
    sizeCanvas(canvas);
    context.configure({ device, format, alphaMode: "opaque" });

    const shaderModule = device.createShaderModule({
      label: "flagforge_cyberlab_bg",
      code: WGSL_SHADER,
    });

    const pipeline = await device.createRenderPipelineAsync({
      label: "flagforge_bg_pipeline",
      layout: "auto",
      vertex: { module: shaderModule, entryPoint: "vs_main" },
      fragment: {
        module: shaderModule,
        entryPoint: "fs_main",
        targets: [{ format }],
      },
      primitive: { topology: "triangle-list" },
    });
    if (engineState.destroyed) return false;

    const uniformBuffer = device.createBuffer({
      size: 48,
      usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
    });

    const bindGroup = device.createBindGroup({
      layout: pipeline.getBindGroupLayout(0),
      entries: [{ binding: 0, resource: { buffer: uniformBuffer } }],
    });

    const uniformData = new Float32Array(12);
    let lost = false;

    device.lost.then(() => {
      lost = true;
      if (!engineState.destroyed && engineState.backend === "webgpu") startCanvas2dFallback();
    });

    engineState.backend = "webgpu";
    onBackendReady?.("WEBGPU // WGSL LIVE");

    drawFrame = (now) => {
      if (engineState.destroyed || lost) return;
      const elapsed = stepClock(now);
      const { w, h } = sizeCanvas(canvas);

      uniformData[0] = elapsed;
      uniformData[1] = w;
      uniformData[2] = h;
      uniformData[3] = engineState.pulse;
      uniformData[4] = engineState.mouseX;
      uniformData[5] = engineState.mouseY;
      uniformData[6] = engineState.targetScene;
      uniformData[7] = engineState.prevScene;
      uniformData[8] = engineState.blend;
      uniformData[9] = engineState.activity;
      uniformData[10] = reducedMotion.matches ? 1.0 : 0.0;
      uniformData[11] = w / Math.max(1, h);

      device.queue.writeBuffer(uniformBuffer, 0, uniformData);

      let textureView;
      try {
        textureView = context.getCurrentTexture().createView();
      } catch {
        startCanvas2dFallback();
        return;
      }

      const encoder = device.createCommandEncoder();
      const pass = encoder.beginRenderPass({
        colorAttachments: [
          {
            view: textureView,
            loadOp: "clear",
            clearValue: { r: 0.017, g: 0.023, b: 0.038, a: 1.0 },
            storeOp: "store",
          },
        ],
      });
      pass.setPipeline(pipeline);
      pass.setBindGroup(0, bindGroup);
      pass.draw(3);
      pass.end();
      device.queue.submit([encoder.finish()]);
    };

    redraw();
    return true;
  }

  /* ─────────────────── High-Detail Canvas 2D Fallback ─────────────────── */
  function startCanvas2dFallback() {
    cancelFrame();
    drawFrame = null;
    releaseGpu?.();
    releaseGpu = null;
    let targetCanvas = canvas;
    let ctx = targetCanvas.getContext("2d");
    if (!ctx && targetCanvas.parentNode) {
      const replacement = targetCanvas.cloneNode(false);
      targetCanvas.parentNode.replaceChild(replacement, targetCanvas);
      targetCanvas = replacement;
      ctx = targetCanvas.getContext("2d");
    }
    if (!ctx) {
      targetCanvas.remove();
      engineState.backend = "static";
      onBackendReady?.("STATIC BACKGROUND");
      return;
    }

    engineState.backend = "canvas2d";
    onBackendReady?.("CANVAS-2D // FALLBACK");

    // Reuse two city-light sprites. Only their projected position and brightness change.
    function cityLight(hot) {
      const sprite = document.createElement("canvas");
      sprite.width = sprite.height = hot ? 64 : 14;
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

    const drawGlobe2d = (elapsed, cx, cy, R, dpr) => {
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
      ctx.rotate(-0.34 + engineState.mouseX * 0.06);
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
      const spin = elapsed * 0.18 + engineState.mouseX * 0.35;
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

    const drawLayeredCube2d = (elapsed, cx, cy, size, dpr) => {
      const rot = 0.78 + Math.sin(elapsed * 0.35) * 0.22 + engineState.mouseX * 0.25;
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

    drawFrame = (now) => {
      if (engineState.destroyed) return;
      const elapsed = stepClock(now);
      const { w, h, dpr } = sizeCanvas(targetCanvas);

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

      const cx = w * (w < h ? 0.55 : 0.78) + engineState.mouseX * 14 * dpr;
      const cy = h * 0.38 - engineState.mouseY * 10 * dpr;
      const baseR = Math.min(w, h) * 0.34;
      const sc = engineState.targetScene;

      if (sc === 0) {
        drawGlobe2d(elapsed, cx, cy, baseR, dpr);
      } else if (sc === 1 || sc === 4) {
        drawLayeredCube2d(elapsed, cx, h * 0.48, baseR * 0.62, dpr);
      } else if (sc === 3) {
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

      if (engineState.pulse > 0.01) {
        ctx.strokeStyle = `rgba(255, 208, 122, ${engineState.pulse * 0.55})`;
        ctx.lineWidth = 2 * dpr;
        ctx.beginPath();
        ctx.arc(cx, h * 0.48, (1 - engineState.pulse) * Math.max(w, h) * 0.6, 0, Math.PI * 2);
        ctx.stroke();
      }

      ctx.restore();
    };

    redraw();
  }

  initWebGpu()
    .then((ok) => {
      if (!ok && !engineState.destroyed) startCanvas2dFallback();
    })
    .catch(() => {
      if (!engineState.destroyed) startCanvas2dFallback();
    });

  return {
    setScene,
    pulse,
    setActivity,
    setPaused: (paused) => {
      const next = Boolean(paused);
      if (engineState.paused === next) return;
      engineState.paused = next;
      if (next) {
        cancelFrame();
      } else {
        syncMotion();
      }
    },
    isPaused: () => engineState.paused,
    getBackend: () => engineState.backend,
    destroy: () => {
      engineState.destroyed = true;
      cancelFrame();
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("pointerdown", handlePointerMove);
      window.removeEventListener("resize", onResize);
      compact.removeEventListener("change", onResize);
      reducedMotion.removeEventListener("change", syncMotion);
      document.removeEventListener("visibilitychange", syncMotion);
      releaseGpu?.();
      releaseGpu = null;
    },
  };
}
