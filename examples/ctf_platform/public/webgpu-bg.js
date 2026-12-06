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

import { translate } from "./js/i18n.js";

import { createSceneAnimation } from "./js/scene-animation.js";

const SCENE_INDEX = {
  events: 0,
  challenges: 1,
  scoreboard: 2,
  teams: 3,
  account: 2,
  organizer: 4,
};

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
  const layer = canvas.parentElement;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const compact = window.matchMedia("(max-width: 960px), (pointer: coarse), (hover: none)");
  let { width, height } = layer.getBoundingClientRect();
  let devicePixelRatio = window.devicePixelRatio || 1;

  function measureSurface() {
    const limit = compact.matches ? Math.min(1, Math.sqrt(COMPACT_PIXEL_BUDGET / (width * height))) : 2;
    const dpr = Math.min(devicePixelRatio, limit);
    return {
      w: Math.max(1, Math.floor(width * dpr)),
      h: Math.max(1, Math.floor(height * dpr)),
      dpr,
      compact: compact.matches,
    };
  }

  let view = {
    ...measureSurface(), reducedMotion: reducedMotion.matches, hidden: document.hidden,
    scene: 0, activity: 0.25, paused: false, pointerX: 0, pointerY: 0,
  };
  let renderer = null;
  let backend = "initializing";
  let releaseGpu = null;
  let destroyed = false;
  let pendingPulse = 0;
  let pointerFrame = 0;
  let pointerX = 0;
  let pointerY = 0;

  function updateView(changes) {
    if (Object.keys(changes).every((key) => changes[key] === view[key])) return;
    view = { ...view, ...changes };
    renderer?.update(view);
  }

  function updateSurface(rect) {
    width = rect.width;
    height = rect.height;
    updateView(measureSurface());
  }

  // The layer uses the large viewport, so browser toolbar movement doesn't resize the scene.
  const resizeObserver = typeof ResizeObserver === "function"
    ? new ResizeObserver(([entry]) => updateSurface(entry.contentRect))
    : null;
  resizeObserver?.observe(layer);

  function onWindowResize() {
    const ratio = window.devicePixelRatio || 1;
    if (resizeObserver && ratio === devicePixelRatio) return;
    devicePixelRatio = ratio;
    updateSurface(layer.getBoundingClientRect());
  }

  function onMotionChange() {
    updateView({ reducedMotion: reducedMotion.matches, hidden: document.hidden });
  }

  function onCompactChange() {
    updateView(measureSurface());
  }

  function onPointer(event) {
    if (event.pointerType !== "mouse" || view.reducedMotion || view.paused || view.hidden) return;
    pointerX = event.clientX / Math.max(1, width) * 2 - 1;
    pointerY = 1 - event.clientY / Math.max(1, height) * 2;
    if (!pointerFrame) {
      pointerFrame = requestAnimationFrame(() => {
        pointerFrame = 0;
        if (pointerX !== view.pointerX || pointerY !== view.pointerY) updateView({ pointerX, pointerY });
      });
    }
  }
  document.addEventListener("visibilitychange", onMotionChange);
  reducedMotion.addEventListener("change", onMotionChange);
  compact.addEventListener("change", onCompactChange);
  window.addEventListener("resize", onWindowResize);
  window.addEventListener("pointermove", onPointer, { passive: true });
  window.addEventListener("pointerdown", onPointer, { passive: true });

  function activate(next) {
    renderer = next;
    if (pendingPulse) {
      renderer.pulse(pendingPulse);
      pendingPulse = 0;
    }
  }
  function announce(name, label) {
    backend = name;
    onBackendReady?.(label);
  }
  function replaceCanvas() {
    // A transferred canvas or one bound to WebGPU cannot acquire a 2D context.
    const next = canvas.cloneNode(false);
    canvas.replaceWith(next);
    canvas = next;
  }

  async function startLocalCanvas() {
    try {
      const { createCanvasScene } = await import("./js/canvas-scene.js");
      if (destroyed) return;
      const draw = createCanvasScene(canvas);
      activate(createSceneAnimation(canvas, view, draw));
      announce("canvas2d", translate("CANVAS-2D // FALLBACK"));
    } catch {
      if (destroyed) return;
      canvas.remove();
      announce("static", translate("STATIC BACKGROUND"));
    }
  }

  function startCanvasWorker() {
    if (typeof Worker !== "function" || typeof canvas.transferControlToOffscreen !== "function") return false;
    let worker;
    let transferred = false;
    try {
      worker = new Worker(new URL("./js/canvas-scene-worker.js", import.meta.url), {
        type: "module", name: "FlagForge Canvas 2D",
      });
      const surface = canvas.transferControlToOffscreen();
      transferred = true;
      const remote = {
        update: (next) => worker.postMessage({ type: "view", view: next }),
        pulse: (amount) => worker.postMessage({ type: "pulse", amount }),
        destroy() {
          worker.onmessage = worker.onerror = worker.onmessageerror = null;
          worker.terminate();
        },
      };
      function recover() {
        if (renderer !== remote) return;
        remote.destroy();
        renderer = null;
        replaceCanvas();
        startLocalCanvas();
      }
      worker.onmessage = ({ data }) => {
        if (renderer !== remote) return;
        if (data === "ready") announce("canvas2d", translate("CANVAS-2D // WORKER"));
        if (data === "unavailable") recover();
      };
      worker.onerror = worker.onmessageerror = (event) => {
        event.preventDefault();
        recover();
      };
      worker.postMessage({ type: "init", canvas: surface, view }, [surface]);
      activate(remote);
      return true;
    } catch {
      worker?.terminate();
      if (transferred) replaceCanvas();
      return false;
    }
  }

  function startCanvasFallback() {
    if (destroyed) return;
    backend = "initializing";
    renderer?.destroy();
    renderer = null;
    if (releaseGpu) {
      releaseGpu();
      releaseGpu = null;
      replaceCanvas();
    }
    if (!startCanvasWorker()) startLocalCanvas();
  }

  async function initWebGpu() {
    const gpu = navigator.gpu;
    if (!gpu) return false;
    const adapter = await gpu.requestAdapter();
    if (!adapter || destroyed) return false;
    const device = await adapter.requestDevice();
    if (!device) return false;
    if (destroyed) {
      device.destroy();
      return false;
    }
    const context = canvas.getContext("webgpu");
    if (!context) {
      device.destroy();
      return false;
    }
    releaseGpu = () => {
      context.unconfigure();
      device.destroy();
    };
    const format = gpu.getPreferredCanvasFormat();
    canvas.width = view.w;
    canvas.height = view.h;
    context.configure({ device, format, alphaMode: "opaque" });

    const shaderModule = device.createShaderModule({ label: "flagforge_cyberlab_bg", code: WGSL_SHADER });
    const pipeline = await device.createRenderPipelineAsync({
      label: "flagforge_bg_pipeline",
      layout: "auto",
      vertex: { module: shaderModule, entryPoint: "vs_main" },
      fragment: { module: shaderModule, entryPoint: "fs_main", targets: [{ format }] },
      primitive: { topology: "triangle-list" },
    });
    if (destroyed) return false;
    const uniformBuffer = device.createBuffer({
      size: 48,
      usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
    });
    const bindGroup = device.createBindGroup({
      layout: pipeline.getBindGroupLayout(0),
      entries: [{ binding: 0, resource: { buffer: uniformBuffer } }],
    });
    const uniformData = new Float32Array(12);
    device.lost.then(() => {
      if (!destroyed && backend === "webgpu") startCanvasFallback();
    });

    function draw(frame, settings) {
      uniformData[0] = frame.elapsed;
      uniformData[1] = settings.w;
      uniformData[2] = settings.h;
      uniformData[3] = frame.pulse;
      uniformData[4] = frame.mouseX;
      uniformData[5] = frame.mouseY;
      uniformData[6] = settings.scene;
      uniformData[7] = frame.previousScene;
      uniformData[8] = frame.blend;
      uniformData[9] = settings.activity;
      uniformData[10] = settings.reducedMotion ? 1 : 0;
      uniformData[11] = settings.w / settings.h;
      device.queue.writeBuffer(uniformBuffer, 0, uniformData);

      let textureView;
      try {
        textureView = context.getCurrentTexture().createView();
      } catch {
        startCanvasFallback();
        return;
      }
      const encoder = device.createCommandEncoder();
      const pass = encoder.beginRenderPass({
        colorAttachments: [
          {
            view: textureView,
            loadOp: "clear",
            clearValue: { r: 0.017, g: 0.023, b: 0.038, a: 1 },
            storeOp: "store",
          },
        ],
      });
      pass.setPipeline(pipeline);
      pass.setBindGroup(0, bindGroup);
      pass.draw(3);
      pass.end();
      device.queue.submit([encoder.finish()]);
    }

    activate(createSceneAnimation(canvas, view, draw));
    announce("webgpu", translate("WEBGPU // WGSL LIVE"));
    return true;
  }

  initWebGpu().then((ok) => { if (!ok) startCanvasFallback(); }, startCanvasFallback);
  return {
    setScene(viewName) {
      const scene = SCENE_INDEX[viewName] ?? 0;
      if (scene !== view.scene) updateView({ scene });
    },
    setActivity(level) {
      const activity = Math.max(0, Math.min(1, Number(level) || 0));
      if (activity !== view.activity) updateView({ activity });
    },
    setPaused(paused) {
      if (Boolean(paused) !== view.paused) updateView({ paused: Boolean(paused) });
    },
    pulse(intensity = 0.9) {
      if (view.reducedMotion) return;
      const amount = Math.max(0, Math.min(1, intensity));
      if (renderer) renderer.pulse(amount);
      else pendingPulse = Math.max(pendingPulse, amount);
    },
    isPaused: () => view.paused,
    getBackend: () => backend,
    destroy() {
      destroyed = true;
      renderer?.destroy();
      renderer = null;
      releaseGpu?.();
      releaseGpu = null;
      cancelAnimationFrame(pointerFrame);
      resizeObserver?.disconnect();
      document.removeEventListener("visibilitychange", onMotionChange);
      reducedMotion.removeEventListener("change", onMotionChange);
      compact.removeEventListener("change", onCompactChange);
      window.removeEventListener("resize", onWindowResize);
      window.removeEventListener("pointermove", onPointer);
      window.removeEventListener("pointerdown", onPointer);
    },
  };
}
