/**
 * FlagForge CyberLab — Real Data-Bound Telemetry & Analytics Charts
 *
 * Every chart in this module binds strictly to live VSR API records
 * (events, challenges, teams, teamMembers, registrations, solves).
 * Zero decorative mock curves or synthetic placeholder bars.
 */

import { enumLabel, formatNumber, locale, plural, translate } from "./js/i18n.js";

const SERIES_COLORS = ["#ffd07a", "#f5a623", "#34d399", "#60a5fa", "#c084fc"];

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function parseTimestamp(value) {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

function formatShortTime(ms) {
  if (!ms) return "—";
  const d = new Date(ms);
  return d.toLocaleString(locale, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatClock(ms) {
  if (!ms) return "—";
  const d = new Date(ms);
  return d.toLocaleTimeString(locale, {
    hour: "2-digit",
    minute: "2-digit",
  });
}

function smoothPath(points) {
  if (!points.length) return "";
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x} ${points[0].y}`;
  for (let i = 1; i < points.length; i += 1) {
    const prev = points[i - 1];
    const cur = points[i];
    const cx = (prev.x + cur.x) / 2;
    d += ` C ${cx} ${prev.y}, ${cx} ${cur.y}, ${cur.x} ${cur.y}`;
  }
  return d;
}

function renderEmptyChart(title, subtitle, height = 190) {
  return `
    <div class="chart-empty" style="min-height:${height}px;">
      <div class="chart-empty-title">${escapeHtml(title)}</div>
      <div class="chart-empty-sub">${escapeHtml(subtitle)}</div>
    </div>
  `;
}

/**
 * 1. Multi-series Cumulative Score Progression Chart
 *    Plots top scoring squads over actual chronological solve timestamps.
 */
export function renderScoreProgressionChart({ solves, teams, maxPoints = 0 }) {
  if (!solves || solves.length === 0) {
    return renderEmptyChart(
      translate("0 VERIFIED CAPTURES RECORDED"),
      translate("Cumulative squad score curves plot automatically from live Solve timestamps once flags are captured."),
      215
    );
  }

  const ordered = [...solves].sort((a, b) => {
    const ta = parseTimestamp(a.created_at) ?? 0;
    const tb = parseTimestamp(b.created_at) ?? 0;
    if (ta !== tb) return ta - tb;
    return (a.id ?? 0) - (b.id ?? 0);
  });

  // Single-pass index: accumulate totals & solve indices per team
  const teamById = new Map((teams || []).map((t) => [t.id, t]));
  const totalsByTeam = new Map();
  const solvesByTeam = new Map();
  const times = new Array(ordered.length);
  let minT = Infinity;
  let maxT = -Infinity;
  for (let idx = 0; idx < ordered.length; idx += 1) {
    const s = ordered[idx];
    const t = parseTimestamp(s.created_at) ?? idx * 60000;
    times[idx] = t;
    if (t < minT) minT = t;
    if (t > maxT) maxT = t;
    totalsByTeam.set(s.team_id, (totalsByTeam.get(s.team_id) || 0) + Number(s.awarded_points || 0));
    let list = solvesByTeam.get(s.team_id);
    if (!list) {
      list = [];
      solvesByTeam.set(s.team_id, list);
    }
    list.push(idx);
  }
  const topTeamIds = Array.from(totalsByTeam.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([teamId]) => teamId);

  const sameTimeSpan = maxT - minT < 5000;

  const padL = 52;
  const padR = 20;
  const padT = 18;
  const padB = 34;
  const width = 660;
  const height = 220;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const teamValues = Array.from(totalsByTeam.values());
  const maxTeamPts = teamValues.length ? Math.max(...teamValues) : 0;
  const peakScore = Math.max(100, maxTeamPts, maxPoints ? Math.min(maxPoints, maxTeamPts * 1.15) : 0);
  const yMax = Math.ceil(peakScore / 100) * 100;

  const mapX = (t, index) => {
    if (ordered.length === 1) return padL + plotW * 0.55;
    if (sameTimeSpan) {
      return padL + (index / Math.max(1, ordered.length - 1)) * plotW;
    }
    return padL + ((t - minT) / Math.max(1, maxT - minT)) * plotW;
  };
  const mapY = (pts) => padT + plotH - (pts / Math.max(1, yMax)) * plotH;

  const seriesHtml = [];
  const legendHtml = [];

  topTeamIds.forEach((teamId, sIdx) => {
    const color = SERIES_COLORS[sIdx % SERIES_COLORS.length];
    const team = teamById.get(teamId);
    const label = team ? `[${team.tag}] ${team.name}` : translate("Squad #{id}", { id: String(teamId) });

    let running = 0;
    const pts = [{ x: padL, y: mapY(0), score: 0, label, timeLabel: formatShortTime(minT), delta: 0 }];

    const teamIndices = solvesByTeam.get(teamId) || [];
    for (const idx of teamIndices) {
      const solve = ordered[idx];
      const delta = Number(solve.awarded_points || 0);
      running += delta;
      const x = Math.round(mapX(times[idx], idx) * 10) / 10;
      const y = Math.round(mapY(running) * 10) / 10;
      pts.push({
        x,
        y,
        score: running,
        delta,
        label,
        handle: solve.solver_handle,
        timeLabel: formatShortTime(times[idx]),
      });
    }

    // Extend horizontal plateau to right edge so current standing is clear
    const last = pts[pts.length - 1];
    if (last && last.x < padL + plotW) {
      pts.push({ ...last, x: padL + plotW, syntheticEnd: true });
    }

    const lineD = smoothPath(pts);
    const areaD =
      sIdx === 0
        ? `${lineD} L ${pts[pts.length - 1].x} ${padT + plotH} L ${pts[0].x} ${padT + plotH} Z`
        : "";

    const dots = pts
      .filter((p, i) => i > 0 && !p.syntheticEnd)
      .map(
        (p) => `
        ${
          sIdx === 0
            ? `<line x1="${p.x}" y1="${p.y}" x2="${p.x}" y2="${padT + plotH}" stroke="${color}" stroke-opacity="0.22" stroke-dasharray="2 3" pointer-events="none" />`
            : ""
        }
        <circle cx="${p.x}" cy="${p.y}" r="10" fill="${color}" fill-opacity="0.18" pointer-events="none" />
        <circle
          cx="${p.x}" cy="${p.y}" r="4.2"
          fill="${color}" stroke="#05070b" stroke-width="1.5"
          class="chart-hit"
          data-chart-tip="${escapeHtml(translate("{label} | +{delta} PTS → {score} PTS ({value} · {timeLabel})", { label: p.label, delta: p.delta, score: p.score, value: p.handle || translate("Player"), timeLabel: p.timeLabel }))}"
        />
      `
      )
      .join("");

    seriesHtml.push(`
      ${areaD ? `<path d="${areaD}" fill="url(#scoreProgFill)" />` : ""}
      <path d="${lineD}" stroke="${color}" stroke-width="${sIdx === 0 ? 2.4 : 1.5}" fill="none" stroke-opacity="${sIdx === 0 ? 1 : 0.8}" ${sIdx === 0 ? 'filter="url(#cyberAmberBloom)"' : ""} />
      ${dots}
    `);

    legendHtml.push(`
      <span class="chart-legend-item">
        <span class="chart-swatch" style="background:${color};"></span>
        <span>${escapeHtml(label)}</span>
        <strong class="mono">${formatNumber(running)}</strong>
      </span>
    `);
  });

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((frac) => {
    const val = Math.round(yMax * frac);
    const y = Math.round(mapY(val) * 10) / 10;
    return `
      <line x1="${padL}" y1="${y}" x2="${padL + plotW}" y2="${y}" stroke="rgba(180,196,220,${frac === 0 ? 0.22 : 0.08})" stroke-dasharray="${frac === 0 ? "" : "3 4"}" />
      <text x="${padL - 8}" y="${y + 3}" text-anchor="end" fill="#647187" font-family="monospace" font-size="9">${formatNumber(val)}</text>
    `;
  });

  const xLabels = sameTimeSpan
    ? [
        { x: padL, text: translate("START") },
        { x: padL + plotW / 2, text: plural("{count} capture", "{count} captures", ordered.length) },
        { x: padL + plotW, text: formatClock(maxT) },
      ]
    : [
        { x: padL, text: formatShortTime(minT) },
        { x: padL + plotW / 2, text: formatShortTime(Math.round((minT + maxT) / 2)) },
        { x: padL + plotW, text: formatShortTime(maxT) },
      ];

  return `
    <div class="chart-legend">${legendHtml.join("")}</div>
    <svg class="viz-svg" viewBox="0 0 ${width} ${height}" fill="none" role="img" aria-label="${escapeHtml(translate("Squad score progression over time"))}">
      <defs>
        <filter id="cyberAmberBloom" x="-15%" y="-25%" width="130%" height="150%">
          <feGaussianBlur stdDeviation="3.2" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <linearGradient id="scoreProgFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#f5a623" stop-opacity="0.42" />
          <stop offset="65%" stop-color="#f5a623" stop-opacity="0.08" />
          <stop offset="100%" stop-color="#f5a623" stop-opacity="0.0" />
        </linearGradient>
      </defs>
      ${yTicks.join("")}
      ${xLabels
        .map(
          (xl, idx) =>
            `<text x="${xl.x}" y="${height - 10}" text-anchor="${
              idx === 0 ? "start" : idx === xLabels.length - 1 ? "end" : "middle"
            }" fill="#647187" font-family="monospace" font-size="9">${escapeHtml(xl.text)}</text>`
        )
        .join("")}
      ${seriesHtml.join("")}
    </svg>
  `;
}

/**
 * 2. Domain Point Pool vs. Verified Captures Chart
 *    Strictly bound to real challenges and solves per category.
 */
export function renderDomainPerformanceChart({ challenges, solves, categories }) {
  const cats = categories || ["web", "crypto", "pwn", "rev", "forensics", "osint", "misc"];
  const challengeById = new Map();
  const rowByCat = new Map(
    cats.map((cat) => [cat, { cat, challengeCount: 0, poolPts: 0, solveCount: 0, capturedPts: 0 }])
  );

  for (const c of challenges || []) {
    challengeById.set(c.id, c);
    const bucket = rowByCat.get(c.category);
    if (bucket) {
      bucket.challengeCount += 1;
      bucket.poolPts += Number(c.points || 0);
    }
  }
  for (const s of solves || []) {
    const ch = challengeById.get(s.challenge_id);
    const bucket = ch ? rowByCat.get(ch.category) : null;
    if (bucket) {
      bucket.solveCount += 1;
      bucket.capturedPts += Number(s.awarded_points || 0);
    }
  }

  const rows = cats.map((cat) => rowByCat.get(cat));

  const maxPts = Math.max(100, ...rows.map((r) => Math.max(r.poolPts, r.capturedPts)));
  const width = 640;
  const height = 205;
  const padL = 48;
  const padR = 16;
  const padT = 18;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const colW = plotW / rows.length;

  const yTicks = [0, 0.5, 1].map((frac) => {
    const val = Math.round(maxPts * frac);
    const y = Math.round(padT + plotH - frac * plotH);
    return `
      <line x1="${padL}" y1="${y}" x2="${padL + plotW}" y2="${y}" stroke="rgba(180,196,220,${frac === 0 ? 0.22 : 0.08})" stroke-dasharray="${frac === 0 ? "" : "3 4"}" />
      <text x="${padL - 8}" y="${y + 3}" text-anchor="end" fill="#647187" font-family="monospace" font-size="9">${val}</text>
    `;
  });

  const bars = rows
    .map((r, i) => {
      const cx = padL + i * colW + colW / 2;
      const barW = Math.min(26, colW * 0.32);
      const poolH = r.poolPts > 0 ? Math.max(4, Math.round((r.poolPts / maxPts) * plotH)) : 0;
      const capH = r.capturedPts > 0 ? Math.max(4, Math.round((r.capturedPts / maxPts) * plotH)) : 0;
      const tip = translate("{value} | {challengeCount} target(s) · Pool: {poolPts} PTS · Captured: {capturedPts} PTS ({solveCount} solve{value6})", { value: enumLabel("category", r.cat), challengeCount: r.challengeCount, poolPts: r.poolPts, capturedPts: r.capturedPts, solveCount: r.solveCount, value6: r.solveCount === 1 ? "" : "s" });

      return `
        <g class="chart-hit" data-chart-tip="${escapeHtml(tip)}">
          <rect x="${cx - colW * 0.42}" y="${padT}" width="${colW * 0.84}" height="${plotH}" fill="transparent" />
          ${
            poolH > 0
              ? `<rect x="${cx - barW - 2}" y="${padT + plotH - poolH}" width="${barW}" height="${poolH}" fill="rgba(245,166,35,0.22)" stroke="#f5a623" stroke-opacity="0.72" />`
              : `<line x1="${cx - barW - 2}" y1="${padT + plotH}" x2="${cx - 2}" y2="${padT + plotH}" stroke="rgba(180,196,220,0.2)" />`
          }
          ${
            capH > 0
              ? `<rect x="${cx + 2}" y="${padT + plotH - capH}" width="${barW}" height="${capH}" fill="url(#emeraldBarGrad)" stroke="#34d399" stroke-opacity="0.9" />`
              : `<line x1="${cx + 2}" y1="${padT + plotH}" x2="${cx + barW + 2}" y2="${padT + plotH}" stroke="rgba(52,211,153,0.2)" />`
          }
          <text x="${cx}" y="${padT + plotH + 15}" text-anchor="middle" fill="${
        r.challengeCount > 0 ? "#9ba7bc" : "#525e74"
      }" font-family="monospace" font-size="9">${enumLabel("category", r.cat)}</text>
          <text x="${cx}" y="${padT + plotH + 27}" text-anchor="middle" fill="#647187" font-family="monospace" font-size="8">${translate("{challengeCount}ch / {solveCount}s", { challengeCount: r.challengeCount, solveCount: r.solveCount })}</text>
        </g>
      `;
    })
    .join("");

  return `
    <div class="chart-legend">
      <span class="chart-legend-item"><span class="chart-swatch" style="background:rgba(245,166,35,0.55); border:1px solid #f5a623;"></span><span>${translate("PUBLISHED POINT POOL")}</span></span>
      <span class="chart-legend-item"><span class="chart-swatch" style="background:#34d399;"></span><span>${translate("CAPTURED POINTS")}</span></span>
    </div>
    <svg class="viz-svg" viewBox="0 0 ${width} ${height}" fill="none" role="img" aria-label="${escapeHtml(translate("Domain point pool vs captured points"))}">
      <defs>
        <linearGradient id="emeraldBarGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#34d399" stop-opacity="0.85" />
          <stop offset="100%" stop-color="#34d399" stop-opacity="0.18" />
        </linearGradient>
      </defs>
      ${yTicks.join("")}
      ${bars}
    </svg>
  `;
}

/**
 * 3. Solve Velocity & Cumulative Telemetry Curve
 *    Groups real solves into adaptive chronological buckets. Zero synthetic curves when empty.
 */
export function renderSolveVelocityChart({ solves }) {
  if (!solves || solves.length === 0) {
    return renderEmptyChart(
      translate("TELEMETRY VELOCITY STANDBY // 0 CAPTURES"),
      translate("Real-time capture rate and cumulative curve populate automatically from verified Solve timestamps."),
      188
    );
  }

  const ordered = [...solves]
    .map((s, idx) => ({ ...s, _ms: parseTimestamp(s.created_at) ?? Date.now() + idx * 1000 }))
    .sort((a, b) => a._ms - b._ms || (a.id ?? 0) - (b.id ?? 0));

  const minMs = ordered[0]._ms;
  const maxMs = ordered[ordered.length - 1]._ms;
  const spanMs = Math.max(60_000, maxMs - minMs);

  let bucketMs = 60_000; // 1 min
  let bucketLabel = translate("PER MINUTE");
  if (spanMs > 48 * 3600_000) {
    bucketMs = 24 * 3600_000;
    bucketLabel = translate("PER DAY");
  } else if (spanMs > 3 * 3600_000) {
    bucketMs = 3600_000;
    bucketLabel = translate("PER HOUR");
  } else if (spanMs > 20 * 60_000) {
    bucketMs = 5 * 60_000;
    bucketLabel = translate("PER 5 MIN");
  }

  const startBucket = Math.floor(minMs / bucketMs) * bucketMs;
  const endBucket = Math.floor(maxMs / bucketMs) * bucketMs;
  const bucketCount = Math.min(24, Math.max(1, Math.floor((endBucket - startBucket) / bucketMs) + 1));
  const stepMs = bucketCount === 1 ? bucketMs : Math.ceil((endBucket - startBucket + bucketMs) / bucketCount);

  const buckets = Array.from({ length: bucketCount }, (_, i) => ({
    start: startBucket + i * stepMs,
    count: 0,
    points: 0,
    cumulative: 0,
  }));

  for (const s of ordered) {
    const idx = Math.min(buckets.length - 1, Math.max(0, Math.floor((s._ms - startBucket) / stepMs)));
    buckets[idx].count += 1;
    buckets[idx].points += Number(s.awarded_points || 0);
  }
  let cum = 0;
  for (const b of buckets) {
    cum += b.count;
    b.cumulative = cum;
  }

  const width = 640;
  const height = 192;
  const padL = 42;
  const padR = 42;
  const padT = 18;
  const padB = 32;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxCount = Math.max(1, ...buckets.map((b) => b.count));
  const maxCum = Math.max(1, cum);

  const colW = plotW / buckets.length;
  const curvePts = buckets.map((b, i) => ({
    x: Math.round((padL + i * colW + colW / 2) * 10) / 10,
    y: Math.round((padT + plotH - (b.cumulative / maxCum) * plotH) * 10) / 10,
    b,
  }));

  const fullCurvePts =
    curvePts.length === 1
      ? [
          { x: padL, y: padT + plotH, synthetic: true },
          curvePts[0],
          { x: padL + plotW, y: curvePts[0].y, synthetic: true },
        ]
      : curvePts;

  const lineD = smoothPath(fullCurvePts);
  const areaD =
    fullCurvePts.length > 1
      ? `${lineD} L ${fullCurvePts[fullCurvePts.length - 1].x} ${padT + plotH} L ${fullCurvePts[0].x} ${padT + plotH} Z`
      : "";

  const barsHtml = buckets
    .map((b, i) => {
      const bw = Math.min(28, Math.max(6, colW * 0.45));
      const bx = padL + i * colW + (colW - bw) / 2;
      const bh = b.count > 0 ? Math.max(4, Math.round((b.count / maxCount) * (plotH * 0.78))) : 0;
      const tip = translate("{start} | {count} capture(s) (+{points} PTS) · Cumulative: {cumulative}", { start: formatShortTime(b.start), count: b.count, points: b.points, cumulative: b.cumulative });
      return `
        <g class="chart-hit" data-chart-tip="${escapeHtml(tip)}">
          <rect x="${padL + i * colW}" y="${padT}" width="${colW}" height="${plotH}" fill="transparent" />
          ${
            bh > 0
              ? `<rect x="${bx}" y="${padT + plotH - bh}" width="${bw}" height="${bh}" fill="rgba(245,166,35,0.34)" stroke="#f5a623" stroke-opacity="0.7" />`
              : ""
          }
        </g>
      `;
    })
    .join("");

  const dotsHtml = curvePts
    .map(
      (p) => `
      <circle cx="${p.x}" cy="${p.y}" r="3.4" fill="#ffd07a" stroke="#05070b" stroke-width="1.2"
        class="chart-hit"
        data-chart-tip="${escapeHtml(translate("{start} | Cumulative: {cumulative} solve(s)", { start: formatShortTime(p.b.start), cumulative: p.b.cumulative }))}" />
    `
    )
    .join("");

  return `
    <div class="chart-legend">
      <span class="chart-legend-item"><span class="chart-swatch" style="background:rgba(245,166,35,0.5);"></span><span>${translate("CAPTURES {bucketLabel}", { bucketLabel: bucketLabel })}</span></span>
      <span class="chart-legend-item"><span class="chart-swatch" style="background:#ffd07a;"></span><span>${translate("CUMULATIVE TOTAL ({cum})", { cum: cum })}</span></span>
    </div>
    <svg class="viz-svg" viewBox="0 0 ${width} ${height}" fill="none" role="img" aria-label="${escapeHtml(translate("Solve velocity and cumulative captures"))}">
      <defs>
        <filter id="velAmberBloom" x="-15%" y="-25%" width="130%" height="150%">
          <feGaussianBlur stdDeviation="2.8" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <linearGradient id="velFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#ffd07a" stop-opacity="0.34" />
          <stop offset="100%" stop-color="#ffd07a" stop-opacity="0.0" />
        </linearGradient>
      </defs>
      <line x1="${padL}" y1="${padT + plotH}" x2="${padL + plotW}" y2="${padT + plotH}" stroke="rgba(180,196,220,0.22)" />
      <line x1="${padL}" y1="${padT + plotH / 2}" x2="${padL + plotW}" y2="${padT + plotH / 2}" stroke="rgba(180,196,220,0.08)" stroke-dasharray="3 4" />
      <line x1="${padL}" y1="${padT}" x2="${padL + plotW}" y2="${padT}" stroke="rgba(180,196,220,0.08)" stroke-dasharray="3 4" />
      <text x="${padL - 8}" y="${padT + 4}" text-anchor="end" fill="#647187" font-family="monospace" font-size="9">${maxCount}</text>
      <text x="${padL - 8}" y="${padT + plotH + 3}" text-anchor="end" fill="#647187" font-family="monospace" font-size="9">0</text>
      <text x="${padL + plotW + 8}" y="${padT + 4}" text-anchor="start" fill="#ffd07a" font-family="monospace" font-size="9">${maxCum}</text>
      <text x="${padL}" y="${height - 8}" text-anchor="start" fill="#647187" font-family="monospace" font-size="9">${escapeHtml(formatShortTime(buckets[0].start))}</text>
      <text x="${padL + plotW}" y="${height - 8}" text-anchor="end" fill="#647187" font-family="monospace" font-size="9">${escapeHtml(formatShortTime(buckets[buckets.length - 1].start))}</text>
      ${barsHtml}
      ${areaD ? `<path d="${areaD}" fill="url(#velFill)" pointer-events="none" />` : ""}
      ${fullCurvePts.length > 1 ? `<path d="${lineD}" stroke="#ffd07a" stroke-width="2.1" fill="none" filter="url(#velAmberBloom)" pointer-events="none" />` : ""}
      ${dotsHtml}
    </svg>
  `;
}

/**
 * 4. Challenge Solve Rate & Bottleneck Telemetry Bars
 *    Shows real solve count & capture rate per challenge so admins can spot uncracked targets.
 */
export function renderChallengeSolveRateChart({ challenges, solves, teams, registeredCount = 0 }) {
  if (!challenges || challenges.length === 0) {
    return renderEmptyChart(
      translate("NO TARGETS IN SCOPE"),
      translate("Deploy or publish challenges to track per-target solve rates and bottleneck telemetry."),
      150
    );
  }

  const teamById = new Map((teams || []).map((t) => [t.id, t]));
  const firstBloodByCh = new Map();
  const solveCounts = new Map();
  for (const s of solves || []) {
    solveCounts.set(s.challenge_id, (solveCounts.get(s.challenge_id) || 0) + 1);
    if (!firstBloodByCh.has(s.challenge_id)) {
      firstBloodByCh.set(s.challenge_id, s);
    }
  }

  const denom = Math.max(1, registeredCount || teams?.length || 1, ...Array.from(solveCounts.values()));
  const sorted = [...challenges].sort((a, b) => {
    const sa = solveCounts.get(a.id) ?? Number(a.solve_count || 0);
    const sb = solveCounts.get(b.id) ?? Number(b.solve_count || 0);
    if (sb !== sa) return sb - sa;
    return Number(a.points || 0) - Number(b.points || 0);
  });

  return `
    <div class="hbar-chart">
      ${sorted
        .map((ch) => {
          const count = solveCounts.get(ch.id) ?? Number(ch.solve_count || 0);
          const pct = Math.min(100, Math.round((count / denom) * 100));
          const fb = firstBloodByCh.get(ch.id);
          const fbTeam = fb ? teamById.get(fb.team_id) : null;
          const statusClass = count === 0 ? "is-zero" : pct >= 70 ? "is-high" : "is-mid";
          const tip = translate("{title} ({points} PTS · {value} · {value4}) | {count} solve(s) ({pct}% of {denom} active squad base){value8}", { title: ch.title, points: ch.points, value: enumLabel("category", ch.category), value4: enumLabel("difficulty", ch.difficulty), count: count, pct: pct, denom: denom, value8: fbTeam ? translate(" · First Blood: [{tag}]", { tag: fbTeam.tag }) : translate(" · Unsolved") });
          return `
            <div class="hbar-row is-clickable chart-hit" data-drill-challenge="${ch.id}" data-chart-tip="${escapeHtml(tip)}">
              <div class="hbar-meta">
                <span class="hbar-name">
                  ${escapeHtml(ch.title)}
                  <span class="badge badge-category">${escapeHtml(enumLabel("category", ch.category))}</span>
                  ${ch.status !== "published" ? `<span class="badge badge-${escapeHtml(ch.status)}">${escapeHtml(enumLabel("status", ch.status))}</span>` : ""}
                </span>
                <span class="mono small">
                  ${fbTeam ? `<span class="badge badge-danger" style="margin-right:0.35rem;">${translate("1ST [{tag}]", { tag: escapeHtml(fbTeam.tag) })}</span>` : ""}
                  <span class="text-muted">${plural("{count} solve · {points} PTS", "{count} solves · {points} PTS", count, { points: ch.points })}</span>
                </span>
              </div>
              <div class="hbar-track">
                <div class="hbar-fill ${statusClass}" style="width:${count > 0 ? Math.max(4, pct) : 0}%;"></div>
              </div>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

/**
 * 5. Real Squad Performance & Roster Distribution Bars
 */
export function renderSquadMetricsChart({ teams, solves, registrations }) {
  if (!teams || teams.length === 0) {
    return renderEmptyChart(
      translate("0 SQUADS DEPLOYED"),
      translate("Squad score, solve, and roster telemetry populate automatically once teams register."),
      150
    );
  }

  const ptsByTeam = new Map();
  const solvesByTeam = new Map();
  for (const s of solves || []) {
    ptsByTeam.set(s.team_id, (ptsByTeam.get(s.team_id) || 0) + Number(s.awarded_points || 0));
    solvesByTeam.set(s.team_id, (solvesByTeam.get(s.team_id) || 0) + 1);
  }
  const regsByTeam = new Map();
  for (const r of registrations || []) {
    regsByTeam.set(r.team_id, (regsByTeam.get(r.team_id) || 0) + 1);
  }

  const stats = teams
    .map((t) => ({
      team: t,
      pts: ptsByTeam.get(t.id) || 0,
      solveCount: solvesByTeam.get(t.id) || 0,
      members: Number(t.member_count || 0),
      regs: regsByTeam.get(t.id) || 0,
    }))
    .sort((a, b) => b.pts - a.pts || b.members - a.members)
    .slice(0, 10);

  const usePoints = stats.some((s) => s.pts > 0);
  const maxVal = usePoints
    ? Math.max(1, ...stats.map((x) => x.pts))
    : Math.max(1, ...stats.map((x) => x.members));

  return `
    <div class="hbar-chart">
      ${stats
        .map((s) => {
          const val = usePoints ? s.pts : s.members;
          const pct = Math.min(100, Math.round((val / maxVal) * 100));
          const tip = translate("[{tag}] {name} | {pts} PTS · {solveCount} solve(s) · {members} operator(s) · {regs} event link(s)", { tag: s.team.tag, name: s.team.name, pts: s.pts, solveCount: s.solveCount, members: s.members, regs: s.regs });
          return `
            <div class="hbar-row is-clickable chart-hit" data-open-dossier="${s.team.id}" data-chart-tip="${escapeHtml(tip)}">
              <div class="hbar-meta">
                <span class="hbar-name"><strong>[${escapeHtml(s.team.tag)}]</strong> ${escapeHtml(s.team.name)}</span>
                <span class="mono small text-muted">
                  <strong style="color:var(--amber-bright);">${translate("{pts} PTS", { pts: s.pts })}</strong>
                  ${translate("· {solveCount}S · {members} OPS · {regs} EV", { solveCount: s.solveCount, members: s.members, regs: s.regs })}
                </span>
              </div>
              <div class="hbar-track">
                <div class="hbar-fill ${s.pts > 0 ? "is-high" : "is-mid"}" style="width:${val > 0 ? Math.max(5, pct) : 0}%;"></div>
              </div>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

/**
 * 6. Real Squad-to-Event Registration Topology Graph
 *    Zero phantom NODE-01 placeholders — plots only actual teams & real event links.
 */
export function renderLiveNetworkGraph({ teams, events, registrations, solves }) {
  if (!teams || teams.length === 0) {
    return renderEmptyChart(
      translate("0 ACTIVE SQUAD NODES"),
      translate("Create or join a squad below and register for an operation to map live squad-to-event topology."),
      210
    );
  }

  const width = 640;
  const height = 224;
  const visibleEvents = (events || []).slice(0, 6);
  const visibleTeams = teams.slice(0, 10);

  // Left column: Real Operations (Events), Right column: Real Squads
  const evNodes = visibleEvents.map((ev, i) => ({
    ev,
    x: 162,
    y:
      visibleEvents.length === 1
        ? height / 2
        : 36 + (i * (height - 72)) / Math.max(1, visibleEvents.length - 1),
  }));

  const ptsByTeam = new Map();
  for (const s of solves || []) {
    ptsByTeam.set(s.team_id, (ptsByTeam.get(s.team_id) || 0) + Number(s.awarded_points || 0));
  }

  const teamNodes = visibleTeams.map((team, i) => ({
    team,
    pts: ptsByTeam.get(team.id) || 0,
    x: 500,
    y:
      visibleTeams.length === 1
        ? height / 2
        : 28 + (i * (height - 56)) / Math.max(1, visibleTeams.length - 1),
  }));

  const evById = new Map(evNodes.map((n) => [n.ev.id, n]));
  const teamById = new Map(teamNodes.map((n) => [n.team.id, n]));

  const edges = (registrations || [])
    .filter((r) => evById.has(r.event_id) && teamById.has(r.team_id))
    .map((r) => {
      const a = evById.get(r.event_id);
      const b = teamById.get(r.team_id);
      const mx = (a.x + b.x) / 2;
      const d = `M ${a.x + 12} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${b.x - 12} ${b.y}`;
      return `<path d="${d}" stroke="#f5a623" stroke-opacity="0.48" stroke-width="1.35" fill="none" />`;
    });

  return `
    <svg class="viz-svg" viewBox="0 0 ${width} ${height}" fill="none" role="img" aria-label="${escapeHtml(translate("Live squad to event registration links"))}">
      <text x="16" y="16" fill="#647187" font-family="monospace" font-size="9" letter-spacing="1.4">${translate("OPERATIONS ({value})", { value: visibleEvents.length })}</text>
      <text x="${width - 16}" y="16" text-anchor="end" fill="#647187" font-family="monospace" font-size="9" letter-spacing="1.4">${translate("REGISTERED SQUADS ({value})", { value: visibleTeams.length })}</text>
      ${edges.join("")}
      ${evNodes
        .map(
          (n) => `
          <g class="chart-hit" data-chart-tip="${escapeHtml(translate("OPERATION: {title} ({value}) · {value3} squad(s) · {value4} target(s)", { title: n.ev.title, value: enumLabel("status", n.ev.status), value3: n.ev.registered_teams ?? 0, value4: n.ev.published_challenges ?? 0 }))}">
            <rect x="${n.x - 10}" y="${n.y - 10}" width="20" height="20" fill="#090d14" stroke="#f5a623" stroke-width="1.3" />
            <rect x="${n.x - 4}" y="${n.y - 4}" width="8" height="8" fill="${n.ev.status === "live" ? "#34d399" : "#f5a623"}" />
            <text x="${n.x - 16}" y="${n.y + 3}" text-anchor="end" fill="#e9eef6" font-family="monospace" font-size="9">${escapeHtml(
              n.ev.title.length > 21 ? `${n.ev.title.slice(0, 20)}…` : n.ev.title
            )}</text>
          </g>
        `
        )
        .join("")}
      ${teamNodes
        .map(
          (n) => `
          <g class="chart-hit" data-chart-tip="${escapeHtml(translate("[{tag}] {name} · {value} op(s) · {pts} PTS", { tag: n.team.tag, name: n.team.name, value: n.team.member_count ?? 0, pts: n.pts }))}">
            <circle cx="${n.x}" cy="${n.y}" r="8" fill="#090d14" stroke="#ffd07a" stroke-width="1.3" />
            <circle cx="${n.x}" cy="${n.y}" r="3" fill="#ffd07a" />
            <text x="${n.x + 14}" y="${n.y + 3}" text-anchor="start" fill="#ffd07a" font-family="monospace" font-size="9">${translate("[{value}] {pts}p", { value: escapeHtml(
              n.team.tag
            ), pts: n.pts })}</text>
          </g>
        `
        )
        .join("")}
    </svg>
  `;
}

/**
 * 7. Anti-Cheat Inter-Solve Cadence & Burst Anomaly Chart
 *    Plots exact chronological interval (seconds) between consecutive captures
 *    by the same squad, highlighting sub-30s burst anomalies in red-amber.
 */
export function renderAntiCheatCadenceChart({ solves, teams, challenges }) {
  if (!solves || solves.length < 2) {
    return renderEmptyChart(
      translate("INSUFFICIENT CAPTURE PAIRS FOR CADENCE ANALYSIS"),
      translate("At least 2 verified captures are required to measure inter-solve intervals and detect rapid-fire burst patterns."),
      188
    );
  }

  const ordered = [...solves]
    .map((s) => ({ ...s, _ms: parseTimestamp(s.created_at) ?? 0 }))
    .sort((a, b) => a._ms - b._ms || (a.id ?? 0) - (b.id ?? 0));

  const teamById = new Map((teams || []).map((t) => [t.id, t]));
  const challengeById = new Map((challenges || []).map((c) => [c.id, c]));
  const lastByTeam = new Map();
  const points = [];
  for (const s of ordered) {
    const prev = lastByTeam.get(s.team_id);
    if (prev && s._ms && prev._ms) {
      const deltaSec = Math.max(0, Math.round((s._ms - prev._ms) / 1000));
      const team = teamById.get(s.team_id);
      const ch = challengeById.get(s.challenge_id);
      points.push({
        solve: s,
        deltaSec,
        isBurst: deltaSec <= 30,
        isFast: deltaSec > 30 && deltaSec <= 90,
        teamLabel: team ? `[${team.tag}]` : `#${s.team_id}`,
        chTitle: ch?.title || translate("Target #{id}", { id: String(s.challenge_id) }),
      });
    }
    lastByTeam.set(s.team_id, s);
  }

  if (points.length === 0) {
    return renderEmptyChart(
      translate("0 CONSECUTIVE SAME-SQUAD CAPTURES YET"),
      translate("Cadence anomaly bars plot automatically once a squad records 2 or more captures."),
      188
    );
  }

  const width = 640;
  const height = 192;
  const padL = 52;
  const padR = 20;
  const padT = 18;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxSec = Math.max(120, Math.min(3600, ...points.map((p) => p.deltaSec)));
  const clampSec = (v) => Math.min(maxSec, v);
  const mapY = (sec) => padT + plotH - (clampSec(sec) / maxSec) * plotH;
  const burstY = Math.round(mapY(30) * 10) / 10;

  const colW = plotW / points.length;
  const bars = points
    .map((p, i) => {
      const bw = Math.min(28, Math.max(8, colW * 0.48));
      const bx = padL + i * colW + (colW - bw) / 2;
      const topY = mapY(p.deltaSec);
      const bh = Math.max(4, padT + plotH - topY);
      const fill = p.isBurst
        ? "rgba(248, 113, 113, 0.72)"
        : p.isFast
          ? "rgba(245, 166, 35, 0.55)"
          : "rgba(52, 211, 153, 0.45)";
      const stroke = p.isBurst ? "#f87171" : p.isFast ? "#ffd07a" : "#34d399";
      const tip = translate("{teamLabel} -> {chTitle} | Interval: {deltaSec}s ({solverhandle}) · {value}", { teamLabel: p.teamLabel, chTitle: p.chTitle, deltaSec: p.deltaSec, solverhandle: p.solve.solver_handle, value: p.isBurst ? translate("ALERT: SUB-30S BURST") : p.isFast ? translate("FAST CADENCE") : translate("NORMAL CADENCE") });
      return `
        <g class="chart-hit" data-chart-tip="${escapeHtml(tip)}">
          <rect x="${padL + i * colW}" y="${padT}" width="${colW}" height="${plotH}" fill="transparent" />
          <rect x="${bx}" y="${topY}" width="${bw}" height="${bh}" fill="${fill}" stroke="${stroke}" stroke-width="1.1" />
          <text x="${bx + bw / 2}" y="${padT + plotH + 14}" text-anchor="middle" fill="#647187" font-family="monospace" font-size="8">${escapeHtml(
        p.teamLabel
      )}</text>
          <text x="${bx + bw / 2}" y="${padT + plotH + 25}" text-anchor="middle" fill="${
        p.isBurst ? "#f87171" : "#647187"
      }" font-family="monospace" font-size="8">${translate("{deltaSec}s", { deltaSec: p.deltaSec })}</text>
        </g>
      `;
    })
    .join("");

  return `
    <div class="chart-legend">
      <span class="chart-legend-item"><span class="chart-swatch" style="background:#f87171;"></span><span>${translate("&le;30s BURST ALERT")}</span></span>
      <span class="chart-legend-item"><span class="chart-swatch" style="background:#f5a623;"></span><span>${translate("31–90s FAST")}</span></span>
      <span class="chart-legend-item"><span class="chart-swatch" style="background:#34d399;"></span><span>${translate(">90s NORMAL")}</span></span>
    </div>
    <svg class="viz-svg" viewBox="0 0 ${width} ${height}" fill="none" role="img" aria-label="${escapeHtml(translate("Inter-solve cadence intervals in seconds"))}">
      <rect x="${padL}" y="${burstY}" width="${plotW}" height="${Math.max(2, padT + plotH - burstY)}" fill="rgba(248, 113, 113, 0.08)" />
      <line x1="${padL}" y1="${burstY}" x2="${padL + plotW}" y2="${burstY}" stroke="#f87171" stroke-opacity="0.55" stroke-dasharray="4 4" />
      <text x="${padL - 8}" y="${burstY + 3}" text-anchor="end" fill="#f87171" font-family="monospace" font-size="8">${translate("30s")}</text>
      <line x1="${padL}" y1="${padT + plotH}" x2="${padL + plotW}" y2="${padT + plotH}" stroke="rgba(180,196,220,0.22)" />
      <text x="${padL - 8}" y="${padT + 4}" text-anchor="end" fill="#647187" font-family="monospace" font-size="8">${translate("{maxSec}s", { maxSec: maxSec })}</text>
      <text x="${padL - 8}" y="${padT + plotH + 3}" text-anchor="end" fill="#647187" font-family="monospace" font-size="8">${translate("0s")}</text>
      ${bars}
    </svg>
  `;
}

/**
 * Delegated hover tooltip controller (zero inline event handlers, 100% CSP safe).
 */
export function initChartTooltips() {
  const tipEl = document.getElementById("chart-tooltip");
  if (!tipEl) return;

  let activeTarget = null;
  let tipWidth = 0;
  let tipHeight = 0;
  let viewportW = window.innerWidth;
  let pendingX = 0;
  let pendingY = 0;
  let rafId = 0;

  window.addEventListener(
    "resize",
    () => {
      viewportW = window.innerWidth;
    },
    { passive: true }
  );

  function positionTip() {
    rafId = 0;
    if (!activeTarget) return;
    const pad = 14;
    let left = pendingX + pad;
    let top = pendingY - tipHeight - 10;
    if (left + tipWidth > viewportW - 12) {
      left = Math.max(12, pendingX - tipWidth - pad);
    }
    if (top < 12) {
      top = pendingY + pad;
    }
    tipEl.style.transform = `translate3d(${Math.round(left)}px, ${Math.round(top)}px, 0)`;
  }

  document.addEventListener(
    "pointermove",
    (e) => {
      const hit = e.target?.closest?.("[data-chart-tip]");
      if (!hit) {
        if (activeTarget) {
          activeTarget = null;
          tipEl.classList.add("is-hidden");
        }
        return;
      }
      if (hit !== activeTarget) {
        const text = hit.getAttribute("data-chart-tip") || "";
        if (!text) {
          activeTarget = null;
          tipEl.classList.add("is-hidden");
          return;
        }
        activeTarget = hit;
        tipEl.textContent = text;
        tipEl.classList.remove("is-hidden");
        // Measure once per hovered target instead of every mousemove pixel.
        tipWidth = tipEl.offsetWidth;
        tipHeight = tipEl.offsetHeight;
      }
      pendingX = e.clientX;
      pendingY = e.clientY;
      if (!rafId) {
        rafId = requestAnimationFrame(positionTip);
      }
    },
    { passive: true }
  );

  document.addEventListener("pointerleave", () => {
    activeTarget = null;
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    tipEl.classList.add("is-hidden");
  });
}
