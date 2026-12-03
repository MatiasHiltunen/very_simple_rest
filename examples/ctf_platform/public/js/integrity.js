/**
 * FlagForge CTF — Anti-Cheat & Integrity Telemetry Heuristics
 *
 * Scans real solves, rosters, registrations, challenges, and user accounts for:
 *  - CRITICAL: Same-event multi-squad collusion & rapid-fire burst solves (<= 25s)
 *  - HIGH:     Cross-squad synchronized captures (<= 60s on non-easy targets) &
 *              unverified operator high-value captures (>= 250 PTS)
 *  - MEDIUM:   Multi-squad membership, operator callsign drift, and immediate
 *              post-registration captures (<= 45s)
 */

export function computeIntegrityReport({
  scopedSolves,
  scopedRegs,
  adminUsers,
  teams,
  teamMembers,
  challenges,
}) {
  const alerts = [];
  const userById = new Map((adminUsers || []).map((u) => [u.id, u]));
  const teamById = new Map((teams || []).map((t) => [t.id, t]));
  const chById = new Map((challenges || []).map((c) => [c.id, c]));

  const parseMs = (val) => {
    const ms = Date.parse(val || "");
    return Number.isNaN(ms) ? null : ms;
  };

  // 1. Multi-squad collusion
  const squadsByUser = new Map();
  for (const m of teamMembers || []) {
    if (!squadsByUser.has(m.user_id)) squadsByUser.set(m.user_id, new Set());
    squadsByUser.get(m.user_id).add(m.team_id);
  }
  const regsByTeam = new Map();
  for (const r of scopedRegs || []) {
    if (!regsByTeam.has(r.team_id)) regsByTeam.set(r.team_id, new Set());
    regsByTeam.get(r.team_id).add(r.event_id);
  }
  for (const [uid, teamSet] of squadsByUser.entries()) {
    if (teamSet.size < 2) continue;
    const teamIds = Array.from(teamSet);
    const sharedEvents = new Set();
    for (let i = 0; i < teamIds.length; i += 1) {
      for (let j = i + 1; j < teamIds.length; j += 1) {
        const evA = regsByTeam.get(teamIds[i]) || new Set();
        const evB = regsByTeam.get(teamIds[j]) || new Set();
        for (const evId of evA) {
          if (evB.has(evId)) sharedEvents.add(evId);
        }
      }
    }
    const u = userById.get(uid);
    const tags = teamIds.map((id) => `[${teamById.get(id)?.tag || id}]`).join(", ");
    alerts.push({
      severity: sharedEvents.size > 0 ? "critical" : "medium",
      signal: sharedEvents.size > 0 ? "SAME-EVENT MULTI-SQUAD COLLUSION" : "MULTI-SQUAD MEMBERSHIP",
      subject: u ? u.email : `User #${uid}`,
      evidence:
        sharedEvents.size > 0
          ? `Member of ${teamIds.length} squads (${tags}) competing in the same event`
          : `Active across ${teamIds.length} squads (${tags})`,
      time: null,
      userId: uid,
      teamId: teamIds[0],
    });
  }

  const orderedSolves = [...(scopedSolves || [])]
    .map((s) => ({ ...s, _ms: parseMs(s.created_at) }))
    .sort((a, b) => (a._ms ?? 0) - (b._ms ?? 0) || (a.id ?? 0) - (b.id ?? 0));

  // 2. Rapid-fire burst solves (<= 25s)
  const lastSolveByTeam = new Map();
  for (const s of orderedSolves) {
    const prev = lastSolveByTeam.get(s.team_id);
    if (prev && s._ms && prev._ms) {
      const deltaSec = Math.round((s._ms - prev._ms) / 1000);
      if (deltaSec <= 25) {
        const team = teamById.get(s.team_id);
        const ch = chById.get(s.challenge_id);
        const prevCh = chById.get(prev.challenge_id);
        alerts.push({
          severity: "critical",
          signal: "RAPID-FIRE BURST CAPTURE",
          subject: team ? `[${team.tag}] ${team.name}` : `Squad #${s.team_id}`,
          evidence: `Solved "${ch?.title || `#${s.challenge_id}`}" ${deltaSec}s after "${
            prevCh?.title || `#${prev.challenge_id}`
          }" (op: ${s.solver_handle})`,
          time: s.created_at,
          solveId: s.id,
          teamId: s.team_id,
        });
      }
    }
    lastSolveByTeam.set(s.team_id, s);
  }

  // 3. Cross-squad synchronized capture (<= 60s on non-easy target)
  const solvesByCh = new Map();
  for (const s of orderedSolves) {
    if (!solvesByCh.has(s.challenge_id)) solvesByCh.set(s.challenge_id, []);
    solvesByCh.get(s.challenge_id).push(s);
  }
  for (const [chId, list] of solvesByCh.entries()) {
    const ch = chById.get(chId);
    if (!ch || ch.difficulty === "easy") continue;
    for (let i = 1; i < list.length; i += 1) {
      const a = list[i - 1];
      const b = list[i];
      if (a.team_id === b.team_id || !a._ms || !b._ms) continue;
      const deltaSec = Math.round((b._ms - a._ms) / 1000);
      if (deltaSec <= 60) {
        const tA = teamById.get(a.team_id);
        const tB = teamById.get(b.team_id);
        alerts.push({
          severity: "high",
          signal: "CORRELATED CROSS-SQUAD CAPTURE",
          subject: `${tA ? `[${tA.tag}]` : `#${a.team_id}`} ↔ ${tB ? `[${tB.tag}]` : `#${b.team_id}`}`,
          evidence: `Both captured ${ch.difficulty.toUpperCase()} target "${ch.title}" within ${deltaSec}s (possible flag sharing)`,
          time: b.created_at,
          solveId: b.id,
          teamId: b.team_id,
        });
      }
    }
  }

  // 4. Unverified high-value capture (>= 250 PTS)
  for (const s of orderedSolves) {
    const u = userById.get(s.user_id);
    if (u && !u.email_verified && Number(s.awarded_points || 0) >= 250) {
      const ch = chById.get(s.challenge_id);
      alerts.push({
        severity: "high",
        signal: "UNVERIFIED HIGH-VALUE CAPTURE",
        subject: u.email,
        evidence: `Unverified operator captured "${ch?.title || `#${s.challenge_id}`}" (+${s.awarded_points} PTS)`,
        time: s.created_at,
        solveId: s.id,
        userId: u.id,
        teamId: s.team_id,
      });
    }
  }

  // 5. Operator callsign drift
  const handlesByUser = new Map();
  for (const s of orderedSolves) {
    if (!handlesByUser.has(s.user_id)) handlesByUser.set(s.user_id, new Set());
    handlesByUser.get(s.user_id).add(s.solver_handle);
  }
  for (const [uid, handleSet] of handlesByUser.entries()) {
    if (handleSet.size > 1) {
      const u = userById.get(uid);
      alerts.push({
        severity: "medium",
        signal: "OPERATOR CALLSIGN DRIFT",
        subject: u ? u.email : `User #${uid}`,
        evidence: `Submitted captures under ${handleSet.size} different callsigns: ${Array.from(handleSet).join(", ")}`,
        time: null,
        userId: uid,
      });
    }
  }

  // 6. Immediate post-registration capture (<= 45s)
  const regTimeByKey = new Map();
  for (const r of scopedRegs || []) {
    regTimeByKey.set(`${r.event_id}:${r.team_id}`, parseMs(r.created_at));
  }
  for (const s of orderedSolves) {
    const regMs = regTimeByKey.get(`${s.event_id}:${s.team_id}`);
    if (regMs && s._ms) {
      const deltaSec = Math.round((s._ms - regMs) / 1000);
      if (deltaSec >= 0 && deltaSec <= 45) {
        const team = teamById.get(s.team_id);
        const ch = chById.get(s.challenge_id);
        alerts.push({
          severity: "medium",
          signal: "IMMEDIATE POST-REGISTRATION CAPTURE",
          subject: team ? `[${team.tag}] ${team.name}` : `Squad #${s.team_id}`,
          evidence: `Captured "${ch?.title || `#${s.challenge_id}`}" ${deltaSec}s after event registration`,
          time: s.created_at,
          solveId: s.id,
          teamId: s.team_id,
        });
      }
    }
  }

  const sevRank = { critical: 0, high: 1, medium: 2 };
  alerts.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9));

  const criticalCount = alerts.filter((a) => a.severity === "critical").length;
  const highCount = alerts.filter((a) => a.severity === "high").length;
  const mediumCount = alerts.filter((a) => a.severity === "medium").length;
  const penalty = criticalCount * 22 + highCount * 10 + mediumCount * 4;
  const integrityScore = Math.max(0, Math.min(100, 100 - penalty));

  return { alerts, criticalCount, highCount, mediumCount, integrityScore };
}
