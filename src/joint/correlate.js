import { CaseReview } from '../case/review.js';

// Cross-side correlation rule version. The match is deterministic and fully
// re-derivable from the two sides' own verified analyses:
//   1. protection code (hence channel) must be reused with the same meaning;
//   2. trip timestamps normalized to milliseconds on a common 1000 Hz clock
//      must fall within the declared tolerance;
//   3. matching is an order-preserving alignment of each side's incident
//      sequence, so adjacent same-code incidents can never cross-match even
//      when their reports interleave across the two collections;
//   4. each incident's own recovery stays bound through its wire trip
//      reference and the per-side state machine; correlation only pairs trips;
//   5. a pair with another same-code candidate inside the tolerance window is
//      flagged ambiguous rather than silently trusted.
export const CORRELATION_RULE = 'order-preserving-code-time-v1';
export const DEFAULT_TOLERANCE_MS = 100n;
const SKIP_WEIGHT = 1_000_000n;

export function normalizeTimeMs(tick, tickHz) {
  return BigInt(tick) * 1000n / BigInt(tickHz);
}

function deltaMs(left, right) {
  return left >= right ? left - right : right - left;
}

// Project verified side credentials into independent correlation views.
// Nothing from one side's capture, gaps or images is read while building the
// other side's nodes.
export function buildSideViews(credentials) {
  return credentials.map((credential, ordinal) => {
    const handover = credential.handover;
    const analysis = handover.body.analysis;
    const review = new CaseReview(analysis);
    for (const entry of handover.body.reviews) {
      review.replay(entry);
    }
    if (review.head !== handover.body.head) {
      throw new Error('联合材料中的本侧凭证复核链末端不符');
    }
    const summary = review.summary();
    const tickHz = analysis.session.tickHz;
    return {
      ordinal,
      role: credential.side,
      credentialSha256: credential.sha256,
      caseId: credential.caseId,
      deviceId: credential.deviceId,
      episodeId: credential.episodeId,
      tickHz,
      nodes: summary.incidents.map((incident) => {
        const tripMs = normalizeTimeMs(incident.tick, tickHz);
        const recoveryMs = incident.recovery
          ? normalizeTimeMs(incident.recovery.tick, tickHz)
          : null;
        return {
          role: credential.side,
          ordinal,
          credentialSha256: credential.sha256,
          caseId: credential.caseId,
          sequence: incident.sequence,
          code: incident.code,
          channel: incident.channel,
          tick: incident.tick,
          timeMs: tripMs.toString(),
          recoverySequence: incident.recovery?.sequence ?? null,
          recoveryTick: incident.recovery?.tick ?? null,
          recoveryTimeMs: recoveryMs === null ? null : recoveryMs.toString(),
          outcome: incident.outcome,
          readiness: incident.readiness,
          readinessReasons: [...incident.reasons],
          decisionAction: incident.decision?.action ?? null,
          decisionOperator: incident.decision?.operator ?? null,
        };
      }),
    };
  });
}

function sortNodes(views, role) {
  return views
    .filter((view) => view.role === role)
    .flatMap((view) => view.nodes)
    .map((node) => ({ ...node }))
    .sort((left, right) => {
      const time = BigInt(left.timeMs) - BigInt(right.timeMs);
      if (time !== 0n) return time < 0n ? -1 : 1;
      if (left.ordinal !== right.ordinal) return left.ordinal - right.ordinal;
      return left.sequence - right.sequence;
    });
}

// Minimum-cost order-preserving alignment with optional skips. Pair cost is
// the trip-time delta (always below the skip weight inside tolerance); the DP
// therefore maximizes the number of compatible pairs first and minimizes
// time spread among those pairings.
function align(left, right, tolerance) {
  const n = left.length;
  const m = right.length;
  const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0n));
  // 0 = terminal, 1 = skip left, 2 = skip right, 3 = pair
  const choice = Array.from({ length: n + 1 }, () => new Uint8Array(m + 1));
  for (let i = 1; i <= n; i += 1) {
    dp[i][0] = BigInt(i) * SKIP_WEIGHT;
    choice[i][0] = 1;
  }
  for (let j = 1; j <= m; j += 1) {
    dp[0][j] = BigInt(j) * SKIP_WEIGHT;
    choice[0][j] = 2;
  }
  for (let i = 1; i <= n; i += 1) {
    for (let j = 1; j <= m; j += 1) {
      const lNode = left[i - 1];
      const rNode = right[j - 1];
      const skipLeft = dp[i - 1][j] + SKIP_WEIGHT;
      const skipRight = dp[i][j - 1] + SKIP_WEIGHT;
      let best = skipLeft;
      let chosen = 1;
      if (skipRight < best) {
        best = skipRight;
        chosen = 2;
      }
      const delta = deltaMs(BigInt(lNode.timeMs), BigInt(rNode.timeMs));
      if (lNode.code === rNode.code && delta <= tolerance) {
        const pairCost = dp[i - 1][j - 1] + delta;
        if (pairCost <= best) {
          best = pairCost;
          chosen = 3;
        }
      }
      dp[i][j] = best;
      choice[i][j] = chosen;
    }
  }
  const pairs = [];
  const skippedLeft = new Set();
  const skippedRight = new Set();
  let i = n;
  let j = m;
  while (i > 0 || j > 0) {
    const chosen = choice[i][j];
    if (chosen === 3) {
      const pairedLeft = left[i - 1];
      const pairedRight = right[j - 1];
      pairs.push({
        left: pairedLeft,
        right: pairedRight,
        delta: deltaMs(BigInt(pairedLeft.timeMs), BigInt(pairedRight.timeMs)),
      });
      i -= 1;
      j -= 1;
    } else if (chosen === 1) {
      skippedLeft.add(i - 1);
      i -= 1;
    } else {
      skippedRight.add(j - 1);
      j -= 1;
    }
  }
  pairs.reverse();
  return { pairs, skippedLeft, skippedRight };
}

function member(node) {
  return {
    role: node.role,
    credentialSha256: node.credentialSha256,
    caseId: node.caseId,
    sequence: node.sequence,
    code: node.code,
    channel: node.channel,
    tick: node.tick,
    timeMs: node.timeMs,
    recoverySequence: node.recoverySequence,
    recoveryTick: node.recoveryTick,
    recoveryTimeMs: node.recoveryTimeMs,
    outcome: node.outcome,
    readiness: node.readiness,
    readinessReasons: node.readinessReasons,
    decisionAction: node.decisionAction,
    decisionOperator: node.decisionOperator,
  };
}

function counterpartCandidates(node, opposite, tolerance) {
  return opposite.filter((candidate) =>
    candidate.code === node.code
    && deltaMs(BigInt(candidate.timeMs), BigInt(node.timeMs)) <= tolerance);
}

export function correlate(views, toleranceInput = DEFAULT_TOLERANCE_MS) {
  const tolerance = typeof toleranceInput === 'bigint'
    ? toleranceInput
    : BigInt(toleranceInput);
  if (tolerance < 0n || tolerance > 10_000_000n) {
    throw new Error('跨侧关联容差超出允许范围');
  }
  const roles = new Set(views.map((view) => view.role));
  if (!roles.has('main') || !roles.has('guard')) {
    throw new Error('联合关联需要主控制与独立保护侧各至少一份凭证');
  }
  const mainNodes = sortNodes(views, 'main');
  const guardNodes = sortNodes(views, 'guard');
  const alignment = align(mainNodes, guardNodes, tolerance);

  const events = alignment.pairs.map((pair, index) => {
    const { left, right, delta } = pair;
    const mainCandidates = counterpartCandidates(left, guardNodes, tolerance);
    const guardCandidates = counterpartCandidates(right, mainNodes, tolerance);
    const ambiguous = mainCandidates.length > 1 || guardCandidates.length > 1;
    const recoveryDelta = left.recoveryTimeMs !== null && right.recoveryTimeMs !== null
      ? deltaMs(BigInt(left.recoveryTimeMs), BigInt(right.recoveryTimeMs)).toString()
      : null;
    const reasons = [];
    if (left.code !== right.code || left.channel !== right.channel) {
      reasons.push('code-mismatch');
    }
    if (delta > tolerance) {
      reasons.push('trip-time-out-of-tolerance');
    }
    if (ambiguous) {
      reasons.push('ambiguous-correlation');
    }
    if (left.outcome !== 'verified-event' || left.recoverySequence === null) {
      reasons.push('main-recovery-unverified');
    }
    if (right.outcome !== 'verified-event' || right.recoverySequence === null) {
      reasons.push('guard-recovery-unverified');
    }
    if (left.readiness !== 'eligible') {
      reasons.push('main-witness-incomplete');
    }
    if (right.readiness !== 'eligible') {
      reasons.push('guard-witness-incomplete');
    }
    if (left.decisionAction !== 'accept') {
      reasons.push('main-not-accepted');
    }
    if (right.decisionAction !== 'accept') {
      reasons.push('guard-not-accepted');
    }
    return {
      jointEventId: `JE-${String(index + 1).padStart(3, '0')}`,
      code: left.code,
      channel: left.channel,
      status: reasons.length === 0 ? 'confirmed' : 'conflict',
      rule: CORRELATION_RULE,
      tripDeltaMs: delta.toString(),
      recoveryDeltaMs: recoveryDelta,
      members: [member(left), member(right)],
      ambiguity: ambiguous ? {
        mainCandidates: mainCandidates.map((node) => `${node.caseId}#${node.sequence}`),
        guardCandidates: guardCandidates.map((node) => `${node.caseId}#${node.sequence}`),
      } : null,
      reasons,
    };
  });

  // Recovery ordering across adjacent joint events must agree on each side.
  const lastRecovery = { main: null, guard: null };
  for (const event of events) {
    for (const sideMember of event.members) {
      const previous = lastRecovery[sideMember.role];
      const current = sideMember.recoveryTimeMs === null ? null : BigInt(sideMember.recoveryTimeMs);
      if (previous !== null && current !== null && current < previous) {
        if (!event.reasons.includes('recovery-order-conflict')) {
          event.reasons.push('recovery-order-conflict');
          event.status = 'conflict';
        }
      }
      if (current !== null) {
        lastRecovery[sideMember.role] = current;
      }
    }
  }

  const unmatched = [
    ...[...alignment.skippedLeft].map((index) => member(mainNodes[index])),
    ...[...alignment.skippedRight].map((index) => member(guardNodes[index])),
  ].map((node) => ({
    ...node,
    reasons: ['no-cross-side-counterpart', ...node.readinessReasons],
  })).sort((left, right) => {
    const time = BigInt(left.timeMs) - BigInt(right.timeMs);
    return time === 0n ? left.role.localeCompare(right.role) : (time < 0n ? -1 : 1);
  });

  const blockers = [];
  if (events.length === 0) {
    blockers.push('no-correlated-incident');
  }
  for (const event of events) {
    for (const reason of event.reasons) {
      blockers.push(`${event.jointEventId}:${reason}`);
    }
  }
  for (const node of unmatched) {
    blockers.push(`${node.role}:${node.caseId}#${node.sequence}:no-cross-side-counterpart`);
  }

  const confirmed = events.filter((event) => event.status === 'confirmed').length;
  const conclusion = events.length > 0 && unmatched.length === 0 && confirmed === events.length
    ? 'joint-recovered'
    : 'joint-pending';

  return {
    rule: CORRELATION_RULE,
    toleranceMs: tolerance.toString(),
    conclusion,
    events,
    unmatched,
    blockers,
    summary: {
      credentials: views.length,
      mainIncidents: mainNodes.length,
      guardIncidents: guardNodes.length,
      correlated: events.length,
      confirmed,
      conflict: events.length - confirmed,
      unmatched: unmatched.length,
    },
  };
}
