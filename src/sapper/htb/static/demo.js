/* Sapper HTB page: demo data source (loaded only for ?demo=1, ?demo=hostile, or `sapper htb page --demo`).

   SapperDemo.create(kind, {clock}) returns the page's data source interface, {view(), challenge(id), flag(id)}, and
   answers in the SAME schema as the page server (view.py's module docstring). Nothing here is real: no real
   challenge, target or flag; every flag value is an obvious fake.

   "normal": a scripted event of 10 challenges (rev, crypto, pwn, web, forensics) that follows the controller's own
   behaviour: one challenge at a time and an automatic queue; a refusal, then failover to the next lane; a flag
   queued, sent, then correct (solved); three wrong flags put a challenge ON HOLD, the worker stops, a fourth flag is
   held and the queue moves on; the target goes down and comes back; a usage limit and failover; a rejected flag; a
   quiet worker (STUCK?); every lane limited, then the queue idle; then the controller stops. It loops.

   "hostile": a still scene with hostile text for a smoke check: markup, </script> and quotes in names, notes, steps,
   feed lines and reasons; null times and durations wherever they may be null; more than 300 steps; 13 tiles; 10
   rows in play. Nothing of it may render as HTML. */
const SapperDemo = (() => {
  'use strict';
  const LOOP_S = 160, FLASH_S = 8, QUIET_S = 300, LINGER_S = 20, BUCKET_S = 300;
  // Lanes by display name, as the page server sends them (never a lane id, never "mythos", "opus" or "cyber").
  const LANES = { claude: 'cc1-high', codex: 'sol-high-fast', deepseek: 'flash-max' };
  const CHALLENGES = [
    ['relay-7', 'Relay 7', 'web', '10.129.4.40:8080'], ['heapster', 'Heapster', 'pwn', null],
    ['lcg-lottery', 'LCG Lottery', 'crypto', '10.129.4.21:1337'], ['vault-9', 'Vault 9', 'rev', null],
    ['kernel-panic', 'Kernel Panic', 'pwn', '10.129.4.50:9001'], ['ghost-ledger', 'Ghost Ledger', 'web', '10.129.4.41:80'],
    ['dns-ghost', 'DNS Ghost', 'forensics', null], ['mirror-maze', 'Mirror Maze', 'rev', null],
    ['cold-boot', 'Cold Boot', 'forensics', null], ['oracle-bone', 'Oracle Bone', 'crypto', '10.129.4.22:4444'],
  ];
  const POOL = {
    web: [['Bash', 'curl -si http://$T/ | head -20'], ['Bash', 'ffuf -u http://$T/FUZZ -w common.txt -mc 200,301,403'], ['Read', 'src/app/routes.py'], ['Grep', '"render_template" src/'], ['Bash', 'ctf-python probe.py --path /api/export']],
    pwn: [['Bash', 'checksec --file=./heapster'], ['Bash', 'gdb -q ./heapster -batch -x cmds.gdb'], ['Write', 'solve.py'], ['Bash', 'ctf-python solve.py LOCAL'], ['Bash', 'one_gadget libc.so.6'], ['Edit', 'solve.py']],
    rev: [['Bash', 'file vault9 && strings -n 8 vault9 | head -40'], ['Bash', "r2 -qc 'aaa; afl~main' vault9"], ['Bash', 'ctf-python emu.py --trace'], ['Edit', 'keygen.py']],
    crypto: [['Read', 'chall.py'], ['Bash', 'ctf-python collect.py --n 64 $T'], ['Write', 'recover.py'], ['Bash', 'ctf-python recover.py samples.json'], ['Bash', 'sage lattice.sage']],
    forensics: [['Bash', 'tshark -r capture.pcap -q -z conv,tcp'], ['Bash', 'binwalk -e disk.img'], ['Read', 'notes.txt'], ['Bash', 'volatility3 -f mem.raw windows.pslist']],
  };
  const NOTES = {
    'relay-7': '# relay-7\n\n## Facts\n- Flask app behind a relay; /api/export takes a template name.\n\n## Tried and failed\n- Path traversal in the template name: filtered.\n\n## Next idea\n- Check the relay header parsing.\n',
    'heapster': '# heapster\n\n## Facts\n- 64-bit, PIE, full RELRO, canary, NX. libc given.\n- Edit does not re-check the size.\n\n## Tried and failed\n- Fastbin dup: blocked by the tcache key.\n- Flag from the first run was a decoy.\n',
    'lcg-lottery': '# lcg-lottery\n\n## Facts\n- Each number is the top 32 bits of a 64-bit LCG state.\n\n## Next idea\n- Lattice attack on the truncated LCG (recover.py).\n',
    'vault-9': '# vault-9\n\n## Facts\n- Stripped ELF, custom VM with 14 opcodes.\n',
  };
  const FEED_KINDS = { turn_started: 'start', attempt_started: 'start', attempt_ended: 'end', turn_ended: 'end',
    refusal: 'refusal', rate_limited: 'limit', failover: 'failover', flag_candidate: 'flag', flag_queued: 'flag',
    flag_sent: 'flag', flag_correct: 'good', solved: 'good', flag_incorrect: 'bad', on_hold: 'bad', target_down: 'bad',
    flag_held: 'warn', flag_rejected: 'warn', queue_idle: 'warn', queue_waiting: 'warn', target_up: 'info',
    controller_stopped: 'info' };
  const ALERT_TYPES = new Set(['refusal', 'rate_limited', 'failover', 'on_hold', 'target_down', 'target_up', 'flag_held', 'flag_rejected', 'needs_owner']);
  const FLAG_WORDS = { queued: ['Sending to HTB…', 'pending'], sending: ['Sending to HTB…', 'pending'], correct: ['Correct (HTB)', 'ok'],
    incorrect: ['Wrong (HTB said incorrect)', 'bad'], unknown: ['Sent, waiting for HTB', 'warn'], not_sent: ['Not sent yet', 'pending'],
    held: ['Held for you, not sent', 'warn'], rejected: ['Blocked by Sapper, never sent', 'muted'], duplicate: ['Not sent (duplicate)', 'muted'],
    superseded: ['Not sent (already solved)', 'muted'], owner_ok: ['Correct (marked by you)', 'ok'], owner_bad: ['Wrong (marked by you)', 'warn'] };
  const REJECT_WORDS = { sanity: 'not a real flag', decoy: 'found in the challenge files', no_provenance: 'not seen in any command output' };
  const LIVE_KEYS = new Set(['running', 'quiet', 'blocked', 'limit', 'flag_submitted', 'flag_queued', 'target_down']);
  const LAST_END = { timeout: 'time box over', finished: 'finished unsolved', on_hold: 'on hold', chain_exhausted: 'every lane tried this turn', rate_limited: 'usage limit' };
  const num = v => typeof v === 'number' && Number.isFinite(v);
  const copy = o => JSON.parse(JSON.stringify(o));

  function rng(seed) { // mulberry32: the same scene every run
    return () => { seed |= 0; seed = seed + 0x6D2B79F5 | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
  }

  // ─────────────────────────────── the world (what state.json, events.jsonl and the logs would hold)
  function newWorld(now, kind) {
    const W = { kind, t0: now, now, tick: -1, seq: 0, flagN: 0, rand: rng(kind === 'hostile' ? 7 : 42), silent: false,
      alive: true, heartbeat_at: now, client: 'fake', extraTiles: [], noDataBefore: now - 3 * 3600,
      event: { slug: 'demo', name: 'Demo event', starts_at: now - (5 * 3600 + 31 * 60), ends_at: now - (5 * 3600 + 31 * 60) + 86400 },
      queue: { state: 'running', current: null, next: [], box_deadline_at: null },
      vendors: { claude: { health: 'ok', limited_until: null, since: null }, codex: { health: 'ok', limited_until: null, since: null }, deepseek: { health: 'ok', limited_until: null, since: null } },
      usage: {
        claude: usage(now, [['all', 'weekly_all', 0.58], ['fable', 'weekly_scoped', 0.34]]),
        codex: Object.assign(usage(now, [['week', 'primary', 0.62]]), { note: '3 full resets banked', plan: 'pro' }),
        deepseek: Object.assign(usage(now, []), { balance: 18.42, currency: 'USD', available: true }),
      },
      ch: new Map(), flags: [], events: [], steps: {}, notes: Object.assign({}, NOTES), tl: {} };
    for (const [id, name, category, target] of CHALLENGES) {
      W.ch.set(id, { id, name, category, state: 'new', lane: null, attempt_id: null, attempt_n: 0, turns: 0,
        attempt_started_at: null, attempt_deadline_at: null, time_limit_s: null, last_activity_at: null, solved_at: null,
        wrong_flags: 0, held_flags: 0, points: 300, solves: 12, target, target_ok: target ? true : null, instance_n: target ? 1 : null,
        eligible: true, skip_reason: null, retry_after: null, last_note: null, last_end: null, hold_reason: null, since: null, extra: {} });
    }
    // history: two solved, one idle after a time-boxed turn
    const solved = (id, ago, lane) => { const c = W.ch.get(id); Object.assign(c, { state: 'solved', lane, attempt_n: 1, turns: 1, solved_at: now - ago, attempt_started_at: now - ago - 400, eligible: false, skip_reason: 'solved' }); addFlag(W, c, 'correct', { at: now - ago - 2, attempt: 'hist-' + id }); };
    solved('cold-boot', 7300, 'cc1-high'); solved('oracle-bone', 3900, 'cc1-high');
    Object.assign(W.ch.get('mirror-maze'), { state: 'idle', lane: 'cc1-high', attempt_n: 1, turns: 1, last_end: 'timeout', last_note: 'time box over at 45:00' });
    W.queue.next = ['relay-7', 'heapster', 'lcg-lottery', 'vault-9', 'kernel-panic', 'ghost-ledger', 'dns-ghost', 'mirror-maze'];
    const r = rng(3);
    for (let b = Math.floor(W.noDataBefore / BUCKET_S); b <= Math.floor(now / BUCKET_S); b++) W.tl[b] = 4 + Math.round(r() * 30);
    return W;
  }
  function usage(now, windows) {
    return { ok: true, windows: windows.map(([label, kind, left]) => ({ label, kind, left, resets_at: now + 3.2 * 86400 })),
      balance: null, currency: null, available: null, out_of_balance: false, note: null, plan: null, last_ok_at: now,
      last_try_at: now, error: null, off: false, off_reason: null };
  }

  const C = (W, id) => W.ch.get(id);
  function ev(W, type, cid, text) {
    const c = cid ? C(W, cid) : null;
    W.events.push({ seq: ++W.seq, at: W.now, type, challenge: cid || null, lane: c ? c.lane : null, text });
    if (W.events.length > 500) W.events.shift();
  }
  function addFlag(W, c, status, o) {
    o = o || {};
    const f = { id: 'F' + (++W.flagN), challenge: c.id, attempt_id: o.attempt || c.attempt_id, status, held_reason: o.held || null,
      reject_reason: o.reject || null, unknown_kind: null, found_at: num(o.at) ? o.at : W.now, sent_at: null, decided_at: null,
      next_try_at: null, instance_n: c.instance_n, tries: 0, override: false, pattern_mismatch: false };
    if (status === 'correct' || status === 'incorrect') { f.sent_at = f.found_at + 1; f.decided_at = f.found_at + 2; f.tries = 1; }
    W.flags.push(f);
    return f;
  }
  function step(W, c, forced) {
    const list = W.steps[c.attempt_id] || (W.steps[c.attempt_id] = []);
    const last = list[list.length - 1];
    if (last && last.status === 'running') { last.status = W.rand() < 0.12 ? 'err' : 'ok'; last.dur_s = Math.max(0.2, W.now - last.at); }
    const pool = POOL[c.category] || POOL.web;
    const [tool, text] = forced || pool[Math.floor(W.rand() * pool.length)];
    list.push({ id: c.attempt_id + ':' + list.length, at: W.now, inferred: false, tool, text: text.replace('$T', c.target || 'target'), status: 'running', dur_s: null });
    if (list.length > 400) list.shift();
    c.last_activity_at = W.now;
    const b = Math.floor(W.now / BUCKET_S); W.tl[b] = (W.tl[b] || 0) + 1;
    const vendor = Object.keys(LANES).find(k => LANES[k] === c.lane);
    const u = W.usage[vendor];
    if (u && u.windows.length) u.windows.forEach((w, i) => { w.left = Math.max(0, w.left - (i ? 0.002 : 0.003)); });
    if (u && num(u.balance)) u.balance = Math.max(0, u.balance - 0.011);
  }
  function endSteps(W, c, status) { const l = (W.steps[c.attempt_id] || []).slice(-1)[0]; if (l && l.status === 'running') { l.status = status || 'ok'; l.dur_s = W.now - l.at; } }
  function startAttempt(W, cid, vendor, newTurn, note) {
    const c = C(W, cid);
    if (newTurn) { c.turns++; W.queue.next = W.queue.next.filter(x => x !== cid); ev(W, 'turn_started', cid, 'turn ' + c.turns + ' of ' + cid); }
    Object.assign(c, { state: 'running', lane: LANES[vendor], last_end: null, last_note: note === undefined ? c.last_note : note });
    c.attempt_n++;
    c.attempt_id = 'demo-' + cid + '-' + vendor + '-' + c.attempt_n;
    c.attempt_started_at = W.now; c.time_limit_s = 2700; c.attempt_deadline_at = W.now + 2700; c.last_activity_at = W.now; c.since = W.now;
    if (newTurn) W.queue.box_deadline_at = c.attempt_deadline_at;
    W.queue.current = cid; W.silent = false;
    W.vendors[vendor].health = 'ok';
    ev(W, 'attempt_started', cid, 'attempt ' + c.attempt_n + ' on ' + c.lane);
    step(W, c, ['Read', 'NOTES.md']);
  }
  function endAttempt(W, cid, state, lastEnd, how) {
    const c = C(W, cid);
    endSteps(W, c, how === 'refused' ? 'err' : 'ok');
    c.state = state; c.last_end = lastEnd; c.since = W.now;
    ev(W, 'attempt_ended', cid, 'attempt on ' + cid + ' ended: ' + (how || lastEnd));
    if (state !== 'running') { W.queue.current = null; W.queue.box_deadline_at = null; ev(W, 'turn_ended', cid, 'turn ' + c.turns + ' of ' + cid + ' ended: ' + lastEnd); }
  }
  function limit(W, vendor, cid, minutes) {
    const v = W.vendors[vendor];
    Object.assign(v, { health: 'limited', limited_until: W.now + minutes * 60, since: W.now, challenge: cid });
    const u = W.usage[vendor];
    if (u.windows.length) u.windows[0].left = 0;
    ev(W, 'rate_limited', cid, LANES[vendor] + ' usage limit; resets in ' + minutes + ' min');
  }

  // The scenario: [second, what happens]
  const SCRIPT = [
    [1, W => startAttempt(W, 'relay-7', 'claude', true, null)],
    [9, W => { Object.assign(W.vendors.claude, { health: 'blocked', since: W.now }); ev(W, 'refusal', 'relay-7', 'cc1-high refused (vendor)'); endAttempt(W, 'relay-7', 'running', 'refused:vendor', 'refused'); }],
    [10, W => { ev(W, 'failover', 'relay-7', 'refused on cc1-high; starting sol-high-fast'); startAttempt(W, 'relay-7', 'codex', false, 'cc1 refused → sol'); }],
    [20, W => { const c = C(W, 'relay-7'); step(W, c, ['Bash', 'sapper-submit HTB{••••}']); W.pending = addFlag(W, c, 'queued'); ev(W, 'flag_candidate', 'relay-7', W.pending.id + ' queued'); }],
    [22, W => { W.pending.status = 'sending'; W.pending.sent_at = W.now; ev(W, 'flag_sent', 'relay-7', W.pending.id + ' sent to HTB'); }],
    [25, W => { const c = C(W, 'relay-7'); Object.assign(W.pending, { status: 'correct', decided_at: W.now, tries: 1 }); c.solved_at = W.now; c.eligible = false; c.skip_reason = 'solved'; ev(W, 'flag_correct', 'relay-7', W.pending.id + ' correct'); ev(W, 'solved', 'relay-7', 'relay-7 solved on sol-high-fast'); endAttempt(W, 'relay-7', 'solved', 'solved'); }],
    [27, W => startAttempt(W, 'heapster', 'codex', true, null)],
    [33, W => wrongFlag(W, 1)], [38, W => wrongFlag(W, 2)],
    [43, W => {
      wrongFlag(W, 3);
      const c = C(W, 'heapster');
      Object.assign(c, { hold_reason: 'wrong_cap', eligible: false, skip_reason: 'on_hold', held_flags: 1 });
      ev(W, 'on_hold', 'heapster', 'heapster: 3 wrong flags; on hold');
      const f = addFlag(W, c, 'held', { held: 'wrong_cap' }); ev(W, 'flag_held', 'heapster', f.id + ' held (wrong_cap)');
      endAttempt(W, 'heapster', 'on_hold', 'on_hold', 'stopped');
    }],
    [45, W => startAttempt(W, 'lcg-lottery', 'claude', true, null)],
    [54, W => { const c = C(W, 'lcg-lottery'); c.target_ok = false; c.target_checked_at = W.now; endSteps(W, c, 'err'); W.silent = true; ev(W, 'target_down', 'lcg-lottery', c.target + ' refused 3 connections in a row'); }],
    [63, W => { const c = C(W, 'lcg-lottery'); c.target_ok = true; c.target_checked_at = W.now; W.silent = false; ev(W, 'target_up', 'lcg-lottery', c.target + ' answers again'); }],
    [66, W => { Object.assign(W.usage.codex, { ok: false, windows: [], note: null, error: 'codex app-server did not answer in 60 s', last_try_at: W.now, last_ok_at: null }); }],
    [70, W => { limit(W, 'claude', 'lcg-lottery', 40); endAttempt(W, 'lcg-lottery', 'running', 'rate_limited', 'usage limit'); }],
    [71, W => { ev(W, 'failover', 'lcg-lottery', 'usage limit on cc1-high; starting flash-max'); startAttempt(W, 'lcg-lottery', 'deepseek', false, 'cc1 limit → flash'); }],
    [80, W => { const c = C(W, 'lcg-lottery'); const f = addFlag(W, c, 'rejected', { reject: 'decoy' }); ev(W, 'flag_rejected', 'lcg-lottery', f.id + ' blocked by Sapper, never sent (' + REJECT_WORDS.decoy + ')'); }],
    [90, W => { endAttempt(W, 'lcg-lottery', 'idle', 'timeout', 'time box over'); C(W, 'lcg-lottery').last_note = 'time box over · 1 flag blocked'; W.queue.next.push('lcg-lottery'); }],
    [92, W => startAttempt(W, 'vault-9', 'deepseek', true, null)],
    [95, W => { const c = C(W, 'vault-9'); W.silent = true; c.last_activity_at = W.now - 296; }],
    [106, W => { W.silent = false; step(W, C(W, 'vault-9')); }],
    [112, W => { limit(W, 'deepseek', 'vault-9', 20); endAttempt(W, 'vault-9', 'running', 'rate_limited', 'usage limit'); }],
    [113, W => { ev(W, 'failover', 'vault-9', 'usage limit on flash-max; starting sol-high-fast'); startAttempt(W, 'vault-9', 'codex', false, 'flash limit → sol'); }],
    [118, W => {
      limit(W, 'codex', 'vault-9', 25);
      const c = C(W, 'vault-9');
      endAttempt(W, 'vault-9', 'stuck', 'chain_exhausted', 'usage limit');
      c.retry_after = Math.min(...Object.values(W.vendors).map(v => v.limited_until || Infinity));
      W.queue.next.push('vault-9');
      ev(W, 'queue_waiting', null, 'waiting: every lane is in a usage limit');
    }],
    [128, W => { W.queue.state = 'idle'; ev(W, 'queue_idle', null, 'queue idle: nothing is eligible, every lane is in a usage limit'); }],
    [140, W => { W.alive = false; }],
  ];
  function wrongFlag(W, n) {
    const c = C(W, 'heapster');
    step(W, c, ['Bash', 'sapper-submit HTB{••••}']);
    const f = addFlag(W, c, 'incorrect'); c.wrong_flags = n;
    ev(W, 'flag_sent', 'heapster', f.id + ' sent to HTB'); ev(W, 'flag_incorrect', 'heapster', f.id + ' incorrect (' + n + ' of 3)');
  }

  function advance(W, now) {
    const target = Math.floor(now - W.t0);
    while (W.tick < target) {
      W.tick++;
      const t = W.tick % LOOP_S;
      W.now = W.t0 + W.tick;
      if (t === 0 && W.tick > 0) { const fresh = newWorld(W.now, W.kind); fresh.tick = W.tick; fresh.t0 = W.t0; Object.assign(W, fresh); }
      for (const [at, fn] of SCRIPT) if (at === t) fn(W);
      const c = W.queue.current ? C(W, W.queue.current) : null;
      if (c && c.state === 'running' && !W.silent && W.rand() < 0.55) step(W, c);
      if (W.alive) W.heartbeat_at = W.now;
      for (const v of Object.values(W.vendors)) if (v.health === 'limited' && v.limited_until <= W.now) Object.assign(v, { health: 'ok', limited_until: null });
    }
    W.now = now;
    if (W.alive) W.heartbeat_at = now;
  }

  // ─────────────────────────────── the view, as view.py builds it
  function past(t, now) { return num(t) && t <= now + 2 ? t : null; }
  function age(t, now) { const p = past(t, now); return p == null ? null : Math.max(0, now - p); }
  function recent(W, cid, type, now) {
    for (let i = W.events.length - 1; i >= 0; i--) { const e = W.events[i]; if (e.challenge === cid && e.type === type) return num(e.at) && now - e.at < FLASH_S && now - e.at >= -2 ? e : null; }
    return null;
  }
  function flagRow(f, now) {
    const [word, tone] = FLAG_WORDS[f.status] || [String(f.status), 'muted'];
    const reconciling = f.status === 'unknown' && num(f.next_try_at);
    return Object.assign({}, f, { word: f.status === 'held' && f.held_reason === 'unknown' ? 'Held for you' : word,
      tone, reconciling, found_at: past(f.found_at, now), sent_at: past(f.sent_at, now), decided_at: past(f.decided_at, now), masked: '•'.repeat(8) });
  }
  function display(W, c, now) {
    const mine = W.flags.filter(f => c.attempt_id && f.attempt_id === c.attempt_id);
    if (c.state === 'solved') return ['SOLVED', 'solved', null, c.lane ? 'solved on ' + c.lane : 'solved'];
    if (c.state === 'on_hold') return ['ON HOLD', 'on_hold', 'alarm', (c.wrong_flags || 0) + ' wrong flags · worker stopped, the queue moved on'];
    if (c.eligible === false && c.state !== 'running' && ['max_turns', 'no_files', 'no_target', 'owner_stopped'].includes(c.skip_reason)) return ["WON'T RUN", 'wont_run', 'alarm', c.reason_text || 'turn limit reached'];
    if (c.state === 'needs_owner') return c.eligible ? ['ERROR', 'error', 'note', 'attempt ended: ' + (c.last_end || 'error') + ' · the queue retries it'] : ['ERROR', 'error', 'alarm', 'attempt ended: ' + (c.last_end || 'error')];
    if (c.state === 'stuck') return num(c.retry_after) && c.retry_after > now ? ['COOLING', 'cooling', null, 'every lane of its chain cools down · the queue goes on by itself'] : ['NO LANES', 'no_lanes', 'note', 'no lane free this turn'];
    if (c.state === 'running') {
      if (c.target_ok === false) return ['TARGET DOWN', 'target_down', 'alarm', (c.target || 'the target') + ' refused 3 connections in a row'];
      const sending = mine.filter(f => f.status === 'sending');
      if (sending.length) return ['FLAG SUBMITTED', 'flag_submitted', null, 'flag ' + sending[sending.length - 1].id + ' sent · waiting for HTB'];
      const queued = mine.filter(f => f.status === 'queued' || f.status === 'not_sent');
      if (queued.length) return ['FLAG QUEUED', 'flag_queued', null, 'flag ' + queued[queued.length - 1].id + ' queued · not at HTB yet'];
    }
    const lim = recent(W, c.id, 'rate_limited', now);
    if (lim) return ['LIMIT', 'limit', null, lim.text || 'usage limit'];
    const ref = recent(W, c.id, 'refusal', now);
    if (ref) return ['BLOCKED', 'blocked', null, ref.text || 'refused'];
    if (c.state === 'running') {
      const q = age(c.last_activity_at, now);
      if (q != null && q >= QUIET_S) return ['STUCK?', 'quiet', 'note', 'quiet for ' + Math.floor(q / 60) + ' min'];
      return ['RUNNING', 'running', null, c.last_note || ''];
    }
    if (c.state === 'idle') return ['IDLE', 'idle', null, LAST_END[c.last_end] || c.last_end || ''];
    if (c.state === 'new') return ['NEW', 'new', null, ''];
    return [String(c.state).toUpperCase(), 'unknown', null, ''];
  }
  function lastStep(W, c) { const s = (W.steps[c.attempt_id] || []).slice(-1)[0]; return s ? (s.tool + ' ' + s.text).trim() : null; }
  function buildRow(W, c, now) {
    const [disp, key, kind, reason] = display(W, c, now);
    const running = c.state === 'running';
    const started = past(c.attempt_started_at, now), solvedAt = past(c.solved_at, now);
    const since = key === 'running' || key === 'quiet' ? started : key === 'solved' ? solvedAt : past(c.since, now);
    const group = kind === 'alarm' ? 0 : LIVE_KEYS.has(key) ? 1 : key === 'new' ? 3 : key === 'solved' ? 4 : 2;
    return { id: c.id, name: c.name, category: c.category, state: c.state, display: disp, display_key: key, kind,
      needs_owner: kind === 'alarm', group, reason, note: c.last_note, lane: c.lane, lane_short: c.lane ? String(c.lane).split('-')[0] : '',
      attempt_id: c.attempt_id, attempt_n: c.attempt_n, turns: c.turns, run_s: running ? age(started, now) : null,
      quiet_s: running ? age(c.last_activity_at, now) : null, attempt_started_at: started, attempt_deadline_at: c.attempt_deadline_at,
      time_limit_s: c.time_limit_s, last_activity_at: past(c.last_activity_at, now), solved_at: solvedAt,
      solved_after_s: solvedAt != null && started != null && solvedAt >= started ? solvedAt - started : null,
      last_end: c.last_end, last_step: running ? lastStep(W, c) : null, wrong_flags: c.wrong_flags, held_flags: c.held_flags,
      points: c.points, solves: c.solves, target: c.target, instance_n: c.instance_n, eligible: c.eligible, skip_reason: c.skip_reason,
      until: key === 'cooling' ? c.retry_after : null, since, since_s: age(since, now), extra: c.extra || {} };
  }
  function tile(key, kind, title, reason, o) {
    o = o || {};
    return { key, kind, system: true, challenge: null, title, state: '', display_key: null, reason: reason || '', lane: null,
      attempt_n: null, since: o.since === undefined ? null : o.since, since_s: o.since_s === undefined ? null : o.since_s, until: o.until === undefined ? null : o.until };
  }
  function buildView(W, now) {
    const rows = [...W.ch.values()].map(c => buildRow(W, c, now));
    const pos = {}; W.queue.next.forEach((id, i) => { pos[id] = i; });
    const sorted = rows.map((r, i) => [r, i]).sort((a, b) => {
      const [x, i] = a, [y, j] = b;
      if (x.group !== y.group) return x.group - y.group;
      if (x.group === 0) return (x.since == null ? Infinity : x.since) - (y.since == null ? Infinity : y.since) || i - j;
      if (x.group === 4) return (y.solved_at || 0) - (x.solved_at || 0) || i - j;
      return (pos[x.id] == null ? 99 : pos[x.id]) - (pos[y.id] == null ? 99 : pos[y.id]) || i - j;
    }).map(p => p[0]);
    const inPlay = sorted.filter(r => r.group <= 2 || (r.group === 4 && r.since_s != null && r.since_s < LINGER_S));
    const playIds = new Set(inPlay.map(r => r.id));
    const flags = W.flags.map(f => flagRow(f, now));
    const unsolved = rows.filter(r => r.state !== 'solved');
    const unsolvedIds = new Set(unsolved.map(r => r.id));
    const hb = past(W.heartbeat_at, now), alive = hb != null && now - hb < 10;
    const system = [];
    if (!alive) system.push(tile('controller_down', 'alarm', 'CONTROLLER DOWN', 'no heartbeat for 10 s', { since: hb, since_s: age(hb, now) }));
    const lastEv = type => { for (let i = W.events.length - 1; i >= 0; i--) if (W.events[i].type === type) return W.events[i]; return null; };
    if (alive && W.queue.state === 'idle' && unsolved.length) { const e = lastEv('queue_idle'); system.push(tile('queue_idle', 'alarm', 'QUEUE IDLE', e ? e.text : 'nothing is eligible', { since: e && e.at, since_s: e ? age(e.at, now) : null })); }
    const vendors = Object.values(W.vendors), limited = vendors.filter(v => num(v.limited_until) && v.limited_until > now);
    if (alive && limited.length === vendors.length) system.push(tile('all_limited', 'alarm', 'ALL LANES LIMITED', 'every vendor is in a usage limit', { until: Math.min(...limited.map(v => v.limited_until)), since: Math.max(...limited.map(v => v.since || 0)), since_s: age(Math.max(...limited.map(v => v.since || 0)), now) }));
    const held = flags.filter(f => (f.status === 'held' || (f.status === 'unknown' && !num(f.next_try_at))) && unsolvedIds.has(f.challenge));
    if (held.length) { const e = lastEv('flag_held'); system.push(tile('flags_held', 'alarm', held.length + ' FLAG' + (held.length > 1 ? 'S' : '') + ' HELD', held.map(f => (f.held_reason || f.status) + ' (' + f.challenge + ')').join(', '), { since: e && e.at, since_s: e ? age(e.at, now) : null })); }
    const extra = W.extraTiles.slice();
    const alarms = system.concat(extra.filter(t => t.kind === 'alarm'))
      .concat(sorted.filter(r => r.kind === 'alarm').sort((a, b) => (a.since == null ? Infinity : a.since) - (b.since == null ? Infinity : b.since))
        .map(r => ({ key: 'challenge:' + r.id, kind: 'alarm', system: false, challenge: r.id, title: r.name, state: r.display, display_key: r.display_key, reason: r.reason, lane: r.lane_short || null, attempt_n: r.attempt_n, since: r.since, since_s: r.since_s, until: r.until })));
    const notes = [];
    const ended = new Set(rows.filter(r => unsolvedIds.has(r.id) && r.state !== 'running').map(r => r.id));
    const rejected = flags.filter(f => f.status === 'rejected' && ended.has(f.challenge));
    if (rejected.length) notes.push(tile('flags_rejected', 'note', rejected.length + ' FLAG' + (rejected.length > 1 ? 'S' : '') + ' BLOCKED, NOT SENT', rejected.map(f => (REJECT_WORDS[f.reject_reason] || f.reject_reason || 'blocked') + ' (' + f.challenge + ')').join(', ')));
    if (alive && W.client === 'fake') notes.push(tile('fake_client', 'note', 'FAKE CLIENT', 'flags go to the fake HTB, not the real one'));
    const strip = alarms.concat(notes, extra.filter(t => t.kind !== 'alarm'));
    const runningRow = rows.find(r => r.state === 'running' && r.id === W.queue.current) || rows.find(r => r.state === 'running') || null;
    const next = W.queue.next.slice(0, 10).map((id, i) => ({ n: i + 1, id, name: C(W, id) ? C(W, id).name : id, revisit: !!(C(W, id) && C(W, id).turns > 0) }));
    const waitingEv = lastEv('queue_waiting');
    const queueText = W.queue.state === 'idle' ? (lastEv('queue_idle') || {}).text || 'idle: nothing is eligible'
      : W.queue.state === 'paused' ? 'paused by the owner' : !runningRow && waitingEv ? waitingEv.text : !runningRow && next.length ? 'next: ' + next[0].name : '';
    const box = num(W.queue.box_deadline_at) ? W.queue.box_deadline_at : null;
    const queue = { state: W.queue.state, pinned: null, current: W.queue.current, waiting: !runningRow && !!waitingEv && W.queue.state === 'running',
      paused_after_turn: false, box_deadline_at: box, box_left_s: box != null ? Math.max(0, box - now) : null, next, text: queueText };
    let running = null;
    if (runningRow) {
      const steps = W.steps[runningRow.attempt_id] || [];
      const counts = new Array(30).fill(0), startAct = now - 1800;
      for (const s of steps) if (num(s.at) && s.at >= startAct && s.at <= now + 2) counts[Math.min(29, Math.floor((s.at - startAct) / 60))]++;
      const deadline = runningRow.attempt_deadline_at;
      running = { row: runningRow, steps: steps.slice(-150), steps_total: steps.length, steps_partial: false, steps_unavailable: null,
        steps_scope: 'main-agent tool calls', activity: { bucket_s: 60, end: now, counts }, deadline_at: deadline, box_deadline_at: box,
        left_s: num(deadline) || num(box) ? Math.max(0, (num(deadline) ? deadline : box) - now) : null };
    }
    const lastEnd = (() => { for (let i = W.events.length - 1; i >= 0; i--) if (W.events[i].type === 'turn_ended' || W.events[i].type === 'attempt_ended') return W.events[i]; return null; })();
    const e = W.event, starts = e.starts_at, ends = e.ends_at;
    const originB = Math.floor((num(starts) ? starts : W.noDataBefore) / BUCKET_S), lastB = Math.floor(now / BUCKET_S);
    const counts = []; for (let b = originB; b <= lastB; b++) counts.push(W.tl[b] || 0);
    const solvedRows = rows.filter(r => r.state === 'solved');
    const fc = { pending: 0, ok: 0, wrong: 0, held: held.length, rejected: 0, reconciling: 0, total: flags.length };
    for (const f of flags) { if (['queued', 'sending', 'not_sent', 'unknown'].includes(f.status)) fc.pending++; if (['correct', 'owner_ok'].includes(f.status)) fc.ok++; if (['incorrect', 'owner_bad'].includes(f.status)) fc.wrong++; if (f.status === 'rejected') fc.rejected++; if (f.reconciling) fc.reconciling++; }
    const firstAlarm = strip.find(t => t.kind === 'alarm');
    return {
      schema: 1, server_now: now, server_started_at: W.noDataBefore, demo: true, stale: false, stale_since: null, partial: [],
      event: { slug: e.slug, name: e.name, pinned: e.slug, other_event: null, starts_at: starts, ends_at: ends,
        elapsed_s: num(starts) ? Math.max(0, now - starts) : null, left_s: num(ends) ? Math.max(0, ends - now) : null,
        over: num(ends) && now >= ends, submit_mode: 'auto', flag_pattern_confirmed: false },
      controller: { alive, heartbeat_at: hb, age_s: age(hb, now), pid: 4242, version: 'demo', htb_client: W.client, htb_client_state: 'ok', htb_client_reason: null, blocked: null },
      vpn: W.vpn || { iface: 'tun0', exists: true, up: true, required: false },
      counts: { solved: solvedRows.length, total: rows.length, in_play: inPlay.length, points_solved: solvedRows.reduce((s, r) => s + (r.points || 0), 0), flags: fc },
      vendors: Object.keys(W.vendors).map(id => { const v = W.vendors[id]; return { id, health: v.health, limited_until: v.limited_until, since: past(v.since, now), challenge: v.challenge || null, status_text: v.health === 'limited' ? 'LIMIT' : v.health === 'blocked' ? 'last run blocked' : v.health, usage: W.usage[id] === undefined ? null : W.usage[id] }; }),
      ambient: !alive ? { mode: 'down', key: 'controller_down' } : firstAlarm ? { mode: 'attention', key: firstAlarm.display_key || firstAlarm.key } : { mode: running ? 'calm' : 'idle', key: null },
      alarm_count: strip.filter(t => t.kind === 'alarm').length, strip,
      board: { rows: inPlay, new: sorted.filter(r => r.group === 3).map(chip), solved: sorted.filter(r => r.group === 4 && !playIds.has(r.id)).map(chip) },
      running, idle_panel: running ? null : { queue_state: W.queue.state, text: queueText || 'nothing runs', next, since: lastEnd ? past(lastEnd.at, now) : null },
      queue, timeline: { bucket_s: BUCKET_S, origin: originB * BUCKET_S, counts, no_data_before: W.noDataBefore, solves: solvedRows.filter(r => r.solved_at != null).map(r => ({ at: r.solved_at, challenge: r.id })).sort((a, b) => a.at - b.at) },
      feed: W.events.slice(-80).reverse().map(x => ({ seq: x.seq, at: past(x.at, now), type: x.type, kind: FEED_KINDS[x.type] || 'plain', challenge: x.challenge, lane: x.lane, text: x.text || '' })),
      feed_total: W.seq,
    };
  }
  const chip = r => ({ id: r.id, name: r.name, category: r.category, solved_at: r.solved_at, lane: r.lane });
  function buildDetail(W, id, now) {
    const c = C(W, id);
    const row = buildRow(W, c, now);
    const steps = W.steps[c.attempt_id] || [];
    const live = c.state === 'running';
    const alerts = W.events.filter(e => e.challenge === id && ALERT_TYPES.has(e.type)).slice(-60).reverse()
      .map(e => ({ seq: e.seq, at: past(e.at, now), type: e.type, kind: FEED_KINDS[e.type] || 'plain', text: e.text || '' }));
    const notes = W.notes[id];
    return { schema: 1, server_now: now, stale: false, id, row, attempt_id: c.attempt_id, attempt_running: live,
      agent: c.attempt_id ? String(c.attempt_id).split('-').slice(-2, -1)[0] : null,
      steps: steps.slice(-300).map(s => (s.status === 'running' && !live ? Object.assign({}, s, { status: 'interrupted' }) : s)),
      steps_total: steps.length, steps_partial: false, steps_unavailable: c.attempt_id ? (c.steps_unavailable || null) : 'no attempt yet',
      steps_scope: 'main-agent tool calls', notes_md: typeof notes === 'string' ? notes : null, notes_partial: false,
      notes_missing: typeof notes !== 'string', notes_error: null,
      flags: W.flags.filter(f => f.challenge === id).reverse().map(f => flagRow(f, now)), alerts };
  }

  // ─────────────────────────────── the hostile scene
  const H = ['<img src=x onerror=alert(1)>', '</script><script>alert(2)</script>', '"quoted" \'single\' & <b>bold</b>', '<svg onload=alert(3)>', '${alert(4)} {{7*7}} `tick`'];
  function hostileWorld(now) {
    const W = newWorld(now, 'hostile');
    W.event = { slug: 'demo', name: H[0], starts_at: null, ends_at: null };
    W.noDataBefore = null; W.tl = {};
    W.vpn = { iface: '<b>tun0</b>', exists: null, up: null, required: true };
    W.vendors = { claude: { health: 'limited', limited_until: null, since: null }, codex: { health: '<i>odd</i>', limited_until: null, since: null }, deepseek: { health: 'blocked', limited_until: null, since: null } };
    W.usage = {
      claude: { ok: false, windows: [{ label: H[0], kind: 'weekly_all', left: null, resets_at: null }, { label: 'fable', left: 0.05, resets_at: null }], balance: null, currency: null, available: null, out_of_balance: false, note: H[1], plan: null, last_ok_at: null, last_try_at: null, error: H[3], off: false, off_reason: null },
      codex: { ok: false, windows: [], balance: null, currency: null, available: null, out_of_balance: false, note: null, plan: null, last_ok_at: null, last_try_at: null, error: H[2], off: false, off_reason: null },
      deepseek: { ok: true, windows: [], balance: null, currency: '<b>X</b>', available: false, out_of_balance: true, note: null, plan: null, last_ok_at: null, last_try_at: null, error: null, off: false, off_reason: null },
    };
    W.ch = new Map();
    const specs = [
      ['h-run', 'running'], ['h-hold', 'on_hold'], ['h-wont', 'wont'], ['h-err', 'needs_owner'], ['h-errq', 'needs_owner_q'],
      ['h-cool', 'cooling'], ['h-nolane', 'stuck'], ['h-idle1', 'idle'], ['h-idle2', 'idle'], ['h-idle3', 'idle'],
      ['h-new', 'new'], ['h-solved', 'solved'],
    ];
    specs.forEach(([id, kind], i) => {
      const name = H[i % H.length] + (i ? ' ' + i : '') + (i === 4 ? ' with a very long name that keeps going and going past every column' : '');
      const c = { id, name, category: '<b>' + ['web', 'pwn', 'rev', 'crypto', 'forensics'][i % 5] + '</b>', state: kind, lane: '<i>lane</i>-x',
        attempt_id: null, attempt_n: null, turns: null, attempt_started_at: null, attempt_deadline_at: null, time_limit_s: null,
        last_activity_at: null, solved_at: null, wrong_flags: null, held_flags: null, points: null, solves: null, target: H[1],
        target_ok: null, instance_n: null, eligible: null, skip_reason: null, retry_after: null, last_note: H[(i + 2) % H.length],
        last_end: H[(i + 3) % H.length], since: null, extra: { parallel: true, box_note: H[0], weird: null, ratio: 0.5 } };
      if (kind === 'running') Object.assign(c, { attempt_id: 'hostile-run-claude-1', attempt_n: 1 });
      if (kind === 'on_hold') Object.assign(c, { wrong_flags: 3, hold_reason: H[3] });
      if (kind === 'wont') Object.assign(c, { state: 'idle', eligible: false, skip_reason: 'max_turns', reason_text: 'turn limit reached ' + H[0] });
      if (kind === 'needs_owner') c.eligible = false;
      if (kind === 'needs_owner_q') Object.assign(c, { state: 'needs_owner', eligible: true });
      if (kind === 'cooling') Object.assign(c, { state: 'stuck', retry_after: now + 600 });
      if (kind === 'solved') Object.assign(c, { solved_at: null });
      W.ch.set(id, c);
    });
    // 420 steps: hostile text, null times and durations, every status, one duplicate id
    const steps = [];
    for (let i = 0; i < 420; i++) {
      steps.push({ id: i === 419 ? 's-418' : 's-' + i, at: i % 3 ? null : now - (420 - i) * 5, inferred: i % 5 === 0, tool: i % 7 ? 'Bash' : H[1],
        text: H[i % H.length] + ' #' + i, status: ['ok', 'err', 'interrupted', 'ok', 'weird'][i % 5], dur_s: i % 2 ? null : (i % 4 ? 1.5 : -1) });
    }
    steps.push({ id: 's-last', at: null, inferred: false, tool: 'Bash', text: H[0], status: 'running', dur_s: null });
    W.steps['hostile-run-claude-1'] = steps;
    W.notes = { 'h-run': '# ' + H[0] + '\n\n' + H[1] + '\n' + H[2] + '\n\n<script>alert("notes")</script>\n' };
    W.queue = { state: 'paused', current: 'h-run', next: ['h-new', 'h-idle1', 'h-cool'], box_deadline_at: null };
    W.flags = [];
    const add = (cid, status, o) => { const f = addFlag(W, C(W, cid), status, o); f.found_at = null; f.sent_at = null; f.decided_at = null; return f; };
    add('h-run', 'held', { held: H[0] }); add('h-run', 'rejected', { reject: H[1] }); add('h-run', 'unknown', {}); add('h-run', '<b>new_status</b>', {});
    for (const s of Object.keys(FLAG_WORDS)) add('h-hold', s, {});
    W.events = [];
    for (let i = 0; i < 90; i++) W.events.push({ seq: i % 10 ? i + 1 : null, at: i % 4 ? now - (90 - i) * 30 : null, type: i % 6 ? ['refusal', 'rate_limited', 'flag_held', 'on_hold', 'h<b>x</b>'][i % 5] : 'unknown_type', challenge: i % 3 ? 'h-run' : null, lane: H[2], text: H[i % H.length] + ' event ' + i });
    W.seq = 90;
    W.extraTiles = [
      tile('client_down', 'alarm', 'HTB CLIENT DOWN', H[0] + ' · flags cannot be sent'),
      tile('attempts_blocked', 'alarm', 'ATTEMPTS BLOCKED', H[1]),
      tile('vpn_down', 'alarm', 'VPN INTERFACE DOWN', '<b>tun0</b> is missing'),
      tile('queue_idle', 'alarm', 'QUEUE IDLE', H[2], { since: null, since_s: null }),
      tile('all_limited', 'alarm', 'ALL LANES LIMITED', H[3], { until: null }),
      tile('<b>unknown</b>', 'alarm', H[4], H[0]),
      tile('queue_paused', 'note', 'QUEUE PAUSED', 'paused by the owner'),
      tile('other_event', 'note', 'OTHER EVENT', H[1]),
      tile('manual_mode', 'note', 'MANUAL MODE', H[2]),
      tile('flags_rejected', 'note', '9 FLAGS BLOCKED, NOT SENT', H[0]),
    ];
    W.alive = true;
    return W;
  }

  // ─────────────────────────────── still scenes for the board-fit check (10 challenges, two alarm tiles each)
  /* rows10: 10 in play; mix8: 8 in play, 1 new, 1 solved; mix5: 5 in play, 3 new, 2 solved. The real client (no
     FAKE CLIENT note), so the strip shows exactly the two alarm tiles: one ON HOLD, one WON'T RUN. */
  const SCENES = { rows10: [10, 0, 0], mix8: [8, 1, 1], mix5: [5, 3, 2] };
  function sceneWorld(now, kind) {
    const W = newWorld(now, 'normal');
    const [play, fresh, done] = SCENES[kind];
    W.client = 'real';
    W.flags = []; W.events = []; W.seq = 0;
    W.ch.get('kernel-panic').name = 'Kernel Panic at the Disco Night Shift Edition';
    const ids = [...W.ch.keys()];
    const states = ['running', 'on_hold', 'wont', 'idle', 'cooling', 'stuck', 'idle', 'idle', 'idle', 'idle'].slice(0, play);
    ids.forEach((id, i) => {
      const c = W.ch.get(id);
      Object.assign(c, { state: 'new', lane: null, attempt_n: 0, turns: 0, solved_at: null, attempt_id: null, eligible: true, skip_reason: null, last_end: null, last_note: null });
      const st = states[i];
      if (st) {
        Object.assign(c, { lane: i % 2 ? 'sol-high-fast' : 'cc1-high', attempt_n: 1 + (i % 3), turns: 1, last_end: 'timeout', last_note: 'time box over at 45:00 · tried the obvious path first', since: now - 60 * (i + 1) });
        if (st === 'running') { c.state = 'idle'; startAttempt(W, id, 'claude', true, 'reading the binary'); for (let k = 0; k < 12; k++) step(W, c); c.attempt_started_at = now - 400; }
        else if (st === 'on_hold') Object.assign(c, { state: 'on_hold', wrong_flags: 3, hold_reason: 'wrong_cap', eligible: false, skip_reason: 'on_hold', last_end: 'on_hold' });
        else if (st === 'wont') Object.assign(c, { state: 'idle', eligible: false, skip_reason: 'max_turns', reason_text: 'turn limit reached' });
        else if (st === 'cooling') Object.assign(c, { state: 'stuck', retry_after: now + 900, last_end: 'chain_exhausted' });
        else if (st === 'stuck') Object.assign(c, { state: 'stuck', retry_after: null, last_end: 'chain_exhausted' });
        else c.state = 'idle';
      } else if (i < play + fresh) c.state = 'new';
      else if (i < play + fresh + done) Object.assign(c, { state: 'solved', lane: 'cc1-high', attempt_n: 1, turns: 1, solved_at: now - 3600 * (i - play - fresh + 1), attempt_started_at: now - 3600 * (i - play - fresh + 1) - 300, eligible: false, skip_reason: 'solved' });
    });
    W.queue.next = ids.filter(id => ['new', 'idle', 'stuck'].includes(W.ch.get(id).state));
    return W;
  }

  /* tiles1, tiles2, tiles4: one, two, or five challenge alarm tiles (four plus "+1 more" on a laptop), real client,
     names of 8 to 18 characters, each with a lane, a try and "for mm:ss". */
  const TILE_SCENES = { tiles1: 1, tiles2: 2, tiles4: 5 };
  function tileWorld(now, kind) {
    const W = sceneWorld(now, 'mix5');
    const names = [['Lcg Lotto', 'on_hold'], ['Heap Stir', 'wont'], ['Pcap Nap', 'error'], ['Kernel Panic Party', 'target'], ['Vault Nine', 'on_hold']];
    const ids = [...W.ch.keys()];
    ids.forEach((id, i) => {
      const c = W.ch.get(id);
      if (i >= TILE_SCENES[kind]) { if (['on_hold', 'running'].includes(c.state) || c.eligible === false && c.state !== 'solved') Object.assign(c, { state: 'idle', eligible: true, skip_reason: null, target_ok: c.target ? true : null }); return; }
      const [name, how] = names[i];
      Object.assign(c, { name, lane: 'sol-high-fast', attempt_n: 3, turns: 2, since: now - 18 - 40 * i, wrong_flags: 0 });
      if (how === 'on_hold') Object.assign(c, { state: 'on_hold', wrong_flags: 3, hold_reason: 'wrong_cap', eligible: false, skip_reason: 'on_hold' });
      if (how === 'wont') Object.assign(c, { state: 'idle', eligible: false, skip_reason: 'max_turns', reason_text: 'turn limit reached' });
      if (how === 'error') Object.assign(c, { state: 'needs_owner', eligible: false, skip_reason: null, last_end: 'error' });
      if (how === 'target') Object.assign(c, { state: 'running', target: c.target || '10.129.4.60:31337', target_ok: false, target_checked_at: now - 5 });
    });
    if (![...W.ch.values()].some(c => c.state === 'running')) W.queue.current = null;
    return W;
  }

  // ─────────────────────────────── the source interface
  function create(kind, opts) {
    const clock = (opts && opts.clock) || (() => Date.now() / 1000);
    const has = (t, k) => Object.prototype.hasOwnProperty.call(t, k);
    const hostile = kind === 'hostile', still = hostile || has(SCENES, kind) || has(TILE_SCENES, kind);
    const W = hostile ? hostileWorld(clock()) : has(TILE_SCENES, kind) ? tileWorld(clock(), kind)
      : still ? sceneWorld(clock(), kind) : newWorld(clock(), 'normal');
    const sync = () => { const now = clock(); if (still) { W.now = now; W.heartbeat_at = now; } else advance(W, now); return now; };
    return {
      kind: still ? 'demo-' + kind : 'demo',
      view() { const now = sync(); return Promise.resolve(copy(buildView(W, now))); },
      challenge(id) { const now = sync(); return W.ch.has(id) ? Promise.resolve(copy(buildDetail(W, id, now))) : Promise.reject(new Error('HTTP 404')); },
      flag(id) {
        if (!W.flags.some(f => f.id === id)) return Promise.reject(new Error('HTTP 404'));
        return Promise.resolve({ value: hostile ? '<img src=x onerror=alert("flag")>_DEMO_' + id : 'HTB{demo_not_a_real_flag_' + id.toLowerCase() + '}' });
      },
    };
  }

  return { create, LOOP_S };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = SapperDemo;
