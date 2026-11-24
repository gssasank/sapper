/* Sapper HTB monitoring page (Plan 009 section 4.7). Draws the view the page server builds; view.py's module docstring
   is the schema. All state logic is in Python (tested there); this file only draws.

   Rules kept everywhere below:
   - No innerHTML and no inline style or handler: every dynamic value goes in through textContent or a DOM property;
     colours go through el.style.setProperty; classes come only from the constant tables here (unknown keys fall
     back to a neutral style). Everything from the API is untrusted text.
   - One data source interface, {view(), challenge(id), flag(id)}: live (fetch from the page server) or demo
     (demo.js, loaded only for ?demo=1, ?demo=hostile, or when the server runs with --demo).
   - Null times and durations show as an en dash, never NaN. Durations tick between polls: the value the server gave
     at server_now plus the browser time elapsed since that answer arrived.

   The first half (pure functions: formatting and view -> cells) has no DOM and is exported for Node checks. */
const SapperPage = (() => {
  'use strict';

  // ────────────────────────────────────────────── pure: formatting
  const DASH = '–';
  const VIEW_SCHEMA = 1;
  const CH_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
  const FLAG_ID = /^F[1-9][0-9]{0,8}$/;
  const isNum = v => typeof v === 'number' && Number.isFinite(v);
  const str = v => (typeof v === 'string' ? v : v == null ? '' : String(v));
  const arr = v => (Array.isArray(v) ? v : []);
  const obj = v => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  const own = (table, key) => (typeof key === 'string' && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined);
  const pad = n => String(Math.floor(n)).padStart(2, '0');

  /** A duration as m:ss or h:mm:ss; unknown as an en dash. */
  function dur(s) {
    if (!isNum(s)) return DASH;
    s = Math.max(0, Math.floor(s));
    return s >= 3600 ? Math.floor(s / 3600) + ':' + pad(s / 60 % 60) + ':' + pad(s % 60) : Math.floor(s / 60) + ':' + pad(s % 60);
  }
  /** The big clock: hh:mm:ss. */
  function clock(s) {
    if (!isNum(s)) return DASH + DASH + ':' + DASH + DASH + ':' + DASH + DASH;
    s = Math.max(0, Math.floor(s));
    return pad(s / 3600) + ':' + pad(s / 60 % 60) + ':' + pad(s % 60);
  }
  /** A length in hours and minutes, e.g. "24:00". */
  function hhmm(s) {
    if (!isNum(s)) return DASH;
    const m = Math.max(0, Math.floor(s / 60));
    return pad(m / 60) + ':' + pad(m % 60);
  }
  /** Clock times in the browser's local time. */
  function hm(t) {
    if (!isNum(t)) return DASH;
    const d = new Date(t * 1000);
    return pad(d.getHours()) + ':' + pad(d.getMinutes());
  }
  function hms(t) {
    if (!isNum(t)) return DASH;
    const d = new Date(t * 1000);
    return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }
  /** A step's duration. */
  function secs(s) {
    if (!isNum(s) || s < 0) return DASH;
    if (s < 10) return s.toFixed(1) + 's';
    if (s < 100) return Math.round(s) + 's';
    return dur(s);
  }
  function money(v, currency) {
    if (!isNum(v)) return DASH;
    const sym = currency === 'USD' ? '$' : currency === 'CNY' ? '¥' : '';
    return sym ? sym + v.toFixed(2) : v.toFixed(2) + (currency ? ' ' + str(currency) : '');
  }
  const grow = (d, delta) => (isNum(d) ? d + delta : null);
  const shrink = (d, delta) => (isNum(d) ? Math.max(0, d - delta) : null);

  // ────────────────────────────────────────────── pure: constant tables (the only source of classes and colours)
  const C = { ok: '#2BD673', warn: '#FFB020', bad: '#FF4D4D', hot: '#FF3B6B', cyan: '#5CE1E6', blue: '#3B9CFF',
    purple: '#B07CFF', orange: '#FF8A3D', idle: '#C9C9D2', neutral: '#6B6B76', fg: '#F0F0F3', mute: '#A6A6B2' };
  /* display_key -> colour and wash pattern. State is told twice, by colour and by pattern. */
  const DISPLAY = {
    running: { color: C.blue, wash: 'pulse' }, quiet: { color: C.warn, wash: 'hatch' },
    blocked: { color: C.purple, wash: 'scan' }, limit: { color: C.orange, wash: 'bars' },
    flag_submitted: { color: C.cyan, wash: 'fast' }, flag_queued: { color: C.cyan, wash: 'fast' },
    target_down: { color: C.bad, wash: 'fade' }, on_hold: { color: C.hot, wash: 'fade' },
    wont_run: { color: C.hot, wash: 'fade' }, error: { color: C.hot, wash: 'fade' },
    cooling: { color: C.orange, wash: 'fade' }, no_lanes: { color: C.warn, wash: 'hatch' },
    idle: { color: C.idle, wash: 'fade' }, new: { color: C.neutral, wash: 'none' },
    solved: { color: C.ok, wash: 'solved' }, unknown: { color: C.neutral, wash: 'none' },
  };
  /* system tile key -> colour */
  const SYSTEM = {
    controller_down: C.bad, schema_mismatch: C.bad, client_down: C.bad, attempts_blocked: C.hot, vpn_down: C.bad,
    queue_idle: C.hot, all_limited: C.orange, flags_held: C.hot, flags_rejected: C.warn, queue_paused: C.warn,
    fake_client: C.mute, manual_mode: C.warn, other_event: C.warn, event_over: C.ok, all_solved: C.ok,
  };
  const FEED_KINDS = new Set(['start', 'end', 'refusal', 'limit', 'failover', 'flag', 'good', 'bad', 'warn', 'info', 'plain']);
  const FLAG_TONES = new Set(['ok', 'bad', 'pending', 'warn', 'muted']);
  const HEALTH = { ok: 'ok', limited: 'limited', blocked: 'blocked' };
  const STEP_STATUS = { running: 'run', err: 'err', interrupted: 'int', ok: 'ok' };
  const AMBIENT = new Set(['calm', 'idle', 'attention', 'down']);

  /* The controller's enum values (state.py) in words for the owner; an unknown value is shown with spaces. */
  const HELD_WORDS = { manual_mode: 'manual mode: held for you to send', wrong_cap: '3 wrong flags reached',
    unknown: 'HTB gave no clear answer', client_unavailable: 'HTB client unavailable', candidate_cap: 'too many flag candidates',
    stale_instance: 'found on an older instance', paused: 'held until you start Sapper (queue resume)',
    decoy_file_only: 'also in the challenge files: you decide' };
  const REJECT_WORDS = { sanity: 'not a real flag', decoy: 'found in the challenge files', no_provenance: 'not seen in any command output' };
  const SKIP_WORDS = { solved: 'solved', on_hold: 'on hold', max_turns: 'turn limit reached', no_files: 'no files',
    no_target: 'no target', owner_stopped: 'stopped by you', cooldown: 'its lanes are cooling down' };
  const LAST_END_WORDS = { solved: 'solved', on_hold: 'on hold', owner_stopped: 'stopped by you', timeout: 'time box over',
    finished: 'finished unsolved', error: 'ended in an error', chain_exhausted: 'every lane tried this turn',
    rate_limited: 'usage limit', event_ended: 'the event ended', controller_restart: 'closed at a controller restart' };
  const UNKNOWN_WORDS = { no_reply: 'HTB did not reply', unparsed_reply: 'HTB reply not understood' };
  function words(table, value) {
    const v = str(value);
    if (!v) return '';
    const w = own(table, v);
    if (w) return w;
    if (table === LAST_END_WORDS && v.startsWith('refused:')) return 'refused (' + v.slice(8).replace(/_/g, ' ') + ')';
    return v.replace(/_/g, ' ');
  }

  const displayOf = key => own(DISPLAY, key) || DISPLAY.unknown;
  function rowColor(row) {
    const key = str(row.display_key);
    if (row.kind === 'note' && key === 'error') return C.warn;
    return displayOf(key).color;
  }
  function tileColor(tile) {
    if (tile.system) return own(SYSTEM, tile.key) || (tile.kind === 'alarm' ? C.hot : C.warn);
    return displayOf(str(tile.display_key)).color;
  }
  const feedClass = kind => 'k-' + (FEED_KINDS.has(kind) ? kind : 'plain');
  const toneClass = tone => 't-' + (FLAG_TONES.has(tone) ? tone : 'muted');
  const levelOf = left => (!isNum(left) ? 'lv-bad' : left > 0.4 ? 'lv-ok' : left > 0.15 ? 'lv-warn' : 'lv-bad');
  const LEVEL_COLOR = { 'lv-ok': C.ok, 'lv-warn': C.warn, 'lv-bad': C.bad };

  // ────────────────────────────────────────────── pure: view -> what each part draws
  /** One board row. `delta`: seconds since the view arrived. */
  function rowCells(row, delta) {
    row = obj(row);
    const key = str(row.display_key) || 'unknown';
    const running = row.state === 'running';
    const solved = key === 'solved';
    const quiet = running ? grow(row.quiet_s, delta) : null;
    const reason = str(row.reason), note = str(row.note);
    const line2 = !note || reason.includes(note) ? reason : !reason || note.includes(reason) ? note : reason + ' · ' + note;
    return {
      id: str(row.id), name: str(row.name) || str(row.id), category: str(row.category), state: str(row.display), key,
      color: rowColor(row), wash: displayOf(key).wash, att: row.kind === 'alarm', note: row.kind === 'note',
      lane: str(row.lane_short), laneFull: str(row.lane),
      run: running ? dur(grow(row.run_s, delta)) : solved && isNum(row.solved_after_s) ? dur(row.solved_after_s) : '',
      quiet: running ? dur(quiet) : '', quietHot: isNum(quiet) && quiet >= 180,
      tries: isNum(row.attempt_n) ? String(row.attempt_n) : '',
      line2: line2 || (solved ? 'solved' : ''), last: running ? str(row.last_step) : '',
    };
  }

  /** One NEEDS YOU tile. */
  function tileCells(tile, rowsById, delta) {
    tile = obj(tile);
    const system = !!tile.system;
    const row = !system && tile.challenge ? own(rowsById, tile.challenge) : null;
    const since = grow(tile.since_s, delta);
    const lane = str(tile.lane);
    return {
      key: str(tile.key) + ':' + (tile.kind === 'alarm' ? 'a' : 'n'), alarm: tile.kind === 'alarm', system,
      challenge: !system && CH_ID.test(str(tile.challenge)) ? tile.challenge : null,
      name: system ? (tile.kind === 'alarm' ? 'system' : 'note') : str(tile.title),
      category: row ? str(row.category) : '',
      big: system ? str(tile.title) : str(tile.state),
      reason: str(tile.reason), color: tileColor(tile),
      c1: system ? (isNum(since) ? 'for ' + dur(since) : '')
        : (lane || 'no lane') + (isNum(tile.attempt_n) ? ' · try ' + tile.attempt_n : ''),
      c2: system ? (isNum(tile.until) ? 'until ' + hm(tile.until) : '')   // the chip a narrow tile keeps
        : isNum(since) ? 'for ' + dur(since) : isNum(tile.until) ? 'until ' + hm(tile.until) : '',
    };
  }

  /** How many tiles fit in `widthRem`; when not all do, the last place is a "+n more" tile. */
  const TILE_MIN_REM = 18.2, TILE_GAP_REM = 0.6, MORE_REM = 7.5;
  function fitTiles(n, widthRem) {
    if (!isNum(widthRem) || widthRem <= 0) return { show: n, more: 0 };
    const fit = Math.max(1, Math.floor((widthRem + TILE_GAP_REM) / (TILE_MIN_REM + TILE_GAP_REM)));
    if (n <= fit) return { show: n, more: 0 };
    const show = Math.max(0, Math.floor((widthRem - MORE_REM) / (TILE_MIN_REM + TILE_GAP_REM)));
    return { show, more: n - show };
  }

  /** Row height in rem: the approved 3.5 up to 8 rows, 3.25 at 9, 3 at 10 (Plan 009 section 4.15); never more than
      the space the board has (`availRem`, after the chip groups), never below 2.5. */
  function rowHeightRem(n, availRem) {
    let h = n <= 8 ? 3.5 : Math.max(3.0, 3.5 - (n - 8) * 0.25);
    if (n > 0 && isNum(availRem) && availRem > 0) h = Math.min(h, availRem / n);
    return Math.max(2.5, Math.floor(h * 100) / 100);
  }

  /** One vendor cell of the top bar. `now`: the server's clock as the browser estimates it. */
  function vendorCells(v, now) {
    v = obj(v);
    const health = own(HEALTH, v.health) || 'other';
    let status = str(v.status_text) || str(v.health) || 'ok';
    if (health === 'limited') {
      const until = v.limited_until;
      status = 'LIMIT → ' + (isNum(until) ? hm(until) + (isNum(now) ? ' · ' + Math.max(0, Math.ceil((until - now) / 60)) + 'm' : '') : '?');
    } else if (health === 'blocked') status = 'last run blocked';
    const out = { id: str(v.id), cls: health, status, tag: null, windows: [], balance: null, note: '', na: '', title: '' };
    const u = v.usage;
    if (u == null || typeof u !== 'object') return out;
    if (u.off) { out.na = 'usage off'; out.title = str(u.off_reason); return out; }
    const windows = arr(u.windows).filter(w => w && typeof w === 'object');
    const hasBalance = isNum(u.balance) || u.out_of_balance === true;
    if (!windows.length && !hasBalance) {
      out.na = 'usage n/a' + (isNum(u.last_ok_at) ? ' since ' + hm(u.last_ok_at) : '');
      out.title = str(u.error);
      return out;
    }
    out.tag = u.ok ? { text: 'live ' + hm(u.last_ok_at), cls: 'on' } : { text: 'old ' + hm(u.last_ok_at), cls: 'old' };
    out.title = str(u.error);
    out.windows = windows.slice(0, 3).map(w => {
      const left = isNum(w.left) ? Math.max(0, Math.min(1, w.left)) : null;
      return { label: str(w.label), left, pct: isNum(left) ? Math.round(left * 100) + '%' : DASH, level: levelOf(left),
        title: str(v.id) + ' ' + str(w.label) + ': ' + (isNum(left) ? Math.round(left * 100) + '% left' : 'unknown')
          + (isNum(w.resets_at) ? ', resets ' + new Date(w.resets_at * 1000).toLocaleString() : '') };
    });
    if (hasBalance) {
      const oob = u.out_of_balance === true || u.available === false;
      if (oob) { out.status = 'OUT OF BALANCE'; out.cls = 'oob'; }
      out.balance = oob ? { text: money(u.balance, u.currency), level: 'lv-bad', sub: 'balance left' }
        : { text: money(u.balance, u.currency), level: u.balance > 5 ? '' : u.balance > 1 ? 'lv-warn' : 'lv-bad', sub: 'balance left' };
    }
    out.note = str(u.note);
    return out;
  }

  /** The top bar's counts, links and clock. */
  function topCells(view, delta, now) {
    const e = view.event && typeof view.event === 'object' ? view.event : null;
    const counts = obj(view.counts), flags = obj(counts.flags);
    const vpn = obj(view.vpn), ctl = obj(view.controller);
    const out = { ev: e ? 'htb / ' + str(e.slug) : 'no event yet', clock: e ? clock(grow(e.elapsed_s, delta)) : 'NO EVENT YET',
      noEvent: !e, left: '', wall: hm(now) };
    if (e) {
      const total = isNum(e.starts_at) && isNum(e.ends_at) && e.ends_at > e.starts_at ? e.ends_at - e.starts_at : null;
      out.left = e.over ? 'event over' : (total ? 'of ' + hhmm(total) + ' · ' : '') + clock(shrink(e.left_s, delta)) + ' left';
      if (!isNum(e.left_s) && !e.over) out.left = 'end unknown';
    }
    out.solved = isNum(counts.solved) ? counts.solved : 0;
    out.total = isNum(counts.total) ? counts.total : 0;
    out.pending = isNum(flags.pending) ? flags.pending : 0;
    out.held = isNum(flags.held) && flags.held ? ' · ' + flags.held + ' held' : '';   // held flags wait for the owner: on the big line
    out.flagSub = (isNum(flags.ok) ? flags.ok : 0) + ' ok · ' + (isNum(flags.wrong) ? flags.wrong : 0) + ' wrong';
    out.flagTitle = out.flagSub + (isNum(flags.rejected) && flags.rejected ? ' · ' + flags.rejected + ' blocked by Sapper, never sent' : '');
    if (vpn.up === true) out.vpn = ['UP', 'c-ok'];
    else if (vpn.exists === false) out.vpn = vpn.required ? ['MISSING', 'c-bad'] : ['NONE', 'c-dim'];
    else if (vpn.up === false) out.vpn = ['DOWN', vpn.required ? 'c-bad' : 'c-warn'];
    else out.vpn = ['?', 'c-dim'];
    out.vpnSub = str(vpn.iface);
    if (ctl.alive) {
      const st = str(ctl.htb_client_state);
      const bad = st === 'down' || st === 'mapping_mismatch';
      out.ctl = ['ALIVE', 'c-ok'];
      out.ctlSub = 'htb ' + (str(ctl.htb_client) || '?') + (bad ? ' ' + st.replace('_', ' ') : '');
      out.ctlSubBad = bad;
    } else {
      out.ctl = ['DOWN', 'c-bad'];
      out.ctlSub = isNum(ctl.age_s) ? dur(grow(ctl.age_s, delta)) + ' ago' : 'no state';
      out.ctlSubBad = false;
    }
    return out;
  }

  /** The 24-hour timeline: bucket values on the event's axis, NOW, the hatched part, solve markers, hour labels. */
  function timelineLayout(tl, event, now) {
    tl = obj(tl);
    const e = obj(event);
    const bucket = isNum(tl.bucket_s) && tl.bucket_s > 0 ? tl.bucket_s : 300;
    let start = isNum(e.starts_at) ? e.starts_at : isNum(tl.origin) ? tl.origin : isNum(now) ? now - 3600 : 0;
    let total = isNum(e.starts_at) && isNum(e.ends_at) && e.ends_at > e.starts_at && e.ends_at - e.starts_at <= 7 * 86400
      ? e.ends_at - e.starts_at : 86400;
    const nb = Math.max(1, Math.min(2016, Math.round(total / bucket)));
    const vals = new Array(nb).fill(0);
    const counts = arr(tl.counts);
    if (isNum(tl.origin)) {
      counts.forEach((c, i) => {
        if (!isNum(c) || c <= 0) return;
        const j = Math.floor((tl.origin + i * bucket - start) / bucket);
        if (j >= 0 && j < nb) vals[j] += c;
      });
    }
    const pct = t => Math.max(0, Math.min(100, 100 * (t - start) / total));
    const labels = [0, 0.25, 0.5, 0.75, 1].map(f => pad(total * f / 3600) + 'h');
    return {
      vals, max: Math.max(20, ...vals) * 1.15, nowPct: isNum(now) ? pct(now) : null,
      hatchPct: isNum(tl.no_data_before) ? pct(tl.no_data_before) : null,
      hatchText: isNum(tl.no_data_before) ? 'no data before ' + hm(tl.no_data_before) : '',
      marks: arr(tl.solves).filter(s => s && isNum(s.at)).map(s => ({ pct: pct(s.at), challenge: CH_ID.test(str(s.challenge)) ? s.challenge : null, title: str(s.challenge) + ' solved ' + hm(s.at) })),
      labels,
    };
  }

  /** NOW RUNNING: facts line, time-box line, next line. Parts are strings or [label, value, class]. */
  function runningCells(running, queue, delta) {
    const row = obj(obj(running).row);
    const facts = [];
    if (row.category) facts.push(str(row.category));
    if (row.lane_short || row.lane) facts.push(['', str(row.lane_short || row.lane)]);
    if (isNum(row.attempt_n)) facts.push(['try', String(row.attempt_n)]);
    facts.push(['run', dur(grow(row.run_s, delta))]);
    facts.push(['quiet', dur(grow(row.quiet_s, delta))]);
    const box = [];
    const left = shrink(running.left_s, delta);
    box.push(['time left', dur(left), isNum(left) ? (left <= 0 ? 'c-bad' : left < 300 ? 'c-warn' : '') : '']);
    if (isNum(running.deadline_at)) box.push(['deadline', hm(running.deadline_at)]);
    if (isNum(running.box_deadline_at) && running.box_deadline_at !== running.deadline_at) box.push(['box ends', hm(running.box_deadline_at)]);
    if (isNum(row.time_limit_s)) box.push(['limit', dur(row.time_limit_s)]);
    return {
      id: CH_ID.test(str(row.id)) ? row.id : null, name: str(row.name) || str(row.id), state: str(row.display),
      color: rowColor(row), facts, box, next: nextText(queue, 4),
      scope: str(running.steps_scope) || 'main-agent tool calls',
      stepCount: (isNum(running.steps_total) ? running.steps_total : arr(running.steps).length) + ' steps' + (running.steps_partial ? ' (partial)' : ''),
      unavailable: str(running.steps_unavailable),
    };
  }

  function nextText(queue, max) {
    const next = arr(obj(queue).next).filter(n => n && typeof n === 'object');
    if (!next.length) return '';
    const names = next.slice(0, max).map(n => str(n.name) + (n.revisit ? ' ↻' : ''));
    return names.join(' → ') + (next.length > max ? ' → …' : '');
  }

  /** The panel when nothing runs: the queue's state and what starts next. */
  function idleCells(idle, queue, view, now) {
    const p = obj(idle);
    if (!view.event) return { q: 'no event', t: '', x: 'the page server follows no event yet', next: '' };
    const qs = str(p.queue_state || obj(queue).state);
    return {
      q: 'queue ' + (qs || 'state unknown'),
      t: isNum(p.since) && isNum(now) ? 'for ' + dur(now - p.since) : '',
      x: str(p.text), next: nextText({ next: p.next || obj(queue).next }, 6),
    };
  }

  function stepCells(step, i) {
    step = obj(step);
    const status = own(STEP_STATUS, step.status) || 'ok';
    return {
      id: step.id != null && str(step.id) ? 's:' + str(step.id) : 'i:' + i,
      time: hms(step.at), inferred: !!step.inferred && isNum(step.at), tool: str(step.tool), text: str(step.text),
      cls: status, dur: status === 'run' ? '▚▚▚' : status === 'int' ? 'cut' : secs(step.dur_s),
    };
  }

  function feedCells(e, i) {
    e = obj(e);
    return {
      key: isNum(e.seq) ? 'q' + e.seq : 'i' + i + ':' + str(e.type) + ':' + str(e.at),
      seq: isNum(e.seq) ? e.seq : null, time: hms(e.at), cls: feedClass(e.kind),
      challenge: CH_ID.test(str(e.challenge)) ? e.challenge : null, text: str(e.text), lane: str(e.lane),
    };
  }

  function flagCells(f) {
    f = obj(f);
    const x = [];
    if (f.held_reason) x.push('held: ' + words(HELD_WORDS, f.held_reason));
    if (f.reject_reason) x.push(words(REJECT_WORDS, f.reject_reason));
    if (f.unknown_kind) x.push(words(UNKNOWN_WORDS, f.unknown_kind));
    if (f.reconciling && isNum(f.next_try_at)) x.push('next try ' + hm(f.next_try_at));
    if (isNum(f.sent_at)) x.push('sent ' + hms(f.sent_at));
    if (isNum(f.decided_at)) x.push('decided ' + hms(f.decided_at));
    if (isNum(f.tries) && f.tries) x.push(f.tries + (f.tries === 1 ? ' try' : ' tries'));
    if (isNum(f.instance_n)) x.push('instance ' + f.instance_n);
    if (f.pattern_mismatch) x.push('pattern mismatch');
    if (f.override) x.push('owner override');
    const word = str(f.word) || str(f.status);
    return { id: FLAG_ID.test(str(f.id)) ? f.id : null, label: str(f.id), time: hm(f.found_at), word, status: str(f.status),
      tone: toneClass(f.tone), masked: str(f.masked) || '•'.repeat(8), extra: x.join(' · ') };
  }

  /** The full-screen view's facts line. */
  function detailFacts(row, delta) {
    row = obj(row);
    const parts = [];
    const running = row.state === 'running';
    if (row.lane) parts.push(['', str(row.lane)]);
    if (isNum(row.attempt_n)) parts.push(['try', String(row.attempt_n)]);
    if (isNum(row.turns)) parts.push(['turns', String(row.turns)]);
    if (running) { parts.push(['run', dur(grow(row.run_s, delta))]); parts.push(['quiet', dur(grow(row.quiet_s, delta))]); }
    if (isNum(row.solved_after_s)) parts.push(['solved in', dur(row.solved_after_s)]);
    if (row.target) parts.push(['target', str(row.target)]);
    if (row.kind_label) parts.push(['kind', str(row.kind_label)]);
    if (isNum(row.instance_n)) parts.push(['instance', String(row.instance_n)]);
    if (isNum(row.wrong_flags) && row.wrong_flags) parts.push(['wrong flags', String(row.wrong_flags), 'c-bad']);
    if (isNum(row.held_flags) && row.held_flags) parts.push(['held flags', String(row.held_flags), 'c-warn']);
    if (row.eligible === false && row.skip_reason && row.skip_reason !== row.state) parts.push(['not queued', words(SKIP_WORDS, row.skip_reason)]);
    if (isNum(row.until)) parts.push(['lane free', hm(row.until)]);
    if (row.last_end && row.last_end !== row.state) parts.push(['last turn', words(LAST_END_WORDS, row.last_end)]);
    if (row.reason) parts.push(str(row.reason));
    if (row.note && row.note !== row.reason) parts.push(str(row.note));
    const extra = obj(row.extra);
    for (const k of Object.keys(extra).slice(0, 20)) {
      const v = extra[k];
      parts.push([str(k), v === null ? 'null' : typeof v === 'number' && !isNum(v) ? DASH : str(v), 'kv']);
    }
    return parts;
  }

  function detailMeta(row) {
    row = obj(row);
    const m = [];
    if (row.category) m.push(str(row.category));
    if (isNum(row.points)) m.push(row.points + ' pts');
    if (isNum(row.solves)) m.push(row.solves + ' solves on HTB');
    return m.join(' · ');
  }

  function chipsNew(view) {
    const pos = {};
    arr(obj(view.queue).next).forEach(n => { if (n && CH_ID.test(str(n.id))) pos[n.id] = n.n; });
    return arr(obj(view.board).new).map(c => {
      c = obj(c);
      return { id: CH_ID.test(str(c.id)) ? c.id : null, name: str(c.name) || str(c.id), cat: str(c.category),
        order: isNum(own(pos, c.id)) ? '#' + own(pos, c.id) : '' };
    });
  }
  function chipsSolved(view) {
    return arr(obj(view.board).solved).map(c => {
      c = obj(c);
      return { id: CH_ID.test(str(c.id)) ? c.id : null, name: str(c.name) || str(c.id), when: hm(c.solved_at), lane: str(c.lane) };
    });
  }

  /** Why the board is greyed, or null. */
  function oldState(view) {
    if (view.stale) return { text: 'OLD DATA · page server read failed' + (isNum(view.stale_since) ? ' at ' + hm(view.stale_since) : '') + (view.stale_reason ? ' · ' + str(view.stale_reason) : ''), down: false };
    const ctl = obj(view.controller);
    if (view.event && ctl.alive === false) {
      return { text: isNum(ctl.heartbeat_at) ? 'CONTROLLER DOWN · data from ' + hms(ctl.heartbeat_at) : 'NO CONTROLLER STATE YET', down: true };
    }
    return null;
  }

  /** The schema problem to show instead of the page, or null. */
  function schemaProblem(view) {
    if (view.schema !== VIEW_SCHEMA) return 'the page server sent view schema ' + JSON.stringify(view.schema === undefined ? null : view.schema) + '; this page reads schema ' + VIEW_SCHEMA;
    const tile = arr(view.strip).find(t => t && t.key === 'schema_mismatch');
    return tile ? str(tile.reason) || 'unknown state.json schema' : null;
  }

  // ────────────────────────────────────────────── data sources
  /** fetch with a deadline; resolves to parsed JSON or rejects. */
  function getJSON(url, ms) {
    const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = setTimeout(() => { if (ctl) ctl.abort(); }, ms || 5000);
    return fetch(url, { cache: 'no-store', credentials: 'same-origin', signal: ctl ? ctl.signal : undefined })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(data => { if (!data || typeof data !== 'object') throw new Error('not an object'); return data; })
      .finally(() => clearTimeout(timer));
  }
  function liveSource() {
    return {
      kind: 'live',
      view: () => getJSON('/api/view'),
      challenge: id => (CH_ID.test(id) ? getJSON('/api/challenge/' + id) : Promise.reject(new Error('bad id'))),
      flag: id => (FLAG_ID.test(id) ? getJSON('/api/flag/' + id) : Promise.reject(new Error('bad id'))),
    };
  }

  const pure = { dur, clock, hhmm, hm, hms, secs, money, rowCells, tileCells, fitTiles, rowHeightRem, vendorCells,
    topCells, timelineLayout, runningCells, idleCells, stepCells, feedCells, flagCells, detailFacts, detailMeta,
    chipsNew, chipsSolved, oldState, schemaProblem, nextText };

  // ────────────────────────────────────────────── DOM
  function boot() {
    const $ = id => document.getElementById(id);
    const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
    const setT = (el, t) => { t = t == null ? '' : String(t); if (el.textContent !== t) el.textContent = t; };
    const setCls = (el, c) => { if (el.className !== c) el.className = c; };
    const setProp = (el, name, value) => { if (el['_' + name] !== value) { el['_' + name] = value; el.style.setProperty(name, value); } };
    const perfNow = () => performance.now() / 1000;
    const later = cb => (window.requestAnimationFrame ? window.requestAnimationFrame(cb) : setTimeout(cb, 16));
    const fall = (u, p) => Dither.fall(u, p);

    /** server_now + browser time since the answer arrived */
    const makeClock = () => {
      let base = null;
      return { set(s) { base = isNum(s) ? { s, l: perfNow() } : null; }, delta() { return base ? Math.max(0, perfNow() - base.l) : 0; },
        now() { return base ? base.s + Math.max(0, perfNow() - base.l) : null; } };
    };

    // ── settings (popover; stored in this browser) ──
    const SETTINGS_KEY = 'sapper-page-settings-1';
    const DEF = { scale: 1, motion: true, sound: false, strip: true };
    const settings = Object.assign({}, DEF);
    try {
      const saved = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}') || {};
      if (isNum(saved.scale) && saved.scale >= 0.8 && saved.scale <= 1.3) settings.scale = saved.scale;
      for (const k of ['motion', 'sound', 'strip']) if (typeof saved[k] === 'boolean') settings[k] = saved[k];
    } catch (e) { /* storage blocked: defaults */ }
    const reduced = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
    const motionOn = () => settings.motion && !(reduced && reduced.matches);

    const S = {
      source: null, view: null, vclock: makeClock(), detail: null, dclock: makeClock(), detailNote: '', open: null,
      openSeq: 0, lastGood: perfNow(), req: { view: 0, detail: 0, flag: 0 }, applied: { view: 0, detail: 0 },
      revealed: new Map(), copyMsg: new Map(), prevAlarms: null, eventSlug: undefined, feedSeen: null,
      rows: new Map(), tiles: new Map(), meters: new Map(), stepBoxes: {}, K: {}, order: '', down: false,
    };
    const W = {};

    function applySettings() {
      const root = document.documentElement;
      root.style.setProperty('--scale', String(settings.scale));
      root.classList.toggle('still', !motionOn());
      Dither.cfg.motion = motionOn();
      $('s-scale').value = String(settings.scale); setT($('s-scale-o'), settings.scale.toFixed(2));
      $('s-motion').checked = settings.motion; $('s-sound').checked = settings.sound; $('s-strip').checked = settings.strip;
      setT($('s-note'), reduced && reduced.matches ? 'This system asks for reduced motion, so motion stays off.' : '');
      try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings)); } catch (e) { /* ignore */ }
      later(() => { Dither.repaintAll(); render(); });
    }
    $('s-scale').addEventListener('input', e => { const v = parseFloat(e.target.value); if (isNum(v)) { settings.scale = Math.max(0.8, Math.min(1.3, v)); applySettings(); } });
    for (const k of ['motion', 'sound', 'strip']) {
      $('s-' + k).addEventListener('change', e => { settings[k] = !!e.target.checked; applySettings(); if (k === 'sound' && settings.sound) beep(); });
    }
    if (reduced && reduced.addEventListener) reduced.addEventListener('change', applySettings);
    const toggleSettings = show => { const p = $('settings'); p.hidden = show == null ? !p.hidden : !show; };
    $('b-set').addEventListener('click', e => { e.stopPropagation(); toggleSettings(); });
    document.addEventListener('click', e => { const p = $('settings'); if (!p.hidden && !p.contains(e.target) && e.target !== $('b-set')) p.hidden = true; });

    let audio = null;
    function beep() {
      if (!settings.sound) return;
      try {
        audio = audio || new (window.AudioContext || window.webkitAudioContext)();
        [[880, 0], [660, 0.16], [880, 0.32]].forEach(([f, at]) => {
          const o = audio.createOscillator(), g = audio.createGain(), t = audio.currentTime + at;
          o.type = 'square'; o.frequency.value = f;
          g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.07, t + 0.01); g.gain.exponentialRampToValueAtTime(0.0001, t + 0.14);
          o.connect(g).connect(audio.destination); o.start(t); o.stop(t + 0.15);
        });
      } catch (e) { /* no audio */ }
    }

    // ── dither: fixed parts of the page ──
    function setupFixed() {
      W.logo = Dither.mount($('logo'), { color: C.fg, fn: (u, v) => 1.08 - (u + v) / 1.65 });
      W.bar = Dither.mount($('solvebar'), { color: C.ok, fn: () => 0 });
      W.tl = Dither.mount($('timeline'), { color: C.blue, fn: () => 0, bloom: true });
      W.amb = Dither.mount($('ambient'), { color: C.ok, fn: () => 0, fps: 14 });
      W.nh = Dither.mount($('nh'), { color: C.neutral, fn: () => 0, bloom: true });
      W.act = Dither.mount($('n-act'), { color: C.blue, fn: () => 0, bloom: true });
      W.idle = Dither.mount($('idle-art'), { color: C.warn, fn: (u, v, x, y) => ((x + y) & 7) < 2 ? (v - 0.25) * 1.1 : 0 });
      W.dwh = Dither.mount($('dw-h'), { color: C.neutral, fn: () => 0, bloom: true });
    }

    /* The dither wash of a row: travelling pulse = alive, diagonal hatch = stuck, scanlines = blocked,
       bars = limit, fast pulse = flag in flight, needs-owner pulse = alarm. Text never sits on it. */
    function washFn(kind, alarm) {
      if (alarm) return (u, v, x, y, w, hh, t) => 1.3 * fall(u, 1.0) * (0.66 + 0.34 * Math.sin(t * 5 - u * 4));
      switch (kind) {
        case 'pulse': return (u, v, x, y, w, hh, t) => 1.05 * fall(u, 1.35) * (0.62 + 0.38 * Math.sin(t * 2.6 - u * 7));
        case 'fast': return (u, v, x, y, w, hh, t) => 1.15 * fall(u, 1.1) * (0.5 + 0.5 * Math.abs(Math.sin(t * 4 - u * 5)));
        case 'hatch': return (u, v, x, y) => ((x + y) & 3) < 2 ? 1.6 * fall(u, 1.0) : 0;
        case 'scan': return (u, v, x, y) => (y & 1) ? 1.7 * fall(u, 1.0) : 0;
        case 'bars': return (u, v, x) => (x & 1) ? 1.7 * fall(u, 1.0) : 0;
        case 'fade': return u => 0.5 * fall(u, 2);
        case 'solved': return u => 0.7 * fall(u, 1.7);
        default: return () => 0;
      }
    }
    const animatedWash = (kind, alarm) => alarm || kind === 'pulse' || kind === 'fast';

    /** Parts ([label, value, class] or plain strings) into a line of text and <b> values, joined by " · ". */
    function setParts(el, parts) {
      const key = JSON.stringify(parts);
      if (el._parts === key) return;
      el._parts = key;
      const nodes = [];
      parts.forEach((p, i) => {
        if (i) nodes.push(document.createTextNode(' · '));
        if (typeof p === 'string') { nodes.push(document.createTextNode(p)); return; }
        const pt = mk('span', 'pt');   // a line breaks between parts, never inside one
        if (p[2] === 'kv') pt.append(mk('span', 'kv', p[0] + ' '), mk('b', '', p[1]));
        else { if (p[0]) pt.append(document.createTextNode(p[0] + ' ')); pt.append(mk('b', p[2] || '', p[1])); }
        nodes.push(pt);
      });
      el.replaceChildren(...nodes);
    }

    // ── top bar ──
    function renderTop(v, delta, now) {
      const t = topCells(v, delta, now);
      setT($('ev'), t.ev); setT($('clock'), t.clock); $('clock').classList.toggle('none', t.noEvent);
      setT($('left'), t.left); setT($('wall'), t.wall);
      setT($('solved'), t.solved); setT($('total'), t.total);
      setT($('fl-pend'), t.pending); $('fl-pend').classList.toggle('c-cyan', t.pending > 0); setT($('fl-sub'), t.flagSub); $('fl-sub').title = t.flagTitle; setT($('fl-held'), t.held);
      setT($('vpn-v'), t.vpn[0]); setCls($('vpn-v'), t.vpn[1]); setT($('vpn-s'), t.vpnSub);
      setT($('ctl-v'), t.ctl[0]); setCls($('ctl-v'), t.ctl[1]); setT($('ctl-s'), t.ctlSub); $('ctl-s').classList.toggle('c-bad', t.ctlSubBad);
      const bk = t.solved + '/' + t.total + '/' + t.pending;
      if (S.K.bar !== bk) {
        S.K.bar = bk;
        const a = t.total ? t.solved / t.total : 0, b = t.total ? Math.min(1, (t.solved + t.pending) / t.total) : 0;
        W.bar.set({ fn: u => u < a ? 2 : u < b ? 0.5 : 0.1 });
      }
      renderVendors(arr(v.vendors), now);
    }

    function renderVendors(vendors, now) {
      const host = $('vendors'), seen = new Set();
      for (const raw of vendors) {
        const c = vendorCells(raw, now);
        if (!c.id || seen.has(c.id)) continue;
        seen.add(c.id);
        const shape = c.windows.map(w => w.label).join('|') + (c.balance ? '$' : '') + (c.note ? 'n' : '') + (c.na ? 'x' : '');
        let M = S.meters.get(c.id);
        if (!M || M.shape !== shape) {
          if (M) dropMeter(M);
          const el = mk('div', 'stat vend');
          const lbl = mk('div', 'lbl'), name = mk('span', '', c.id), src = mk('em', 'src'), vs = mk('div', 'vs');
          lbl.append(name, src); el.append(lbl, vs);
          const rows = c.windows.map(() => {
            const r = mk('div', 'mt'), l = mk('span'), bar = mk('div', 'mb'), p = mk('b');
            r.append(l, bar, p); el.append(r);
            return { r, l, p, h: Dither.mount(bar, { color: C.ok, fn: () => 0 }), k: null };
          });
          let moneyEl = null, moneySub = null, naEl = null, noteEl = null;
          if (c.balance) { moneyEl = mk('div', 'money'); moneySub = mk('div', 'sub'); el.append(moneyEl, moneySub); }
          if (c.na) { naEl = mk('div', 'na'); el.append(naEl); }
          if (c.note) { noteEl = mk('div', 'sub vnote'); el.append(noteEl); }
          host.append(el);
          M = { el, shape, src, vs, rows, moneyEl, moneySub, naEl, noteEl };
          S.meters.set(c.id, M);
        }
        setCls(M.el, 'stat vend ' + c.cls);
        M.el.title = c.title;
        setT(M.vs, c.status); M.vs.title = c.status;
        setT(M.src, c.tag ? c.tag.text : ''); setCls(M.src, 'src' + (c.tag ? ' ' + c.tag.cls : ''));
        c.windows.forEach((w, i) => {
          const R = M.rows[i];
          setT(R.l, w.label); setT(R.p, w.pct); setCls(R.p, w.level); R.r.title = w.title;
          const key = (isNum(w.left) ? Math.round(w.left * 200) : 'x') + w.level;
          if (R.k !== key) { R.k = key; const left = isNum(w.left) ? w.left : 0; R.h.set({ color: LEVEL_COLOR[w.level], fn: uu => uu < left - 0.05 ? 2 : uu < left ? 0.55 : 0.1 }); }
        });
        if (M.moneyEl) { setT(M.moneyEl, c.balance.text); setCls(M.moneyEl, 'money ' + c.balance.level); setT(M.moneySub, c.balance.sub); }
        if (M.naEl) setT(M.naEl, c.na);
        if (M.noteEl) setT(M.noteEl, c.note);
      }
      for (const [id, M] of S.meters) if (!seen.has(id)) { dropMeter(M); S.meters.delete(id); }
      const order = [...seen].map(id => S.meters.get(id).el);   // a rebuilt cell keeps its place (server order)
      if (order.some((el, i) => host.children[i] !== el)) host.replaceChildren(...order);
    }
    function dropMeter(M) { for (const R of M.rows) R.h.destroy(); M.el.remove(); }   // free the dither handles too

    // ── ambient bar ──
    function renderAmbient(v) {
      const a = obj(v.ambient);
      const mode = AMBIENT.has(a.mode) ? a.mode : 'idle';
      let color = C.hot;
      if (mode === 'attention') color = own(SYSTEM, a.key) || (own(DISPLAY, a.key) ? DISPLAY[a.key].color : C.hot);
      const key = S.down ? 'pagedown' : mode + ':' + color;
      if (S.K.amb === key) return;
      S.K.amb = key;
      if (S.down) W.amb.set({ color: C.bad, animate: false, fn: (u, v2, x, y) => ((x + y) & 3) < 2 ? 1.2 - v2 : 0 });
      else if (mode === 'calm') W.amb.set({ color: C.ok, animate: false, fn: (u, v2) => 0.5 - v2 * 0.55 });
      else if (mode === 'idle') W.amb.set({ color: C.warn, animate: false, fn: (u, v2, x, y) => ((x + y) & 3) < 2 ? 1.2 - v2 : 0 });
      else W.amb.set({ color: mode === 'down' ? C.bad : color, animate: true, fn: (u, v2, x, y, w, hh, t) => (1.3 - v2) * (0.5 + 0.5 * Math.sin(t * 4 - u * 16)) });
    }

    // ── timeline ──
    function renderTimeline(v, now) {
      const L = timelineLayout(v.timeline, v.event, now);
      const tk = L.vals.join(',') + '|' + L.max;
      if (S.K.tl !== tk) { S.K.tl = tk; W.tl.set({ fn: Dither.area(L.vals, L.max) }); }
      const nowEl = $('tl-now');
      nowEl.hidden = L.nowPct == null;
      if (L.nowPct != null) setProp(nowEl, 'left', L.nowPct.toFixed(3) + '%');
      const hatch = $('tl-hatch');
      hatch.hidden = !(L.hatchPct > 0);
      if (L.hatchPct > 0) {
        setProp(hatch, 'width', L.hatchPct.toFixed(3) + '%');
        const label = $('tl-hatch-t');
        setT(label, L.hatchText);
        label.hidden = false;   // measure, then keep it only when it fits inside the hatched part
        const remPx = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
        label.hidden = !(hatch.clientWidth >= (label.offsetWidth || 0) + 0.5 * remPx);
      }
      L.labels.forEach((text, i) => setT($('tl-h' + i), text));
      const mk2 = JSON.stringify(L.marks);
      if (S.K.marks !== mk2) {
        S.K.marks = mk2;
        $('tl-marks').replaceChildren(...L.marks.map(m => {
          const i = mk('i'); i.style.setProperty('left', m.pct.toFixed(3) + '%'); i.title = m.title;
          if (m.challenge) i.dataset.c = m.challenge;
          return i;
        }));
      }
    }

    // ── NEEDS YOU strip ──
    function tileEl(alarm) {
      const el = mk('div', alarm ? 'tile' : 'tile note');
      const th = mk('div', 'th'), tn = mk('div', 'tn'), name = mk('span'), cat = mk('small'), ts = mk('div', 'ts'), tw = mk('div', 'tw');
      const tc = mk('div', 'tc'), c1 = mk('span', 'chip'), c2 = mk('span', 'chip');
      tn.append(name, cat); tc.append(c1, c2); th.append(tn, tc); el.append(th, ts, tw);
      const T = { el, name, cat, ts, tw, c1, c2, color: null, challenge: null, wash: null };
      el.addEventListener('click', () => { if (T.challenge) openDrawer(T.challenge); });
      if (alarm) T.wash = Dither.mount(el, { color: C.hot, fn: () => 0, animate: true, fps: 14, cell: 1.5 });
      return T;
    }
    function renderStrip(v, delta) {
      const strip = settings.strip ? arr(v.strip).filter(t => t && typeof t === 'object') : [];
      const needs = $('needs');
      const was = needs.hidden;
      needs.hidden = !strip.length;
      if (was !== needs.hidden) later(() => { Dither.repaintAll(); render(); });
      const alarms = isNum(v.alarm_count) ? v.alarm_count : strip.filter(t => t.kind === 'alarm').length;
      setT($('needs-n'), alarms);
      $('needs-l').hidden = !alarms;           // the count block counts alarms only; notes alone show no block
      if (!strip.length) { for (const T of S.tiles.values()) { if (T.wash) T.wash.destroy(); T.el.remove(); } S.tiles.clear(); return; }
      const rowsById = {};
      for (const r of arr(obj(v.board).rows)) if (r && CH_ID.test(str(r.id))) rowsById[r.id] = r;
      for (const c of arr(obj(v.board).new).concat(arr(obj(v.board).solved))) if (c && CH_ID.test(str(c.id)) && !own(rowsById, c.id)) rowsById[c.id] = c;
      const host = $('tiles');
      const remPx = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
      const fit = fitTiles(strip.length, host.clientWidth ? host.clientWidth / remPx : null);
      const cells = [], seen = new Set();
      for (const t of strip.slice(0, fit.show)) { const c = tileCells(t, rowsById, delta); if (!seen.has(c.key)) { seen.add(c.key); cells.push(c); } }
      const hidden = strip.slice(fit.show).map(t => tileCells(t, rowsById, delta));
      for (const [k, T] of S.tiles) if (!seen.has(k) && k !== 'more') { if (T.wash) T.wash.destroy(); T.el.remove(); S.tiles.delete(k); }
      for (const c of cells) {
        let T = S.tiles.get(c.key);
        if (!T) { T = tileEl(c.alarm); S.tiles.set(c.key, T); }
        T.challenge = c.challenge;
        T.el.style.cursor = c.challenge ? 'pointer' : 'default';
        if (T.color !== c.color) {
          T.color = c.color; T.el.style.setProperty('--c', c.color);
          if (T.wash) T.wash.set({ color: c.color, fn: (u, v2, x, y, w, hh, t) => u < 0.85 ? 2 : 1.04 - (u - 0.85) * 4.5 + 0.16 * Math.sin(t * 4 + v2 * 5 - u * 9) });
        }
        setT(T.name, c.name); setT(T.cat, c.category); setT(T.ts, c.big); setT(T.tw, c.reason); T.tw.title = c.reason;
        setT(T.c1, c.c1); setT(T.c2, c.c2);
      }
      let more = S.tiles.get('more');
      if (fit.more > 0) {
        if (!more) {
          more = { el: mk('div', 'tile more'), ts: mk('div', 'ts'), first: null };
          const box = mk('div'); box.append(more.ts); more.el.append(box);
          more.el.addEventListener('click', () => { if (more.first) openDrawer(more.first); });
          S.tiles.set('more', more);
        }
        setT(more.ts, '+' + fit.more + ' more');
        more.el.title = hidden.map(c => (c.system ? c.big : c.name + ' ' + c.big) + (c.reason ? ': ' + c.reason : '')).join('\n');
        const firstCh = hidden.find(c => c.challenge);
        more.first = firstCh ? firstCh.challenge : null;
      } else if (more) { more.el.remove(); S.tiles.delete('more'); more = null; }
      const order = cells.map(c => c.key).concat(more ? ['more'] : []);
      const ok = order.join('\n');
      if (S.K.tileOrder !== ok || host.children.length !== order.length) {
        S.K.tileOrder = ok;
        host.replaceChildren(...order.map(k => S.tiles.get(k).el));
        later(Dither.repaintAll);
      }
      for (const c of cells) fitTitle(S.tiles.get(c.key).ts);   // after attaching: a detached tile has no width
    }

    /** Step a tile title's size down until it fits its width (no ellipsis with 4 tiles on a laptop). */
    function fitTitle(el) {
      const key = el.textContent + '|' + el.clientWidth;
      if (el._fit === key) return;
      el._fit = key;
      for (const size of ['', ' s1', ' s2', ' s3']) {
        el.className = 'ts' + size;
        if (!(el.scrollWidth > el.clientWidth + 1)) break;
      }
    }

    function checkSound(v) {
      const keys = new Set(arr(v.strip).filter(t => t && t.kind === 'alarm').map(t => str(t.key)));
      if (S.prevAlarms) { for (const k of keys) if (!S.prevAlarms.has(k)) { beep(); break; } }
      S.prevAlarms = keys;
    }

    // ── board ──
    function rowFor(c) {
      let R = S.rows.get(c.id);
      if (R) return R;
      const row = mk('div', 'row in');
      const g = mk('span', 'g'); g.append(mk('i', 'edge'));
      const n = mk('span', 'n'), nb = mk('b'), ni = mk('i'); n.append(nb, ni);
      const s = mk('span', 's'), st = mk('span', 't'); s.append(st);
      const m = mk('span', 'm'), r = mk('span', 'r num'), q = mk('span', 'q num'), y = mk('span', 'y num');
      const note = mk('span', 'note'), nt = mk('span', 't'), ls = mk('span', 'ls'); note.append(nt, ls);
      row.append(g, n, s, m, r, q, y, note);
      row.addEventListener('click', () => openDrawer(R.id));
      R = { id: c.id, row, f: { n: nb, c: ni, s: st, m, r, q, y, note: nt, ls }, sig: null, key: null, wash: Dither.mount(g, { color: C.neutral, fn: () => 0, bloom: true }) };
      S.rows.set(c.id, R);
      return R;
    }
    function burst(row, color) {
      if (!motionOn()) return;
      const b = mk('div', 'burst'); row.prepend(b);
      const t0 = performance.now() / 1000;
      const hd = Dither.mount(b, { color, animate: true, fps: 30, bloom: true, fn: (u, v, x, y, w, hh, t) => 1.25 - Math.abs(u - (t - t0) / 1.1 * 1.2) * 5 });
      setTimeout(() => { hd.destroy(); b.remove(); }, 1300);
    }
    function updateRow(R, c) {
      const sig = c.key + '|' + c.att + '|' + c.note + '|' + c.color;
      if (R.sig !== sig) {
        setCls(R.row, 'row' + (c.att ? ' att' : c.note ? ' nt' : '') + (R.sig ? '' : ' in'));
        R.row.style.setProperty('--c', c.color);
        R.wash.set({ color: c.color, fn: washFn(c.wash, c.att), animate: animatedWash(c.wash, c.att) });
        if (R.key && R.key !== 'solved' && c.key === 'solved') burst(R.row, c.color);
        R.sig = sig; R.key = c.key;
      }
      const f = R.f;
      setT(f.n, c.name); setT(f.c, c.category); setT(f.s, c.state); setT(f.m, c.lane); f.m.title = c.laneFull;
      setT(f.r, c.run); setT(f.q, c.quiet); f.q.classList.toggle('hot', c.quietHot); setT(f.y, c.tries);
      setT(f.note, c.line2); f.note.title = c.line2; setT(f.ls, c.last); f.ls.title = c.last;
    }
    function renderBoard(v, delta) {
      const list = arr(obj(v.board).rows).map(r => rowCells(r, delta)).filter(c => CH_ID.test(c.id));
      const ids = new Set();
      const play = list.filter(c => (ids.has(c.id) ? false : (ids.add(c.id), true)));
      for (const [id, R] of S.rows) if (!ids.has(id)) { R.wash.destroy(); R.row.remove(); S.rows.delete(id); }
      for (const c of play) updateRow(rowFor(c), c);
      const order = play.map(c => c.id).join('|');
      if (order !== S.order) {
        const host = $('rows'), first = new Map();
        for (const [id, R] of S.rows) if (R.row.isConnected) first.set(id, R.row.getBoundingClientRect().top);
        host.replaceChildren(...play.map(c => S.rows.get(c.id).row));
        S.order = order;
        if (motionOn()) {
          for (const [id, R] of S.rows) {
            const a = first.get(id);
            if (a == null) continue;
            const dy = a - R.row.getBoundingClientRect().top;
            if (!dy) continue;
            R.row.style.transition = 'none'; R.row.style.transform = 'translateY(' + dy + 'px)'; R.row.style.zIndex = '3';
            later(() => later(() => {
              R.row.style.transition = 'transform .55s cubic-bezier(.2,.8,.2,1)'; R.row.style.transform = '';
              setTimeout(() => { R.row.style.zIndex = ''; R.row.style.transition = ''; }, 600);
            }));
          }
        }
        later(Dither.repaintAll);
      }
      renderChips($('g-new'), $('g-new-n'), $('g-new-c'), chipsNew(v), c => {
        const el = mk('span', 'cc', c.name); el.append(mk('i', '', c.cat)); if (c.order) el.append(mk('em', '', c.order)); return el;
      }, 'new');
      renderChips($('g-solved'), $('g-solved-n'), $('g-solved-c'), chipsSolved(v), c => {
        const el = mk('span', 'cc', c.name); el.append(mk('i', '', c.when)); el.title = c.lane; return el;
      }, 'solved');
      layoutBoard(play.length);
    }
    function renderChips(group, countEl, host, chips, build, slot) {
      group.hidden = !chips.length;
      setT(countEl, chips.length);
      const key = JSON.stringify(chips);
      if (S.K['chips-' + slot] === key) return;
      S.K['chips-' + slot] = key;
      host.replaceChildren(...chips.map(c => { const el = build(c); if (c.id) el.dataset.c = c.id; return el; }));
    }
    /** Row height from the rows in play and the space left after the chip groups, so the board never scrolls. */
    function layoutBoard(n) {
      const scroll = $('bscroll'), rows = $('rows');
      const remPx = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
      let used = 0;
      for (const id of ['g-new', 'g-solved']) { const g = $(id); if (!g.hidden) used += g.offsetHeight || 0; }
      const avail = scroll.clientHeight ? (scroll.clientHeight - used) / remPx - 0.15 : null;
      const h = rowHeightRem(n, avail);
      setProp(rows, '--rowh', h + 'rem');
      rows.classList.toggle('tight', h < 3.3);
    }
    $('bscroll').addEventListener('click', e => { const cc = e.target.closest('.cc'); if (cc && cc.dataset.c) openDrawer(cc.dataset.c); });
    $('tl-marks').addEventListener('click', e => { const i = e.target.closest('i'); if (i && i.dataset.c) openDrawer(i.dataset.c); });

    // ── steps list (NOW RUNNING and the full-screen view), keyed by step id ──
    function stepEl() {
      const root = mk('div', 'step'), time = mk('time'), tool = mk('b'), code = mk('code'), d = mk('i');
      root.append(time, tool, code, d);
      return { root, time, tool, code, d };
    }
    function renderSteps(box, slot, owner, steps, emptyText, max) {
      const st = S.stepBoxes[slot] || (S.stepBoxes[slot] = { owner: undefined, els: new Map(), order: '', stick: true });
      if (st.owner !== owner) { st.owner = owner; st.els.clear(); st.order = ''; st.stick = true; box.replaceChildren(); }
      const cells = arr(steps).slice(-max).map(stepCells);
      const seen = new Set(), order = [];
      for (const c of cells) {
        if (seen.has(c.id)) continue;
        seen.add(c.id); order.push(c.id);
        let el = st.els.get(c.id);
        if (!el) { el = stepEl(); st.els.set(c.id, el); }
        setCls(el.root, 'step ' + c.cls);
        setT(el.time, c.time); el.time.classList.toggle('inf', c.inferred);
        el.time.title = c.inferred ? 'time when the page server first saw it' : '';
        setT(el.tool, c.tool); setT(el.code, c.text); el.code.title = c.text; setT(el.d, c.dur);
      }
      for (const [id, el] of st.els) if (!seen.has(id)) { el.root.remove(); st.els.delete(id); }
      const ok = order.join('\n') + '|' + (order.length ? '' : emptyText);
      if (ok !== st.order) {
        st.order = ok;
        box.replaceChildren(...(order.length ? order.map(id => st.els.get(id).root) : [mk('div', 'empty', emptyText)]));
      }
      if (st.stick) box.scrollTop = box.scrollHeight;
    }
    for (const [id, slot] of [['n-steps', 'now'], ['w-steps', 'dw']]) {
      $(id).addEventListener('scroll', e => {
        const b = e.currentTarget, st = S.stepBoxes[slot];
        if (st) st.stick = b.scrollHeight - b.scrollTop - b.clientHeight < 48;
      });
    }

    // ── right side: NOW RUNNING or the idle panel ──
    function renderNow(v, delta, now) {
      const running = v.running && typeof v.running === 'object' ? v.running : null;
      $('nh').hidden = !running; $('n-body').hidden = !running; $('n-idle').hidden = !!running;
      if (!running) {
        const c = idleCells(v.idle_panel, v.queue, v, now);
        setT($('idle-q'), c.q); setT($('idle-t'), c.t); setT($('idle-x'), c.x);
        const n = $('idle-n');
        setParts(n, c.next ? [['next:', c.next]] : []);
        if (S.K.nidle !== 1) { S.K.nidle = 1; S.K.nh = null; S.K.act = null; }
        const artH = $('idle-art').clientHeight;
        if (S.K.idleArt !== artH) { S.K.idleArt = artH; later(() => W.idle.paint()); }
        S.nowId = null;
        return;
      }
      S.K.nidle = 0;
      const c = runningCells(running, v.queue, delta);
      S.nowId = c.id;
      $('now').style.setProperty('--c', c.color);
      if (S.K.nh !== c.id + c.color) {
        S.K.nh = c.id + c.color;
        later(() => W.nh.set({ color: c.color, animate: true, fn: (u, v2, x, y, w, hh, t) => u < 0.78 ? 0 : 1.15 * Math.pow((u - 0.78) / 0.22, 1.3) * (0.68 + 0.32 * Math.sin(t * 2.6 + u * 14)) }));
      }
      setT($('n-name'), c.name); $('n-name').title = c.name; setT($('n-state'), c.state);
      setParts($('n-facts'), c.facts); setParts($('n-box'), c.box);
      setParts($('n-next'), c.next ? [['next:', c.next]] : []);
      const counts = arr(obj(running.activity).counts).map(x => (isNum(x) && x > 0 ? x : 0));
      const ak = c.color + counts.join(',');
      if (S.K.act !== ak) { S.K.act = ak; later(() => W.act.set({ color: c.color, fn: Dither.area(counts, Math.max(6, ...counts)) })); }
      setT($('n-scope'), c.scope); setT($('n-stepn'), c.stepCount);
      renderSteps($('n-steps'), 'now', c.id + ':' + str(obj(running.row).attempt_id), running.steps, c.unavailable || 'No steps yet.', 150);
    }
    $('now').addEventListener('click', () => { if (S.nowId) openDrawer(S.nowId); });

    // ── feed ──
    function renderFeed(v) {
      const cells = arr(v.feed).map(feedCells);
      setT($('feedn'), (isNum(v.feed_total) ? v.feed_total : cells.length) + ' events');
      const key = JSON.stringify(cells);   // the content, not only the keys: a remasked line must be redrawn
      if (S.K.feed === key) return;
      S.K.feed = key;
      const top = cells.reduce((m, c) => (c.seq != null && c.seq > m ? c.seq : m), -1);
      const seen = S.feedSeen == null ? top : S.feedSeen;
      S.feedSeen = Math.max(seen, top);
      const nodes = cells.map(c => {
        const el = mk('div', 'fi ' + c.cls + (c.seq != null && c.seq > seen ? ' new' : ''));
        el.title = c.text + (c.lane ? ' (' + c.lane + ')' : '');
        if (c.challenge) el.dataset.c = c.challenge;
        const span = mk('span');
        if (c.challenge) span.append(mk('b', '', c.challenge));
        span.append(document.createTextNode(c.text));
        el.append(mk('time', '', c.time), mk('i'), span);
        return el;
      });
      $('feed').replaceChildren(...(nodes.length ? nodes : [mk('div', 'empty', 'No events yet.')]));
    }
    $('feed').addEventListener('click', e => { const fi = e.target.closest('.fi'); if (fi && fi.dataset.c) openDrawer(fi.dataset.c); });

    // ── the full-screen view of one challenge ──
    function findRow(v, id) {
      const b = obj(v && v.board);
      return arr(b.rows).find(r => r && r.id === id) || arr(b.new).find(r => r && r.id === id) || arr(b.solved).find(r => r && r.id === id) || null;
    }
    function renderDrawer() {
      const id = S.open;
      $('drawer').hidden = !id;
      if (!id) return;
      const d = S.detail && S.detail.id === id ? S.detail : null;
      const delta = d ? S.dclock.delta() : S.vclock.delta();
      const row = obj(d ? d.row : findRow(S.view, id)) ;
      const c = rowCells(Object.assign({ id }, row), delta);
      // old data (controller down, or a failed read on the page server): greyed, marked, never shown as live
      const old = oldState(obj(S.view)) || (d && d.stale ? oldState(d) : null);
      const live = !!(d && d.attempt_running) && !old;
      $('dw').classList.toggle('old', !!old);
      $('dw').style.setProperty('--c', c.color);
      const hk = id + c.color + live;
      if (S.K.dwh !== hk) {
        S.K.dwh = hk;
        later(() => W.dwh.set({ color: c.color, animate: live, fn: (u, v2, x, y, w, hh, t) => u < 0.72 ? 0 : 0.95 * Math.pow((u - 0.72) / 0.28, 1.5) * (live ? 0.68 + 0.32 * Math.sin(t * 2.6 + u * 14) : 0.8) }));
      }
      setT($('w-name'), c.name); $('w-name').title = c.name; setT($('w-meta'), detailMeta(row)); setT($('w-state'), c.state);
      const load = $('w-load');
      setT(load, old ? old.text : d ? '' : S.detailNote || 'loading…');
      setCls(load, old ? 'oldplate' + (old.down ? ' down' : '') : 'sub');
      load.title = old ? old.text : '';
      const facts = detailFacts(row, delta);
      setParts($('w-facts'), facts.length ? facts : ['not started']);
      if (!d) {
        renderSteps($('w-steps'), 'dw', id + ':none', [], S.detailNote || 'loading…', 300);
        setT($('w-stepn'), ''); setT($('w-notes'), ''); setT($('w-notesn'), '');
        renderFlags(id, []); renderAlerts(id, []);
        return;
      }
      setT($('w-scope'), str(d.steps_scope) || 'Live steps');
      const n = isNum(d.steps_total) ? d.steps_total : arr(d.steps).length;
      setT($('w-stepn'), n ? n + ' steps' + (d.steps_partial ? ' (partial)' : '') + (live ? ' · live' : '') : '');
      renderSteps($('w-steps'), 'dw', id + ':' + str(d.attempt_id), d.steps, str(d.steps_unavailable) || 'No steps yet.', 300);
      const notes = $('w-notes');
      let text, none = false;
      if (typeof d.notes_md === 'string') text = d.notes_md;
      else { none = true; text = d.notes_error ? 'NOTES.md not shown: ' + str(d.notes_error) : '(no NOTES.md yet)'; }
      setT(notes, text); notes.classList.toggle('none', none);
      setT($('w-notesn'), d.notes_partial ? 'cut at 64 KB' : '');
      renderFlags(id, arr(d.flags));
      renderAlerts(id, arr(d.alerts));
    }
    function renderFlags(id, flags) {
      const cells = flags.map(flagCells);
      const sent = cells.filter(c => ['correct', 'incorrect', 'unknown'].includes(c.status)).length;
      const wrong = cells.filter(c => c.status === 'incorrect').length;
      setT($('w-flagn'), cells.length ? cells.length + ' · sent to HTB: ' + sent + (wrong ? ' · ' + wrong + ' wrong' : '') : '');
      const key = id + JSON.stringify(cells) + JSON.stringify([...S.revealed.keys()]) + JSON.stringify([...S.copyMsg.entries()].map(([k, m]) => [k, m.text]));
      if (S.K.flags === key) return;
      S.K.flags = key;
      const nodes = cells.map(c => {
        const el = mk('div', 'flag ' + c.tone);
        const shown = c.id ? S.revealed.get(c.id) : null;
        const fm = mk('span', 'fm' + (shown ? ' shown' : ''), shown ? shown.value : 'HTB{' + c.masked + '}');
        const fb = mk('span', 'fb');
        const msg = c.id ? S.copyMsg.get(c.id) : null;
        if (msg) fb.append(mk('span', msg.cls, msg.text));
        if (c.id) {
          const rv = mk('button', '', shown ? 'HIDE' : 'REVEAL'); rv.type = 'button'; rv.dataset.f = c.id; rv.dataset.a = 'reveal';
          const cp = mk('button', '', 'COPY'); cp.type = 'button'; cp.dataset.f = c.id; cp.dataset.a = 'copy';
          fb.append(rv, cp);
        }
        el.append(mk('b', '', c.label), mk('time', '', c.time), mk('span', 'verdict', c.word), fm, fb, mk('span', 'fx', c.extra));
        return el;
      });
      $('w-flags').replaceChildren(...(nodes.length ? nodes : [mk('div', 'empty', 'No flags yet.')]));
    }
    function renderAlerts(id, alerts) {
      const cells = alerts.map(feedCells);
      setT($('w-alertn'), cells.length ? String(cells.length) : '');
      const key = id + JSON.stringify(cells);
      if (S.K.alerts === key) return;
      S.K.alerts = key;
      const nodes = cells.map(c => { const el = mk('div', 'ev ' + c.cls); el.append(mk('time', '', c.time), mk('i'), mk('span', '', c.text)); return el; });
      $('w-events').replaceChildren(...(nodes.length ? nodes : [mk('div', 'empty', 'None.')]));
    }
    function clearRevealed() {
      for (const r of S.revealed.values()) clearTimeout(r.timer);
      S.revealed.clear();
      for (const m of S.copyMsg.values()) clearTimeout(m.timer);
      S.copyMsg.clear();
      S.K.flags = null;
    }
    function openDrawer(id) {
      if (!CH_ID.test(str(id))) return;
      if (S.open !== id) { clearRevealed(); S.detail = null; S.detailNote = ''; S.K.dwh = null; S.K.alerts = null; }
      S.open = id; S.openSeq++;
      $('settings').hidden = true;
      renderDrawer();
      pollDetail();
      later(Dither.repaintAll);
    }
    function closeDrawer() {
      if (!S.open) return;
      S.open = null; S.openSeq++; S.detail = null; clearRevealed();
      $('w-flags').replaceChildren();   // no revealed value stays in the hidden drawer
      S.K.alerts = null;
      renderDrawer();
    }
    $('w-x').addEventListener('click', closeDrawer);
    $('drawer').addEventListener('click', e => { if (e.target === $('drawer')) closeDrawer(); });
    $('w-flags').addEventListener('click', e => {
      const b = e.target.closest('button');
      if (!b || !FLAG_ID.test(str(b.dataset.f))) return;
      const id = b.dataset.f;
      if (b.dataset.a === 'reveal') {
        if (S.revealed.has(id)) { clearTimeout(S.revealed.get(id).timer); S.revealed.delete(id); renderDrawer(); return; }
        fetchFlag(id).then(value => {
          const timer = setTimeout(() => { S.revealed.delete(id); renderDrawer(); }, 8000);
          S.revealed.set(id, { value, timer });
          renderDrawer();
        }, () => copyNote(id, 'NOT AVAILABLE', 'c-bad'));
      } else if (b.dataset.a === 'copy') {
        const have = S.revealed.get(id);
        (have ? Promise.resolve(have.value) : fetchFlag(id))
          .then(value => {
            if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error('no clipboard');
            return navigator.clipboard.writeText(value);
          })
          .then(() => copyNote(id, 'COPIED', 'c-ok'), () => copyNote(id, 'COPY FAILED', 'c-bad'));
      }
    });
    /** The flag's value, only for the drawer that asked; a later request or a closed drawer drops the answer. */
    function fetchFlag(id) {
      const n = ++S.req.flag, seq = S.openSeq;
      return S.source.flag(id).then(r => {
        if (n !== S.req.flag || seq !== S.openSeq || !S.open) throw new Error('dropped');
        if (!r || typeof r.value !== 'string') throw new Error('no value');
        return r.value;
      });
    }
    function copyNote(id, text, cls) {
      const old = S.copyMsg.get(id);
      if (old) clearTimeout(old.timer);
      const timer = setTimeout(() => { S.copyMsg.delete(id); renderDrawer(); }, 3000);
      S.copyMsg.set(id, { text, cls, timer });
      renderDrawer();
    }

    // ── keys ──
    window.addEventListener('keydown', e => {
      if (e.key !== 'Escape') return;
      if (!$('settings').hidden) $('settings').hidden = true;
      else closeDrawer();
    });

    // ── tabs: only the board for now; a later tab adds its container and render function here ──
    const TABS = { home: renderHome };
    let tab = 'home';
    function renderHome(v, delta, now) {
      renderBoard(v, delta);
      renderNow(v, delta, now);
      renderFeed(v);
      const old = oldState(v);
      $('tab-home').classList.toggle('old', !!old);
      $('oldtag').hidden = !old;
      if (old) { setT($('oldtag'), old.text); $('oldtag').classList.toggle('down', old.down); }
    }

    // ── the whole page ──
    function render() {
      const v = S.view;
      if (!v) return;
      const problem = schemaProblem(v);
      $('schema').hidden = !problem;
      if (problem) { setT($('schema-t'), problem); document.title = 'SCHEMA MISMATCH · SAPPER'; return; }
      const delta = S.vclock.delta(), now = S.vclock.now();
      renderTop(v, delta, now);
      renderAmbient(v);
      renderTimeline(v, now);
      renderStrip(v, delta);
      TABS[tab](v, delta, now);
      renderDrawer();
      const counts = obj(v.counts);
      const alarms = isNum(v.alarm_count) ? v.alarm_count : 0;
      document.title = S.down ? 'NOT ANSWERING · SAPPER' : alarms ? '(' + alarms + ') NEEDS YOU · SAPPER'
        : 'SAPPER ' + (isNum(counts.solved) ? counts.solved : 0) + '/' + (isNum(counts.total) ? counts.total : 0);
    }

    function applyView(v, n) {
      if (n <= S.applied.view) return;          // an older answer arriving late
      S.applied.view = n;
      S.lastGood = perfNow();
      if (v.loading) return;                     // the server's first cycle has not finished
      const slug = v.event && typeof v.event === 'object' ? str(v.event.slug) : null;
      if (S.eventSlug !== undefined && slug !== S.eventSlug) { clearRevealed(); closeDrawer(); }
      S.eventSlug = slug;
      S.view = v;
      S.vclock.set(v.server_now);
      if (!schemaProblem(v)) checkSound(v);
      render();
    }
    function pollView() {
      const n = ++S.req.view;
      return S.source.view().then(v => applyView(v, n), () => { /* the watchdog shows a silent server */ });
    }
    function pollDetail() {
      const id = S.open;
      if (!id) return;
      const n = ++S.req.detail;
      S.source.challenge(id).then(d => {
        if (n <= S.applied.detail || S.open !== id) return;
        S.applied.detail = n;
        if (d.loading) { if (!S.detail) S.detailNote = 'loading…'; }
        else if (d.id === id) { S.detail = d; S.detailNote = ''; S.dclock.set(d.server_now); }
        renderDrawer();
      }, () => {
        if (S.open !== id || n <= S.applied.detail) return;
        S.applied.detail = n;
        if (!S.detail) { S.detailNote = 'not available'; renderDrawer(); }
      });
    }
    function watchdog() {
      const silent = perfNow() - S.lastGood;
      const down = silent > 6;
      if (down !== S.down) { S.down = down; document.body.classList.toggle('pagedown', down); $('pagedown').hidden = !down; S.K.amb = null; }
      if (down) setT($('pagedown-t'), 'no good answer for ' + dur(silent) + (S.view ? '; the page shows the last data it had' : ''));
    }

    function loadDemo(kind) {
      return new Promise((resolve, reject) => {
        const go = () => (typeof SapperDemo !== 'undefined' ? resolve(SapperDemo.create(kind)) : reject(new Error('no demo')));
        if (typeof SapperDemo !== 'undefined') return go();
        const s = document.createElement('script');
        s.src = '/static/demo.js';
        s.addEventListener('load', go);
        s.addEventListener('error', () => reject(new Error('demo.js did not load')));
        document.body.append(s);
      });
    }
    function start(source, kind) {
      S.source = source;
      $('demo-tag').hidden = !kind;
      if (kind) setT($('demo-tag'), kind === 'normal' ? 'DEMO' : kind === 'hostile' ? 'DEMO · HOSTILE DATA' : 'DEMO · ' + kind.toUpperCase());
      pollView();
      setInterval(() => { pollView(); pollDetail(); }, 2000);
      setInterval(() => { watchdog(); render(); }, 1000);
    }

    setupFixed();
    applySettings();
    const params = new URLSearchParams(window.location.search);
    const asked = params.get('demo');
    const SCENES = ['hostile', 'rows10', 'mix8', 'mix5', 'tiles1', 'tiles2', 'tiles4'];   // still scenes in demo.js (layout checks)
    const kind = SCENES.includes(asked) ? asked : asked === '1' ? 'normal' : null;
    const begin = () => {
      if (kind) { loadDemo(kind).then(src => start(src, kind), () => start(liveSource(), null)); return; }
      const live = liveSource();
      const n = ++S.req.view;
      live.view().then(v => {
        if (v && v.demo === true) return loadDemo('normal').then(src => start(src, 'normal'));
        S.source = live; applyView(v, n); start(live, null);
      }, () => start(live, null));
    };
    (document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve()).then(begin, begin);
    return { render, state: S, settings };
  }

  return Object.assign({ boot, liveSource, VIEW_SCHEMA }, pure);
})();
if (typeof module !== 'undefined' && module.exports) module.exports = SapperPage;
else if (typeof document !== 'undefined') SapperPage.boot();
