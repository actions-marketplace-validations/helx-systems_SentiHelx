// Uses tools/report-viewer.html the way a person does: loads the real page into a small DOM, chooses or drops a file and
// looks at what is visible. Run by tests/viewer.rs: node viewer_page.mjs <report-viewer.html> <fixtures> <case>.
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';

const [html, fixtures, wanted] = process.argv.slice(2);
const source = fs.readFileSync(html, 'utf8').replace(/\r\n/g, '\n');
const script = source.match(/<script>([\s\S]*?)<\/script>/)[1];

const fails = [];
let checks = 0;
const check = (name, ok, seen) => { checks++; if (!ok) fails.push(name + ': ' + JSON.stringify(seen)); };
const has = (name, text, part) => check(name, text.includes(part), text);
const lacks = (name, text, part) => check(name, !text.includes(part), text);

// ---------- a DOM with what the page uses ----------

class Node {
  constructor(tag, text = '') { this.tag = tag; this.data = text; this.children = []; this.attrs = {}; this.on = {}; this.parent = null; this.value = 'chosen'; }
  append(...kids) { for (const k of kids) { const n = k instanceof Node ? k : new Node('#text', String(k)); n.parent = this; this.children.push(n); } }
  replaceChildren(...kids) { this.children = []; this.append(...kids); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(type, fn) { (this.on[type] ||= []).push(fn); }
  fire(type, ev = {}) { ev.prevented = false; ev.preventDefault = () => { ev.prevented = true; }; for (const fn of this.on[type] || []) fn(ev); return ev; }
  focus() { this.page.focused = this; }
  scrollIntoView() { this.page.scrolled = this; }
  get hidden() { return 'hidden' in this.attrs; }
  set hidden(v) { if (v) this.attrs.hidden = ''; else delete this.attrs.hidden; }
  get className() { return this.attrs.class || ''; }
  set className(v) { this.attrs.class = v; }
  get id() { return this.attrs.id || ''; }
  set id(v) { this.attrs.id = v; }
  get textContent() { return this.tag === '#text' ? this.data : this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.replaceChildren(String(v)); }
  set innerHTML(v) { this.page.markup.push(v); }
  all(test) { return [...(test(this) ? [this] : []), ...this.children.flatMap((c) => c.all(test))]; }
  querySelectorAll(selector) {
    const [, tag, type, cls] = selector.match(/^(?:(\w+)\[type=(\w+)\]|\.([\w-]+))$/);
    return this.all((n) => (cls ? n.className.split(' ').includes(cls) : n.tag === tag && (n.type || n.attrs.type) === type));
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  // Words on screen: nothing under `hidden`, one space between nodes.
  get seen() { return this.hidden ? '' : this.tag === '#text' ? this.data : this.children.map((c) => c.seen).filter(Boolean).join(' ').replace(/\s+/g, ' ').trim(); }
}

function parse(markup) {
  const root = new Node('body');
  let at = root;
  for (const [token, tag, attrs] of markup.matchAll(/<!--[\s\S]*?-->|<(\/?[a-z][a-z0-9]*)((?:\s+[\w-]+(?:="[^"]*")?)*)\s*>|[^<]+/g)) {
    if (token.startsWith('<!--')) continue;
    if (!tag) { if (token.trim()) at.append(token); continue; }
    if (tag.startsWith('/')) { at = at.parent; continue; }
    const node = new Node(tag);
    for (const [, k, v = ''] of (attrs || '').matchAll(/([\w-]+)(?:="([^"]*)")?/g)) node.attrs[k] = v;
    at.append(node);
    if (!['input', 'br', 'img', 'link', 'meta'].includes(tag)) at = node;
  }
  return root;
}

function open(search = '') {
  const page = { focused: null, scrolled: null, markup: [], tags: new Set(), errors: [] };
  Node.prototype.page = page;
  const body = parse(source.slice(source.indexOf('<body>') + 6, source.indexOf('<script>')));
  const document = new Node('#document');
  document.body = body;
  document.append(body);
  Object.assign(document, {
    createElement: (tag) => { page.tags.add(tag); return new Node(tag); },
    createTextNode: (text) => new Node('#text', String(text)),
    getElementById: (id) => document.all((n) => n.id === id)[0] || null
  });
  const window = { scrollTo() {}, getSelection: () => ({ selectAllChildren: (n) => { page.selected = n; } }) };
  const ctx = { document, Node, location: { search }, window, console: { log() {}, error: (e) => page.errors.push(String(e)) } };
  vm.createContext(ctx);
  vm.runInContext(script, ctx);
  const byId = document.getElementById;
  const settle = async () => { for (let i = 0; i < 10; i++) await null; };
  return Object.assign(page, {
    document, body, byId, ctx,
    pickers: () => document.querySelectorAll('input[type=file]'),
    async choose(input, file) { input.files = [file]; input.fire('change'); await settle(); },
    async drop(file) { const ev = document.fire('drop', { dataTransfer: { files: [file] } }); await settle(); return ev; },
    report: () => byId('report')
  });
}

const file = (content, size) => { const text = typeof content === 'string' ? content : JSON.stringify(content); return { size: size ?? text.length, text: async () => text }; };
const load = async (report) => { const page = open(); await page.drop(file(report)); return page; };

// ---------- reports ----------

const finding = (o) => ({ id: o.test_id + '#1', category: 'cat', severity: 'high', status: 'ran', status_reason: null, vulnerable: true, verdict: 'VULNERABLE: evidence of ' + o.test_id, label: 'confirmed', source: 'llm', rationale: null, fix: null, limits: null, manual_check: null, reference: null, cwe: null, ...o });
const clean = (o) => finding({ vulnerable: false, verdict: 'OK: fine', label: null, source: null, ...o });
const unfinished = (status, o) => finding({ status, vulnerable: false, verdict: '', label: 'needs_review', source: 'llm_unavailable', status_reason: 'reason of ' + o.test_id, ...o });
const untriaged = (o) => finding({ label: 'needs_review', source: 'llm_unavailable', rationale: 'triage unavailable: none', ...o });
const report = (findings, more) => ({ schema: 'sentihelx.report/1', generated_at: '2026-03-04T23:05:06Z', target: { url: 'https://app.example', fingerprint: 'abcdef012345' }, findings, ...more });
const baseline = (tests, o) => ({ generated_at: '2026-01-02T03:04:05Z', fingerprint: 'abcdef012345', fingerprint_matches: true, issues_compared: true, counts: { new: 11, fixed: 12, persisting: 13, not_comparable: 14, clean: 15, no_verdict: 16 }, tests, ...o });

const rows = (page) => page.report().all((n) => n.className === 'row');
const row = (page, id) => rows(page).find((r) => r.children[0].all((n) => n.className === 'id').some((n) => n.textContent === id));
const summary = (page, id) => row(page, id).children[0];
// The value under a caption of the detail, or null when the caption is absent.
const field = (page, id, caption) => {
  const dt = row(page, id).all((n) => n.tag === 'dt' && n.textContent === caption)[0];
  return dt ? dt.parent.all((n) => n.tag === 'dd')[0].seen : null;
};
const section = (page, title) => page.report().all((n) => n.tag === 'section').find((s) => {
  const heading = s.all((n) => n.id && n.id === s.getAttribute('aria-labelledby'))[0];
  return heading && heading.seen.replace(/ \d+$/, '') === title;
});
const headline = (page) => page.report().all((n) => n.tag === 'h1')[0].seen;
const top = (page) => page.report().all((n) => n.className === 'plate')[0].seen;
const end = (page) => page.report().all((n) => n.tag === 'footer')[0].seen;

const cases = {
  // ---------- loading ----------
  async loading() {
    let page = open();
    const shown = (id) => !page.byId(id).hidden && !page.byId(id).parent.hidden;
    const screens = () => ['empty', 'error', 'report', 'another'].filter(shown).join();
    check('starts on the empty screen', screens() === 'empty', screens());

    const good = report([finding({ test_id: 'a' }), untriaged({ test_id: 'b' }), clean({ test_id: 'c' })]);
    const [another, first] = page.pickers();
    await page.choose(first, file(good));
    check('choosing a file opens it', screens() === 'report,another' && page.byId('intake').hidden, screens());
    check('the same file can be chosen again', first.value === '', first.value);
    check('focus goes to the headline', page.focused?.tag === 'h1' && page.focused.tabIndex === -1, page.focused?.tag);
    const said = () => page.byId('live').textContent;
    check('the load is announced', said() === 'Report loaded: 3 checks, 1 requires action (1 high), 1 to review (1 high), 1 clean.', said());
    await page.choose(another, file(report([clean({ test_id: 'only' })])));
    check('another report replaces it', rows(page).length === 1, rows(page).length);

    page = open();
    check('a file can be dragged over', page.document.fire('dragover').prevented, 'dragover');
    check('dragging is marked', page.body.getAttribute('data-dragging') === '', page.body.attrs);
    const ev = await page.drop(file(good));
    check('dropping keeps the browser from opening the file', ev.prevented, ev.prevented);
    check('dropping a file opens it', screens() === 'report,another', screens());
    check('the drag mark goes away', page.body.getAttribute('data-dragging') === null, page.body.attrs);

    // What was not checked is said aloud too: "0 require action" alone reads as a clean result.
    page = await load(report([unfinished('timed_out', { test_id: 'a' }), unfinished('not_run', { test_id: 'b' })]));
    check('the announcement says what has no verdict', page.byId('live').textContent === 'Report loaded: 2 checks, 2 without a verdict or not run.', page.byId('live').textContent);
    // What is there comes first, and nothing is announced as zero.
    for (const [findings, text] of [
      [[untriaged({ test_id: 'a', severity: 'critical' }), untriaged({ test_id: 'b', severity: 'low' })], '2 checks, 2 to review (1 critical and 1 low).'],
      [[finding({ test_id: 'a' }), finding({ test_id: 'b' }), finding({ test_id: 'c', label: 'likely_fp' })], '3 checks, 2 require action (2 high), 1 likely false positive.'],
      [[clean({ test_id: 'a' })], '1 check, 1 clean.'],
      [[], '0 checks.']
    ]) {
      page = await load(report(findings));
      check(text, page.byId('live').textContent === 'Report loaded: ' + text, page.byId('live').textContent);
    }

    // A click selects the whole command; reaching it with the keyboard does the same, so it can be copied.
    for (const bad of [null, file('{')]) {
      page = open();
      if (bad) await page.drop(bad);
      const screen = bad ? 'error' : 'empty';
      const command = page.byId(screen).all((n) => n.className === 'command')[0];
      page.document.fire('focusin', { target: page.body });
      check(screen + ': other focus selects nothing', !page.selected, page.selected?.tag);
      page.document.fire('focusin', { target: command });
      check(screen + ': focusing the command selects it', page.selected === command, page.selected?.tag);
    }
    page = open();
    const tries = page.byId('empty').all((n) => n.tag === 'p' && /^command\b/.test(n.className));
    check('the empty screen offers the demo before the scan', tries.map((n) => n.textContent.split(' ')[1]).join() === 'demo,scan', tries.map((n) => n.textContent));
    page.document.fire('focusin', { target: tries[0] });
    check('focusing the demo command selects it too', page.selected === tries[0], page.selected?.tag);
  },

  async errors() {
    const command = open().byId('empty').all((n) => n.className === 'command')[0].textContent;
    const cases = [
      ['broken JSON', file('{"schema":'), 'That is not valid JSON', 'truncated'],
      ['another schema', file({ ...report([]), schema: 'sentihelx.report/2' }), 'Not a report this viewer understands', 'Schema read: sentihelx.report/2'],
      ['a finding off the contract', file(report([finding({ test_id: 'a', severity: 'grave' })])), 'Not a report this viewer understands', 'Finding 1 does not meet the contract (field severity)'],
      ['a text that is not text', file(report([finding({ test_id: 'a', impact: {} })])), 'Not a report this viewer understands', 'Finding 1 does not meet the contract (field optional text)'],
      ['too large', file('{}', 5 * 1024 * 1024), 'The file is too large', '5.0 MiB and the limit is 4 MiB'],
      ['unreadable', { size: 1, text: async () => { throw new Error('gone'); } }, 'Could not read the file', 'would not open it']
    ];
    for (const [name, bad, title, reason] of cases) {
      const page = open();
      await page.drop(file(report([finding({ test_id: 'old' })])));
      await page.drop(bad);
      const box = page.byId('error');
      check(name + ': only the error is on screen', !box.hidden && page.byId('empty').hidden && page.byId('report').hidden && page.byId('another').hidden, name);
      has(name + ': title', box.seen, title);
      has(name + ': reason', box.seen, reason);
      check(name + ': same command as the empty screen', box.all((n) => n.className === 'command')[0]?.textContent === command, box.seen);
      check(name + ': focus on the title', page.focused?.textContent === title, page.focused?.textContent);
      // The focus reads title and reason; an alert around the panel would say them again, with the button and the command.
      const described = page.focused?.getAttribute('aria-describedby');
      has(name + ': the focused title carries the reason', described ? box.all((n) => n.id === described)[0]?.seen || '' : '', reason);
      check(name + ': nothing else announces the panel', box.getAttribute('role') === null && page.byId('live').textContent === '', [box.attrs, page.byId('live').textContent]);
      check(name + ': no severity gauge', !box.all((n) => n.className.includes('gauge')).length, name);
      check(name + ': inputs are free', page.pickers().every((i) => !i.disabled) && page.body.getAttribute('aria-busy') === null, name);
      const picker = box.all((n) => n.tag === 'input')[0];
      check(name + ': the picker says what it takes', picker.getAttribute('aria-label').startsWith('Choose another file'), picker.attrs);
      await page.choose(picker, file(report([clean({ test_id: 'a' })])));
      check(name + ': its own picker recovers', box.hidden && !page.byId('report').hidden, name);
    }
    // A bug while painting is a bug, not a file that could not be read.
    const page = open();
    page.ctx.renderReport = () => { throw new Error('paint'); };
    const failed = await page.ctx.readFile(file(report([]))).then(() => 'no error', (e) => e.message);
    check('a paint failure is not a read error', failed === 'paint' && page.byId('error').hidden, failed);
  },

  // ---------- the top of the report ----------
  async headline() {
    const cases = [
      [[finding({ test_id: 'a' }), finding({ test_id: 'b' }), untriaged({ test_id: 'c' })], '2 require action', ['1 to review']],
      [[untriaged({ test_id: 'a' }), untriaged({ test_id: 'b', severity: 'low' })], '2 vulnerable to review by hand', ['1 high', '1 low']],
      [[finding({ test_id: 'a', label: 'likely_fp' })], 'No findings require action', ['1 likely false positive']],
      [[unfinished('timed_out', { test_id: 'a' }), unfinished('not_run', { test_id: 'b' })], 'No check finished', ['1 without a verdict', '1 not run']],
      [[clean({ test_id: 'a' }), clean({ test_id: 'b' })], '0 vulnerable across 2 checks', ['2 clean', '0 vulnerable is not the same as safe']],
      [[], 'The report has no checks', []]
    ];
    for (const [findings, title, parts] of cases) {
      const page = await load(report(findings));
      check(title, headline(page) === title, headline(page));
      for (const part of parts) has(title, top(page), part);
      if (!title.startsWith('0 ')) lacks(title + ': no word on safety', top(page), 'safe');
    }
    let page = await load(report([finding({ test_id: 'a', severity: 'critical' }), finding({ test_id: 'b', severity: 'low' }), finding({ test_id: 'c', severity: 'low' })]));
    has('severities of what requires action', top(page), '1 critical');
    has('severities of what requires action', top(page), '2 low');
    for (const part of ['Target https://app.example', 'Generated 4 Mar 2026, 23:05 UTC', 'Fingerprint abcdef012345']) has('what was scanned and when', top(page), part);
    page = await load(report([], { generated_at: 'yesterday' }));
    has('a date it cannot read is shown as it came', top(page), 'Generated yesterday');

    page = await load(report([unfinished('timed_out', { test_id: 'a' }), unfinished('not_run', { test_id: 'b' })]));
    has('nothing finished: said where the severities would be', top(page), 'The scan is incomplete: this does not mean the site is clean.');
    check('nothing finished: no score', !/0\/4|no severity/.test(top(page)), top(page));
    page = await load(report([clean({ test_id: 'a' }), unfinished('timed_out', { test_id: 'b' })]));
    lacks('one finished: not said', top(page), 'The scan is incomplete');
    const down = (o) => unfinished('degraded', { status_reason: 'connection refused', ...o });
    page = await load(report([down({ test_id: 'a' }), down({ test_id: 'b' })]));
    has('one reason for every check is said once', top(page), 'Every check gave the same reason: connection refused');
    page = await load(report([down({ test_id: 'a' }), clean({ test_id: 'b' })]));
    lacks('not when a check ran', top(page), 'same reason');
  },

  // ---------- a finding ----------
  async finding() {
    const full = finding({
      test_id: 'exposed-files', severity: 'high', verdict: 'VULNERABLE: /.env answers | first note | second note', rationale: 'the LLM says why', impact: 'this can happen', fix: 'do this', manual_check: 'try that',
      limits: 'cannot tell those', reference: 'https://ref.example', cwe: 'CWE-538', issues: ['/.env', '/.git/HEAD'], authenticated: true
    });
    let page = await load(report([full, clean({ test_id: 'quiet' }), unfinished('not_run', { test_id: 'skipped' }), unfinished('timed_out', { test_id: 'slow' }), unfinished('degraded', { test_id: 'cut' })]));
    const line = summary(page, 'exposed-files').seen;
    has('severity in words', line, 'HIGH 3/4');
    has('evidence in the row', line, '/.env answers');
    has('the question the check asks', line, 'Do /.env, /.git or backups answer?');
    has('sent with the credential', line, 'Sent with the target credential');
    lacks('no mark on an anonymous check', summary(page, 'quiet').seen, 'credential');
    const gauge = summary(page, 'exposed-files').all((n) => n.className.startsWith('gauge'))[0];
    check('three of four segments lit', gauge.children.filter((s) => s.className === 'seg l').length === 3 && gauge.children.length === 4, gauge.children.map((s) => s.className));
    check('the gauge is not read aloud: the words are', page.report().all((n) => n.className.startsWith('gauge')).every((g) => g.getAttribute('aria-hidden') === 'true'), 'aria-hidden');
    for (const [caption, value] of [
      ['What it found', '/.env answers first note second note'], ['Issues', '/.env, /.git/HEAD'], ['Rationale', 'the LLM says why'], ['Why it matters', 'this can happen'], ['How to fix', 'do this'],
      ['Check it by hand', 'try that'], ['What it cannot tell', 'cannot tell those'], ['Label', 'Confirmed by the LLM'], ['Reference', 'https://ref.example'], ['CWE', 'CWE-538'],
      ['Id and source', 'exposed-files#1 · cat · source llm']
    ]) check(caption, field(page, 'exposed-files', caption) === value, field(page, 'exposed-files', caption));
    for (const caption of ['Issues', 'Rationale', 'Why it matters', 'How to fix', 'Reference', 'CWE']) check('no empty ' + caption, field(page, 'quiet', caption) === null, field(page, 'quiet', caption));
    has('why it did not run', summary(page, 'skipped').seen, 'Not run: reason of skipped');
    has('why it timed out', summary(page, 'slow').seen, 'Timed out: reason of slow');
    has('why it was degraded', summary(page, 'cut').seen, 'Degraded run: reason of cut');

    // Who says what: the notice the CLI writes without an LLM is not the reasoning of one.
    page = await load(report([untriaged({ test_id: 'none' }), finding({ test_id: 'missing', label: 'needs_review', source: 'degraded_missing', rationale: 'x' }), finding({ test_id: 'asked', label: 'needs_review' }), finding({ test_id: 'fp', label: 'likely_fp' })]));
    check('no LLM: no rationale', field(page, 'none', 'Rationale') === null, field(page, 'none', 'Rationale'));
    check('no LLM: said in the label', field(page, 'none', 'Label') === 'There was no LLM triage; review it by hand.', field(page, 'none', 'Label'));
    has('a label that never came', summary(page, 'missing').seen, 'The triage returned no label');
    check('the LLM asked for review', field(page, 'asked', 'Label') === 'The LLM asked for human review', field(page, 'asked', 'Label'));
    check('the LLM called it a false positive', field(page, 'fp', 'Label').startsWith('Likely false positive'), field(page, 'fp', 'Label'));
  },

  async groups() {
    const page = await load(report([
      clean({ test_id: 'fine' }), unfinished('timed_out', { test_id: 'late' }), finding({ test_id: 'fp', label: 'likely_fp' }), finding({ test_id: 'open', label: 'needs_review' }),
      finding({ test_id: 'minor', severity: 'low' }), finding({ test_id: 'worst', severity: 'critical' })
    ]));
    const listed = (title) => (section(page, title)?.all((n) => n.className === 'row') || []).map((r) => r.all((n) => n.className === 'id')[0].textContent).join();
    check('requires action, worst first', listed('Requires action') === 'worst,minor', listed('Requires action'));
    check('to review', listed('To review') === 'open', listed('To review'));
    has('the LLM left it open', section(page, 'To review')?.seen || '', 'Review them by hand: the LLM did not confirm them.');
    const alone = await load(report([untriaged({ test_id: 'a', severity: 'low' }), untriaged({ test_id: 'b' })]));
    check('without an LLM the worst comes open too', rows(alone).filter((r) => r.open).length === 1 && row(alone, 'b').open, rows(alone).map((r) => r.open));
    has('no LLM to blame', section(alone, 'To review')?.seen || '', 'There was no LLM triage; review them by hand.');
    Node.prototype.page = page;
    check('likely false positives', listed('Likely false positive') === 'fp', listed('Likely false positive'));
    check('no verdict', listed('No verdict') === 'late', listed('No verdict'));
    has('no verdict is not clean', section(page, 'No verdict')?.seen || '', 'Not the same as clean.');
    check('every check has a row, the clean ones too', rows(page).length === 6 && Boolean(row(page, 'fine')), rows(page).length);
    check('the worst comes open', rows(page).filter((r) => r.open).length === 1 && row(page, 'worst').open, rows(page).map((r) => r.open));
    const lamp = page.report().all((n) => n.tag === 'button').find((b) => b.seen.startsWith('fine'));
    lamp.fire('click');
    check('a lamp opens its row, scrolls to it and focuses it', row(page, 'fine').open && page.scrolled === row(page, 'fine') && page.focused === summary(page, 'fine'), page.focused?.seen);
    const labelled = page.report().all((n) => n.className.startsWith('group ')).every((s) => s.all((n) => n.id === s.getAttribute('aria-labelledby')).length === 1);
    check('each group is named by its heading', labelled, 'aria-labelledby');
    const headings = page.report().all((n) => n.tag === 'h2').map((h) => h.textContent);
    const note = async (findings) => (section(await load(report(findings)), 'Checks in this report')?.all((n) => n.className === 'note')[0].seen);
    for (const [findings, text] of [
      [[finding({ test_id: 'a' }), clean({ test_id: 'b' })], 'Select one to open its evidence and its fix.'],
      [[clean({ test_id: 'a' }), unfinished('not_run', { test_id: 'b' })], 'Select one to see its result.'],
      [[unfinished('timed_out', { test_id: 'a' })], 'Select one to see why it has no verdict.']
    ]) check(text, (await note(findings)) === text, await note(findings));
    Node.prototype.page = page;
    for (const id of ['fine', 'late']) has(id + ': the severity is not a finding', summary(page, id).seen, 'severity if found: HIGH');
    for (const id of ['worst', 'open', 'fp']) lacks(id + ': found', summary(page, id).seen, 'if found');
    check('a title and its count are read as two words', headings.includes('Requires action 2') && headings.includes('No verdict 1'), headings);
    check('the clean list has a heading too', section(page, 'Clean checks')?.all((n) => n.className === 'cleanbox').length === 1, headings);
  },

  // ---------- what --fail-on would do ----------
  async closing() {
    const mixed = [
      finding({ test_id: 'a', severity: 'critical' }), finding({ test_id: 'b', severity: 'medium' }), finding({ test_id: 'c', severity: 'medium', label: 'likely_fp' }),
      unfinished('timed_out', { test_id: 'd', severity: 'high' }), unfinished('degraded', { test_id: 'e', severity: 'low' }), unfinished('not_run', { test_id: 'f' })
    ];
    let text = end(await load(report(mixed)));
    has('what is left to do', text, 'End of report. 2 require action. 2 checks have no verdict (timed out or degraded) and 1 was not run: not safe.');
    has('findings at or above each threshold', text, 'If you use --fail-on, at each severity or above: critical 1 · high 1 · medium 3 · low 3');
    has('findings exit with 4', text, 'If the chosen threshold has any, the CLI exits with code 4.');
    has('unfinished at or above each threshold', text, 'No verdict (timed out or degraded), at each severity or above: critical 0 · high 1 · medium 1 · low 2');
    has('unfinished exit with 5', text, 'the threshold reaches any of them, the CLI exits with code 5.');
    has('not run is not covered', text, 'Checks not run: 1. They are not covered.');
    lacks('nothing was excused', text, 'A persisting check');

    text = end(await load(report(mixed, { baseline: baseline([{ test_id: 'a', class: 'persisting' }, { test_id: 'b', class: 'new' }]) })));
    has('persisting findings are left out', text, 'For --fail-on, at each severity or above, without what persists since the baseline: critical 0 · high 0 · medium 2 · low 2');
    has('an excused check can still cut the run short', text, 'A persisting check that left probes without an answer can still make the CLI exit with code 5');

    text = end(await load(report([clean({ test_id: 'a' })])));
    check('clean', text.startsWith('End of report. Nothing requires action. If you use --fail-on, at each severity or above: critical 0'), text);
    lacks('clean: nothing unfinished', text, 'code 5.');
    text = end(await load(report([unfinished('not_run', { test_id: 'a' })])));
    check('no check ran', text === 'End of report. No check finished: --fail-on exits with code 5.', text);
    text = end(await load(report([unfinished('timed_out', { test_id: 'a' }), unfinished('not_run', { test_id: 'b' })])));
    check('what expired is not said to have finished', text === 'End of report. No check finished: --fail-on exits with code 5. 1 check has no verdict (timed out or degraded) and 1 was not run: not safe.', text);
  },

  async baseline() {
    const tests = [{ test_id: 'a', class: 'new', new: ['/.env'], fixed: ['/.git/HEAD'] }, { test_id: 'b', class: 'fixed' }, { test_id: 'c', class: 'persisting' }, { test_id: 'gone', class: 'not_comparable' }];
    const findings = [finding({ test_id: 'a' }), finding({ test_id: 'b' }), clean({ test_id: 'c' }), clean({ test_id: 'd' })];
    let page = await load(report(findings, { baseline: baseline(tests) }));
    let text = section(page, 'Against the baseline')?.seen || '';
    has('when the baseline is from', text, 'Baseline of 2 Jan 2026, 03:04 UTC');
    has('what new means', text, 'not vulnerable in the baseline, or vulnerable with a new problem now');
    for (const count of ['11 New', '12 Fixed', '13 Persisting', '14 Not comparable', 'Clean in this run (not listed): 15', 'none before (not listed): 16']) has('counts', text, count);
    for (const line of ['a New new: /.env; fixed: /.git/HEAD', 'b Fixed', 'c Persisting', 'gone Not comparable']) has('each check', text, line);
    lacks('same allowlist', text, 'allowlist changed');
    lacks('with issue keys', text, 'no issue keys');
    check('class in the row', summary(page, 'a').seen.endsWith('New') && !/(New|Fixed|Persisting)$/.test(summary(page, 'd').seen), summary(page, 'a').seen);
    has('fixed but vulnerable is pointed out', row(page, 'b').seen, 'The baseline marks it as fixed, but this run reports it as vulnerable.');
    has('persisting but clean is pointed out', row(page, 'c').seen, 'The baseline marks it as persisting, but this run does not report it as vulnerable.');

    page = await load(report(findings, { baseline: baseline(tests, { fingerprint: '999999999999', fingerprint_matches: false, issues_compared: false }) }));
    text = section(page, 'Against the baseline')?.seen || '';
    has('the allowlist changed', text, 'The allowlist changed since the baseline (baseline fingerprint 999999999999 , current abcdef012345 )');
    has('no issue keys', text, 'would not fail the gate');
  },

  // ---------- hostile reports ----------
  async hostile() {
    for (const name of fs.readdirSync(fixtures).filter((f) => f.endsWith('.json') && f !== 'report-broken.json')) {
      const page = open();
      await page.drop(file(fs.readFileSync(path.join(fixtures, name), 'utf8')));
      check(name + ' opens', !page.report().hidden && rows(page).length > 0, page.byId('error').seen);
      const allowed = ['button', 'dd', 'details', 'div', 'dl', 'dt', 'footer', 'h1', 'h2', 'li', 'p', 'section', 'span', 'summary', 'ul'];
      check(name + ': only the page\'s own elements', [...page.tags].every((t) => allowed.includes(t)) && !page.markup.length, [...page.tags]);
    }
    // Characters that hide or reorder text, one by one, wherever the report can put them.
    const hidden = [0x00, 0x08, 0x0b, 0x1b, 0x7f, 0x9f, 0xad, 0x61c, 0x200b, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0xfeff, 0xe0000, 0xe0041, 0xe007f];
    for (const code of hidden) {
      const c = String.fromCodePoint(code);
      const page = await load(report([finding({ test_id: 'a', verdict: 'x' + c + 'y', fix: c + 'z', rationale: c })], { target: { url: 'https://a' + c, fingerprint: 'f' + c } }));
      check('U+' + code.toString(16) + ' never reaches the page', !page.report().textContent.includes(c), code);
      has('U+' + code.toString(16) + ' is shown', page.report().textContent, code > 0xffff ? '\\u{' + code.toString(16) + '}' : '\\u' + code.toString(16).padStart(4, '0'));
    }
    const page = await load(report([finding({ test_id: 'a', verdict: '<img src=x onerror=alert(1)>', fix: '<script>alert(1)</script>' })]));
    has('markup stays text', page.report().seen, '<img src=x onerror=alert(1)>');
  },

  // ---------- a report just written by the binary ----------
  async opens() {
    const page = open();
    await page.drop(file(fs.readFileSync(fixtures, 'utf8')));
    check('the viewer opens it', !page.report().hidden, page.byId('error').seen);
    console.log('headline: ' + (page.report().hidden ? '' : headline(page)));
  }
};

if (!cases[wanted]) throw new Error('no case ' + wanted);
await cases[wanted]();
console.log(fails.length ? 'FAIL ' + fails.join('\nFAIL ') : wanted + ': ' + checks + ' checks OK');
