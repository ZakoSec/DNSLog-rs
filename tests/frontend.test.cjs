const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(require('node:path').join(__dirname, '../assets/index.html'), 'utf8');

function harness() {
  const responses = [];
  const calls = [];
  const renders = [];
  const context = vm.createContext({
    state: { token: 'test', inFlight: false, cursor: null, generation: 0, records: [], expanded: {} },
    api(path) {
      calls.push(path);
      const response = responses.shift();
      assert.ok(response, `Unexpected request: ${path}`);
      return typeof response === 'function' ? response() : Promise.resolve(response);
    },
    renderRecords(rows) { renders.push(rows); },
    confirm() { return true; },
    $() { return { classList: { add() {} } }; },
  });
  const start = html.indexOf('  function refresh() {');
  const end = html.indexOf('  function ', html.indexOf('  function clearRecords()', start) + 12);
  assert.ok(start > 0 && end > start);
  vm.runInContext(html.slice(start, end), context);
  return { context, responses, calls, renders };
}
const page = (records, cursor, minId = 1, hasMore = false) =>
  ({ code: 200, data: { records, cursor, minId, hasMore } });
const settle = () => new Promise(resolve => setImmediate(resolve));

test('all inline scripts parse', () => {
  for (const match of html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) new vm.Script(match[1]);
});

test('polling appends deltas, retains loaded bodies and skips unchanged renders', async () => {
  const h = harness();
  h.responses.push(page([{ Id: 1 }, { Id: 2 }], 2));
  h.context.refresh();
  await settle();
  h.context.state.records[1].Request = 'cached body';
  h.responses.push(page([], 2));
  h.context.refresh();
  await settle();
  assert.equal(h.renders.length, 1);
  h.responses.push(page([{ Id: 3 }], 3, 2));
  h.context.refresh();
  await settle();
  assert.deepEqual(Array.from(h.context.state.records, r => r.Id), [2, 3]);
  assert.equal(h.context.state.records[0].Request, 'cached body');
  assert.deepEqual(h.calls, ['/api/records', '/api/records?after=2', '/api/records?after=2']);
});

test('pagination catches up and limits retained records to 1000', async () => {
  const h = harness();
  h.responses.push(page(Array.from({ length: 1000 }, (_, i) => ({ Id: i + 1 })), 1000, 1, true));
  h.responses.push(page([{ Id: 1001 }], 1001));
  h.context.refresh();
  await settle();
  assert.equal(h.calls.length, 2);
  assert.equal(h.context.state.records.length, 1000);
  assert.equal(h.context.state.records[0].Id, 2);
  assert.equal(h.context.state.cursor, 1001);
});

test('remote clear removes stale rows and expanded state', async () => {
  const h = harness();
  h.context.state.records = [{ Id: 1 }];
  h.context.state.cursor = 1;
  h.context.state.expanded = { 1: true };
  h.responses.push(page([], 1, 0));
  h.context.refresh();
  await settle();
  assert.equal(h.context.state.records.length, 0);
  assert.equal(Object.keys(h.context.state.expanded).length, 0);
});

test('clear ignores an older in-flight polling response', async () => {
  const h = harness();
  let resolvePoll;
  h.responses.push(() => new Promise(resolve => { resolvePoll = resolve; }));
  h.responses.push({ code: 200 });
  h.context.refresh();
  h.context.clearRecords();
  await settle();
  resolvePoll(page([{ Id: 1 }], 1));
  await settle();
  assert.equal(h.context.state.records.length, 0);
  assert.equal(h.context.state.cursor, null);
  assert.equal(h.context.state.inFlight, false);
});

test('all frontend pages parse and generated shell headers preserve custom tokens', () => {
  const path = require('node:path');
  const { execFileSync } = require('node:child_process');
  for (const filename of ['index.html', 'admin.html', 'shell.html']) {
    const source = fs.readFileSync(path.join(__dirname, '../assets', filename), 'utf8');
    for (const match of source.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) new vm.Script(match[1]);
    if (filename === 'shell.html') continue;
    const start = source.indexOf('  function shellQuote(');
    const end = source.indexOf('  function buildAgentPrompt(', start);
    const context = vm.createContext({});
    vm.runInContext(source.slice(start, end), context);
    const value = 'token: custom\'"$HOME`id`$(printf injected);\\value';
    const output = execFileSync('/bin/sh', ['-c', 'printf "%s" ' + context.shellQuote(value)], { encoding: 'utf8' });
    assert.equal(output, value);
  }
});
