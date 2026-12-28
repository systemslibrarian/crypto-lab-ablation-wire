import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { connect } from './harness.mjs';
import { entryOf, join, split } from '../page-entry.mjs';

const page = { type: 'page', webSocketDebuggerUrl: 'ws://fixture/' };
const fetchImpl = async () => ({ ok: true, json: async () => [page] });
function socket(handler, { open = true } = {}) {
  return class {
    constructor() { if (open) queueMicrotask(() => this.onopen?.()); }
    send(raw) { const msg = JSON.parse(raw); queueMicrotask(() => handler(this, msg)); }
    reply(msg, result = {}) { this.onmessage?.({ data: JSON.stringify({ id: msg.id, result }) }); }
    close() { queueMicrotask(() => this.onclose?.()); }
  };
}
const good = (ws, msg) => ws.reply(msg, msg.method === 'Runtime.evaluate'
  ? { result: { value: 42 } } : {});
const options = WebSocketImpl => ({ fetchImpl, WebSocketImpl, startupTimeoutMs: 20, commandTimeoutMs: 30, pollMs: 1 });

test('positive control initializes every verification stage and evaluates', async () => {
  const stages = [];
  const client = await connect(1, options(socket((ws, msg) => { stages.push(msg.method); good(ws, msg); })));
  try {
    assert.deepEqual(stages, ['Log.enable','Runtime.enable','Page.enable','Network.enable','Network.setCacheDisabled','Emulation.setFocusEmulationEnabled']);
    assert.equal(await client.ev('40 + 2'), 42); client.assertHealthy(); assert.deepEqual(client.logs, []);
  } finally { client.close(); }
});
for (const stage of ['Log.enable', 'Network.setCacheDisabled', 'Emulation.setFocusEmulationEnabled']) {
  test('CDP error in '+stage+' rejects initialization', async () => {
    await assert.rejects(connect(1, options(socket((ws,msg) => {
      if (msg.method === stage) ws.onmessage({data:JSON.stringify({id:msg.id,error:{code:-32601,message:'unavailable stage'}})});
      else good(ws,msg);
    }))), new RegExp('Chrome CDP '+stage));
  });
}
test('a command response with missing result is unreadable', async () => {
  await assert.rejects(connect(1, options(socket((ws,msg) => ws.onmessage({data:JSON.stringify({id:msg.id})})))), /Malformed Chrome CDP/);
});
test('malformed protocol JSON rejects pending work', async () => {
  await assert.rejects(connect(1, options(socket(ws => ws.onmessage({data:'{broken'})))), /Unreadable Chrome debugger/);
});
test('command timeout rejects instead of hanging', async () => {
  await assert.rejects(connect(1, options(socket(() => {}))), /CDP timed out: Log.enable/);
});
test('disconnect rejects pending verification', async () => {
  await assert.rejects(connect(1, options(socket(ws => ws.close()))), /disconnected/);
});
test('late disconnect cannot produce a healthy finished verification', async () => {
  const client = await connect(1, options(socket(good)));
  client.close(); await new Promise(resolve => setTimeout(resolve, 0));
  assert.throws(() => client.assertHealthy(), /became unreadable/);
  await assert.rejects(client.send('Runtime.evaluate'), /closed/);
});
test('WebSocket startup timeout is explicit', async () => {
  await assert.rejects(connect(1, options(socket(good, {open:false}))), /connection timed out/);
});
test('failed Chrome process retains its actual startup diagnostic', async () => {
  await assert.rejects(connect(1, {...options(socket(good)), startupStatus:()=> 'exit=2; fixture library unavailable'}), /exit=2; fixture library unavailable/);
});
for (const [name, response, expected] of [
  ['HTTP error', {ok:false,status:503}, /HTTP 503/],
  ['malformed target list', {ok:true,json:async()=>({unexpected:true})}, /not an array/],
  ['no page target', {ok:true,json:async()=>[]}, /no page target/],
  ['missing debugger URL', {ok:true,json:async()=>[{type:'page'}]}, /no debugger URL/],
]) {
  test(name+' remains unreadable', async () => {
    await assert.rejects(connect(1, {...options(socket(good)), fetchImpl:async()=>response}), expected);
  });
}

// ------------------------------------------------ the page's entry script
// The browser checks drive the published page. These hold what they cannot see:
// that it is the source page and nothing else, and that a wrong one is refused.
const committed = execFileSync('git', ['show', 'HEAD:web/index.html'],
  { cwd: new URL('../../', import.meta.url), encoding: 'utf8', maxBuffer: 1 << 26 });

test('the committed page is the source page', () => {
  assert.equal(entryOf(committed), null, 'run: node .github/page-entry.mjs join, then commit');
});
test('the published page leads back to the source, byte for byte', () => {
  const made = split(committed);
  assert.match(made.name, /^assets\/index-[0-9a-f]{12}\.js$/);
  assert.equal(entryOf(made.html), made.name);
  assert.ok(!made.html.includes('<script type="module">'), 'no script of its own is left in the page');
  assert.equal(join(made.html, made.code), committed);
  const body = committed.split('<script type="module">')[1].split('</script>')[0];
  assert.equal(made.code.replaceAll('import("../', 'import("./'), body);
  assert.deepEqual([...made.code.matchAll(/import\("([^"]+)"\)/g)].map((m) => m[1]),
    ['../pkg/codetalker_wasm.js', '../challenge/panel.js']);
});
test('an entry script that does not match its name is refused', () => {
  const made = split(committed);
  assert.throws(() => join(made.html, made.code + '\n'), /does not hold the contents/);
});
for (const [name, body, expected] of [
  ['a static import', 'import x from "./a.js";\nimport("./b.js");', /only import/],
  ['import.meta', 'import("./b.js"); import.meta.url;', /only import/],
  ['a computed import', 'import("./b.js"); import(name);', /plain string/],
  ['an import from another place', 'import("/b.js");', /does not start with/],
  ['no import at all', 'let a = 1;', /imports nothing/],
]) {
  test(name + ' in the page is refused, not published', () => {
    assert.throws(() => split(`<script type="module">${body}</script>`), expected);
  });
}
test('a page with two scripts of its own is refused', () => {
  assert.throws(() => split('<script type="module">import("./a.js")</script>'.repeat(2)), /found 2/);
});
