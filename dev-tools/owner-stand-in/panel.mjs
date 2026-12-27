// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
// The control panel: one page, no scripts from elsewhere, buttons for each moment.

export const PANEL_HTML = `<!doctype html>
<meta charset="utf-8">
<title>Owner stand-in (dev only)</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  body { font: 15px system-ui, sans-serif; margin: 16px; max-width: 760px; }
  h1 { font-size: 18px; } h2 { font-size: 15px; margin: 18px 0 6px; }
  button { margin: 2px 4px 2px 0; padding: 6px 10px; font: inherit; }
  pre { background: #f3f3f6; padding: 8px; overflow: auto; max-height: 260px; }
  .dev { color: #a00; font-weight: 600; }
</style>
<h1>Owner stand-in <span class="dev">DEV ONLY</span></h1>
<p>Stands in for the owner's computer. Not Batonly. Pass a card on the friend's page, then use these.</p>
<h2>The owner's computer</h2>
<div data-actions>
  <button data-a='{"action":"computerOff"}'>Computer off</button>
  <button data-a='{"action":"computerOn"}'>Computer on</button>
  <button data-a='{"action":"sharingOff"}'>Sharing off</button>
  <button data-a='{"action":"sharingOn"}'>Sharing on</button>
  <button data-a='{"action":"pause"}'>Pause (six-word check failed)</button>
  <button data-a='{"action":"unpause"}'>Unpause</button>
</div>
<h2>What the agent does with the next card</h2>
<div data-actions>
  <button data-a='{"action":"scenario","name":"done"}'>Finish the piece</button>
  <button data-a='{"action":"scenario","name":"question"}'>Ask one question</button>
  <button data-a='{"action":"scenario","name":"fail","cause":"agent_failed"}'>Fail</button>
  <button data-a='{"action":"scenario","name":"fail","cause":"limit_time"}'>Fail: time limit</button>
  <button data-a='{"action":"scenario","name":"fail","cause":"limit_cost"}'>Fail: cost limit</button>
  <button data-a='{"action":"pieceKind","kind":"short"}'>Short piece</button>
  <button data-a='{"action":"pieceKind","kind":"long"}'>Long piece</button>
  <button data-a='{"action":"pieceKind","kind":"file"}'>Piece as a file</button>
  <button data-a='{"action":"advance"}'>Next step now</button>
</div>
<h2>The owner</h2>
<div data-actions>
  <button data-a='{"action":"askEachTask","on":true}'>Ask before each task: on</button>
  <button data-a='{"action":"askEachTask","on":false}'>off</button>
  <button id="approve">Approve the waiting card</button>
  <button id="decline">Decline it</button>
  <button data-a='{"action":"ownerName","name":"Sam"}'>Name: Sam</button>
  <button data-a='{"action":"ownerName","name":""}'>No name</button>
  <button data-a='{"action":"somethingElse","on":false}'>No "Something else"</button>
  <button data-a='{"action":"somethingElse","on":true}'>"Something else"</button>
  <button data-a='{"action":"reset"}'>Forget all cards</button>
</div>
<h2>State</h2>
<pre id="state"></pre>
<script>
  const post = (a) => fetch('/control', { method: 'POST', body: JSON.stringify(a) }).then(refresh);
  const refresh = () => fetch('/state').then((r) => r.json()).then((s) => { document.getElementById('state').textContent = JSON.stringify(s, null, 2); return s; });
  document.querySelectorAll('[data-a]').forEach((b) => b.addEventListener('click', () => post(JSON.parse(b.dataset.a))));
  const waiting = (s) => (s.tasks.find((t) => t.state === 'awaiting_owner') || {}).id;
  document.getElementById('approve').onclick = () => refresh().then((s) => waiting(s) && post({ action: 'approve', id: waiting(s) }));
  document.getElementById('decline').onclick = () => refresh().then((s) => waiting(s) && post({ action: 'decline', id: waiting(s) }));
  refresh(); setInterval(refresh, 2000);
</script>
`;
