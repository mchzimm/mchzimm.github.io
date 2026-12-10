// Runs inside the sandboxed iframe (sandbox="allow-scripts", opaque origin, no network by CSP).
// Gets one page by postMessage from the gate, writes it into this document, forwards Escape and activity.
(function () {
  let done = false, last = 0;
  function hooks() { // document.open() erases window listeners, so (re)attach after the write
    window.addEventListener('mousemove', function () { const t = Date.now(); if (t - last > 500) { last = t; parent.postMessage('act', '*'); } }, true);
    window.addEventListener('keydown', function (e) { if (e.key === 'Escape') parent.postMessage('esc', '*'); }, true);
  }
  window.addEventListener('message', function (e) {
    if (done || e.source !== parent || !e.data || typeof e.data.html !== 'string') return;
    done = true;
    document.open(); document.write(e.data.html); document.close();
    hooks();
  });
  hooks();
  parent.postMessage('ready', '*');
})();
