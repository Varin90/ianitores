(() => {
  'use strict';
  const root = document.querySelector('[data-logs]');
  if (!root) return;
  const ui = key => root.querySelector(`[data-${key}]`);
  const output = root.querySelector('#vpn-output');
  const csrf = root.querySelector('[name=csrfmiddlewaretoken]').value;
  const decoder = new TextDecoder('utf-8', {ignoreBOM:true});
  const date = stamp => new Date(stamp * 1000).toLocaleString();
  const bytes = data => Uint8Array.from(atob(data), c => c.charCodeAt(0));
  const tickets = {view:'', export:''};
  let rows = [], oldest, newest, timer, pending, download;
  let paused = false, stopped = false, delay = 2000, gap = false;
  let userScrollUntil = 0;

  function controls() {
    ui('pause').textContent = paused ? 'Resume' : 'Pause';
    ui('older').disabled = stopped || !!pending || !rows.length || rows[0].id === oldest?.[0];
    ui('newer').disabled = stopped || !!pending || !rows.length || rows.at(-1).id === newest?.[0];
    ui('export').disabled = stopped || (!download && !oldest);
    ui('latest').disabled = ui('pause').disabled = stopped;
  }

  function stop(message) {
    stopped = true;
    clearTimeout(timer);
    pending?.abort();
    download?.abort();
    rows = [];
    output.replaceChildren();
    for (const key of ['range', 'count', 'loss', 'progress']) ui(key).textContent = '';
    ui('state').textContent = message;
    controls();
  }

  async function page(direction, cursor, controller, action = 'view') {
    const response = await fetch(root.dataset.logs, {
      method:'POST', cache:'no-store', signal:controller.signal,
      headers:{'X-CSRFToken':csrf},
      body:new URLSearchParams({direction, cursor, ticket:tickets[action], export:action === 'export' ? '1' : '0'})
    });
    if (response.redirected || [401,403,404].includes(response.status)) {
      stop('Access unavailable. Reload to sign in or check permissions.');
      throw new Error();
    }
    if (response.status === 501) {
      stop('This daemon does not support OpenVPN logs.');
      throw new Error();
    }
    const result = await response.json();
    controller.signal.throwIfAborted();
    if (result.ticket) tickets[action] = result.ticket;
    if (!response.ok) throw new Error();
    return result;
  }

  function message([id, stamp, generation, data, marker]) {
    const text = marker || decoder.decode(bytes(data)).replace(/\r?\n$/, '');
    let level = 'Info';
    if (marker) level = 'Lifecycle';
    // OpenVPN notes can describe hypothetical failures. Honor the explicit
    // prefix before applying keyword heuristics, without altering the output.
    else if (/^\s*(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+)?Note:/i.test(text)) level = 'Info';
    else if (/\b(error|fatal|failed|failure|denied|cannot|exiting due to)\b/i.test(text)) level = 'Error';
    else if (/\b(warn(ing)?|timeout|deprecated)\b/i.test(text)) level = 'Warning';
    return {id, stamp, generation, text, level};
  }

  function matches(row) {
    return (!ui('level').value || row.level === ui('level').value) &&
      row.text.toLowerCase().includes(ui('search').value.toLowerCase());
  }

  function render(follow = false) {
    const list = document.createDocumentFragment();
    let count = 0;
    for (const row of rows.filter(matches)) {
      const line = document.createElement('div');
      const time = document.createElement('time');
      time.textContent = date(row.stamp);
      time.title = `Process generation: ${row.generation || 'not launched'}`;
      const label = document.createElement('b');
      label.className = label.textContent = row.level;
      const text = document.createElement('span');
      text.textContent = row.text;
      line.append(time, label, text);
      list.append(line);
      count++;
    }
    if (!count) list.append(rows.length ? 'No matching messages on this page.' : 'No retained messages.');
    output.replaceChildren(list);
    ui('count').textContent = `${count} of ${rows.length} displayed`;
    if (follow) output.scrollTop = output.scrollHeight;
    controls();
  }

  function schedule() {
    clearTimeout(timer);
    if (!paused && !stopped && !document.hidden) {
      timer = setTimeout(() => load(rows.length ? 'after' : 'tail'), delay);
    }
  }

  async function load(direction, browse = false) {
    if (stopped || document.hidden) return;
    clearTimeout(timer);
    pending?.abort();
    const controller = pending = new AbortController();
    const back = direction === 'before';
    let cursor = direction === 'tail' ? '' : (back ? rows[0] : rows.at(-1)).id;
    controls();
    try {
      let result, batch;
      do {
        result = await page(direction, cursor, controller);
        batch = result.rows.map(message);
        if (!browse || result.reset || !result.more || batch.some(matches) || !batch.length) break;
        const next = (back ? batch[0] : batch.at(-1)).id;
        if (next === cursor) throw new Error();
        cursor = next;
        ui('state').textContent = `Searching ${date(batch[0].stamp)}…`;
      } while (true);
      oldest = result.oldest;
      newest = result.newest;
      gap ||= result.reset;
      ui('range').textContent = oldest ? `Retained: ${date(oldest[1])} – ${date(newest[1])}` :
        result.expired ? 'Previous output has expired.' : 'No output received yet.';
      ui('loss').hidden = !(gap || result.loss);
      ui('loss').textContent = gap ? 'History changed or expired. Reloaded the latest page.' :
        'Some output was dropped or evicted early due to storage or capture limits.';
      const replace = result.reset || direction === 'tail' || browse;
      if (replace || batch.length) {
        rows = replace ? batch : rows.concat(batch).slice(-512);
        render(!browse || result.reset);
        if (browse && !result.reset) output.scrollTop = 0;
      }
      ui('state').textContent = paused ? 'Paused' : 'Live';
      delay = !paused && direction === 'after' && result.more && !result.reset ? 150 : 2000;
    } catch {
      if (!controller.signal.aborted) {
        ui('state').textContent = paused ? 'Offline · paused' : 'Offline · retrying';
        delay = Math.min(30000, delay * 2);
      }
    } finally {
      if (pending === controller) {
        pending = null;
        controls();
        schedule();
      }
    }
  }

  function pause() {
    paused = true;
    clearTimeout(timer);
    pending?.abort();
    ui('state').textContent = 'Paused';
    controls();
  }
  function resume(latest = false) {
    paused = false;
    output.scrollTop = output.scrollHeight;
    load(latest || !rows.length ? 'tail' : 'after');
  }
  ui('pause').onclick = () => paused ? resume() : pause();
  ui('latest').onclick = () => resume(true);
  ui('older').onclick = () => { pause(); load('before', true); };
  ui('newer').onclick = () => { pause(); load('after', true); };
  ui('expand').onclick = () => {
    const expanded = root.classList.toggle('expanded');
    ui('expand').textContent = expanded ? 'Collapse' : 'Expand';
    ui('expand').setAttribute('aria-expanded', String(expanded));
  };
  // Layout changes and replacing rows also dispatch scroll events. Only a
  // user-initiated scroll should suspend live following.
  for (const event of ['wheel', 'touchmove', 'pointerdown', 'keydown']) {
    output.addEventListener(event, () => { userScrollUntil = performance.now() + 1000; }, {passive:true});
  }
  output.addEventListener('scroll', () => {
    if (!paused && performance.now() < userScrollUntil &&
        output.scrollHeight - output.clientHeight - output.scrollTop > 12) pause();
  });
  new ResizeObserver(() => {
    if (!paused) output.scrollTop = output.scrollHeight;
  }).observe(output);
  ui('search').oninput = ui('level').onchange = () => {
    if (paused) pending?.abort();
    render(!paused);
  };
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearTimeout(timer);
      pending?.abort();
    } else if (!paused) resume();
  });

  // Walk backwards from one fixed tail. Never mix new arrivals into an
  // export or silently deliver a partial file if rotation overtakes it.
  ui('export').onclick = async () => {
    if (download) return download.abort();
    download = new AbortController();
    ui('export').textContent = 'Cancel download';
    tickets.export = '';
    let cursor = '', first, size = 0;
    const chunks = [];
    try {
      do {
        ui('progress').textContent = `Downloading… ${Math.ceil(size / 1024)} KiB`;
        const result = await page(cursor ? 'before' : 'tail', cursor, download, 'export');
        first ||= result.oldest?.[0];
        if (result.reset || result.oldest?.[0] !== first || !result.rows.length) throw new Error();
        const chunk = new Blob(result.rows.map(row => bytes(row[3])));
        size += chunk.size;
        if (size > 32 * 1024 ** 2 || chunks.length >= 2048 || result.rows[0][0] === cursor) throw new Error();
        chunks.push(chunk);
        cursor = result.rows[0][0];
      } while (cursor !== first);
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob(chunks.reverse(), {type:'application/octet-stream'}));
      link.download = `openvpn-${root.dataset.logs.split('/').at(-3)}.log`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60000);
      ui('progress').textContent = `${size} bytes · original output only`;
    } catch {
      if (!stopped) ui('progress').textContent = download.signal.aborted ? 'Download canceled.' :
        'Download interrupted or history changed. Retry to get the current log.';
    } finally {
      download = null;
      ui('export').textContent = 'Download original log';
      controls();
    }
  };
  controls();
  load('tail');
})();
