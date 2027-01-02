// Built-in documentation (sentinel-docs) — modal with menu, search and content.
// The content is rendered by the server (docs_view.py), here only navigation.

let _docsSlug = 'index';
let _docsNavLang = null;
let _docsSearchTimer = null;

function _dEsc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function openDocs(slug, anchor) {
  const m = document.getElementById('docs-modal');
  if (!m) return;
  m.style.display = 'flex';
  const first = _docsNavLang === null;
  if (_docsNavLang !== currentLang) await _docsLoadMenu();
  // On a phone the menu slides out — show it on the first open without a specific
  // page, otherwise nobody will find it.
  const onPhone = window.innerWidth <= 768;
  await _docsOpen(slug || _docsSlug, anchor);
  if (onPhone && first && !slug) m.classList.add('docs-nav-open');
}

function closeDocs() {
  const m = document.getElementById('docs-modal');
  if (m) m.style.display = 'none';
  _docsToc?.disconnect();
  if (location.hash.startsWith('#docs/')) history.replaceState(null, '', location.pathname + location.search);
}

// Link to a chapter: #docs/<page>:<chapter> — can be shared and survives a reload.
// Colon, not slash: page names themselves contain a slash (sentinel/user_documentation).
function _docsHash(slug, anchor) {
  history.replaceState(null, '', `#docs/${slug}${anchor ? ':' + anchor : ''}`);
}

let _docsToc = null;
function _docsChapters(chapters) {
  const el = document.getElementById('docs-toc');
  _docsToc?.disconnect();
  if (!chapters || !chapters.length) { el.innerHTML = ''; el.style.display = 'none'; return; }
  el.style.display = '';
  el.innerHTML = `<details${window.innerWidth > 768 ? ' open' : ''}><summary>${_dEsc(t('docs_chapters'))}</summary><ul>`
    + chapters.map(k => `<li class="toc-l${k.level}"><a href="#" data-anchor="${_dEsc(k.id)}">${_dEsc(k.text)}</a></li>`).join('')
    + '</ul></details>';
  el.querySelectorAll('a[data-anchor]').forEach(a => a.addEventListener('click', ev => {
    ev.preventDefault();
    _docsJump(a.dataset.anchor);
  }));
  if (!window.IntersectionObserver) return;
  // Highlight the chapter that is currently at the top of the content.
  const links = new Map([...el.querySelectorAll('a[data-anchor]')].map(a => [a.dataset.anchor, a]));
  const visible = new Set();
  _docsToc = new IntersectionObserver(records => {
    records.forEach(z => z.isIntersecting ? visible.add(z.target.id) : visible.delete(z.target.id));
    const ted = chapters.map(k => k.id).find(id => visible.has(id));
    if (ted) links.forEach((a, id) => a.classList.toggle('active', id === ted));
  }, { root: document.getElementById('docs-content'), rootMargin: '0px 0px -70% 0px' });
  chapters.forEach(k => { const h = document.getElementById(k.id); if (h) _docsToc.observe(h); });
}

function _docsMenuToggle() {
  document.getElementById('docs-modal')?.classList.toggle('docs-nav-open');
}

async function _docsLoadMenu() {
  const el = document.getElementById('docs-nav');
  try {
    const r = await fetch(`/api/docs/nav?lang=${currentLang}`);
    const d = await r.json();
    _docsNavLang = currentLang;
    if (!d.available) {
      el.innerHTML = '';
      document.getElementById('docs-content').innerHTML =
        `<div class="docs-empty"><i class="fas fa-book"></i><p>${_dEsc(t('docs_missing'))}</p></div>`;
      return;
    }
    const node = u => u.children
      ? `<details open><summary>${_dEsc(u.title)}</summary>${u.children.map(node).join('')}</details>`
      : `<a href="#" class="docs-link" data-slug="${_dEsc(u.slug)}" onclick="_docsOpen(this.dataset.slug);return false;">${_dEsc(u.title)}</a>`;
    el.innerHTML = d.nav.map(node).join('');
  } catch (e) {
    el.innerHTML = `<div class="docs-empty">${_dEsc(t('docs_load_error'))}</div>`;
  }
}

// Back and forward inside the window (the browser's Back closes it, as every window).
const _docsPast = [], _docsNext = [];
function _docsHistoryButtons() {
  document.getElementById('docs-back').disabled = !_docsPast.length;
  document.getElementById('docs-forward').disabled = !_docsNext.length;
}
function _docsStep(from, to) {
  const page = from.pop();
  if (!page) return;
  const content = document.getElementById('docs-content');
  to.push({slug: _docsSlug, top: content.scrollTop});
  _docsOpen(page.slug, '', true).then(() => { content.scrollTop = page.top; });
  _docsHistoryButtons();
}
function _docsBack() { _docsStep(_docsPast, _docsNext); }
function _docsForward() { _docsStep(_docsNext, _docsPast); }

async function _docsOpen(slug, anchor, stepping) {
  const c = document.getElementById('docs-content');
  if (!stepping && slug && slug !== _docsSlug && c.querySelector('.docs-article')) {
    _docsPast.push({slug: _docsSlug, top: c.scrollTop});
    _docsNext.length = 0;
    _docsHistoryButtons();
  }
  _docsSlug = slug || 'index';
  document.getElementById('docs-modal')?.classList.remove('docs-nav-open');
  document.querySelectorAll('#docs-nav .docs-link').forEach(a => a.classList.toggle('active', a.dataset.slug === _docsSlug));
  try {
    const r = await fetch(`/api/docs/page?slug=${encodeURIComponent(_docsSlug)}&lang=${currentLang}`);
    if (!r.ok) throw new Error(r.status);
    const d = await r.json();
    const note = d.fallback ? `<div class="docs-lang-note"><i class="fa-solid fa-language"></i> ${_dEsc(t('docs_only_in', {lang: (d.lang || '').toUpperCase()}))}</div>` : '';
    c.innerHTML = `<article class="docs-article">${note}${d.html}</article>`;
    _docsDiagrams(c);
    _docsCopyButtons(c);
    _docsChapters(d.chapters);
    _docsHash(_docsSlug, anchor);
    document.getElementById('docs-title').textContent = d.title;
    c.querySelectorAll('a[data-doc]').forEach(a => a.addEventListener('click', ev => {
      ev.preventDefault();
      _docsOpen(a.dataset.doc, a.dataset.anchor);
    }));
    c.querySelectorAll('a[href^="#"]:not([data-doc])').forEach(a => a.addEventListener('click', ev => {
      ev.preventDefault();
      _docsJump(decodeURIComponent(a.getAttribute('href').slice(1)));
    }));
    c.querySelectorAll('a[href^="http"]').forEach(a => { a.target = '_blank'; a.rel = 'noopener'; });
    c.scrollTop = 0;
    if (anchor) _docsJump(anchor);
  } catch (e) {
    c.innerHTML = `<div class="docs-empty">${_dEsc(t('docs_load_error'))}</div>`;
  }
}

// The row of one kind of finding in the index of findings; a kind written with * covers all that start with it.
async function openFindingDocs(kind) {
  const modal = document.getElementById('docs-modal');
  if (modal) modal.style.zIndex = String(1 + Math.max(600, ...[...document.querySelectorAll('.modal-overlay')]
      .filter(x => x !== modal && getComputedStyle(x).display !== 'none')
      .map(x => parseInt(getComputedStyle(x).zIndex) || 0)));
  await openDocs('user/finding-index');
  const rows = [...document.querySelectorAll('#docs-content a[id^="k-"]')];
  const row = rows.find(a => a.id === 'k-' + kind) ||
      rows.find(a => a.id.endsWith('*') && ('k-' + kind).startsWith(a.id.slice(0, -1)));
  if (row) _docsJump(row.id);
}

function _docsJump(id) {
  const el = document.getElementById(id);
  if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  if (el) _docsHash(_docsSlug, id);
}

// A button on every block of code; diagrams are drawn instead.
function _docsCopyButtons(container) {
  container.querySelectorAll('pre > code:not(.language-mermaid)').forEach(code => {
    const wrap = document.createElement('div');
    wrap.className = 'docs-code';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'docs-copy';
    button.textContent = t('docs_copy');
    button.addEventListener('click', async () => {
      button.textContent = t(await _docsCopy(code.textContent) ? 'docs_copied' : 'docs_copy_failed');
      setTimeout(() => { button.textContent = t('docs_copy'); }, 1500);
    });
    code.parentElement.replaceWith(wrap);
    wrap.append(code.parentElement, button);
  });
}

async function _docsCopy(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) { /* plain http has no clipboard */ }
  const area = document.createElement('textarea');
  area.value = text;
  area.style.cssText = 'position:fixed;left:-9999px;top:0';
  document.body.appendChild(area);
  area.select();
  let done = false;
  try { done = document.execCommand('copy'); } catch (e) { /* refused */ }
  area.remove();
  return done;
}

// Printing while the window is open prints the page of the documentation only (style.css).
window.addEventListener('beforeprint', () => document.body.classList.toggle('docs-printing',
  document.getElementById('docs-modal')?.style.display === 'flex'));
window.addEventListener('afterprint', () => document.body.classList.remove('docs-printing'));

// Arrows choose a result, Enter opens it, Esc closes the list and leaves the documentation open.
function _docsSearchKey(e) {
  const box = document.getElementById('docs-results');
  if (box.style.display === 'none') return;
  const hits = [...box.querySelectorAll('.docs-hit')];
  const at = hits.findIndex(a => a.classList.contains('active'));
  if (e.key === 'Escape') box.style.display = 'none';
  else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && hits.length) {
    const next = e.key === 'ArrowDown' ? (at + 1) % hits.length : (at <= 0 ? hits.length : at) - 1;
    hits.forEach((a, i) => a.classList.toggle('active', i === next));
    hits[next].scrollIntoView({block: 'nearest'});
  } else if (e.key === 'Enter' && hits[at]) hits[at].click();
  else return;
  e.preventDefault();
  e.stopPropagation();
}
document.addEventListener('DOMContentLoaded', () => document.querySelector('.docs-search')?.addEventListener('keydown', _docsSearchKey));

function _docsSearch(q) {
  clearTimeout(_docsSearchTimer);
  const box = document.getElementById('docs-results');
  if ((q || '').trim().length < 2) { box.style.display = 'none'; box.innerHTML = ''; return; }
  _docsSearchTimer = setTimeout(async () => {
    try {
      const r = await fetch(`/api/docs/search?lang=${currentLang}&q=${encodeURIComponent(q.trim())}`);
      const d = await r.json();
      const words = q.trim().split(/\s+/).map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
      const wanted = new RegExp(`(${words.join('|')})`, 'gi');
      const highlight = s => s.split(wanted).map((part, i) => i % 2 ? `<mark>${_dEsc(part)}</mark>` : _dEsc(part)).join('');
      box.innerHTML = d.results.length
        ? d.results.map(x => `<a href="#" class="docs-hit" data-slug="${_dEsc(x.slug)}" data-h="${_dEsc(x.heading)}" data-anchor="${_dEsc(x.anchor)}">
             <b>${_dEsc(x.title)}</b>${x.heading && x.heading !== x.title ? ` › ${_dEsc(x.heading)}` : ''}
             <small>${highlight(x.snippet)}</small></a>`).join('')
        : `<div class="docs-empty">${_dEsc(t('docs_no_results'))}</div>`;
      box.style.display = 'block';
      box.querySelectorAll('.docs-hit').forEach(a => a.addEventListener('click', async ev => {
        ev.preventDefault();
        box.style.display = 'none';
        await _docsOpen(a.dataset.slug, a.dataset.anchor);
        if (a.dataset.anchor) return;
        const h = [...document.querySelectorAll('#docs-content h1,#docs-content h2,#docs-content h3')]
          .find(e => e.textContent.trim() === a.dataset.h);
        if (h) h.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }));
    } catch (e) { box.style.display = 'none'; }
  }, 250);
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && document.getElementById('docs-modal')?.style.display === 'flex') closeDocs();
});
document.addEventListener('sentinel:lang', () => {
  if (document.getElementById('docs-modal')?.style.display === 'flex') openDocs(_docsSlug);
});

// Opening from a link (#docs/page:chapter) after the page has loaded.
document.addEventListener('DOMContentLoaded', () => {
  const m = location.hash.match(/^#docs\/([A-Za-z0-9_\-\/]+)(?::([^:]+))?$/);
  if (!m) return;
  setTimeout(async () => {
    await openDocs(m[1]);
    if (m[2]) _docsJump(decodeURIComponent(m[2]));
  }, 300);
});


// ── Diagrams (Mermaid) ──────────────────────────────────────────────────────
// ```mermaid blocks are rendered by a local library (no internet). It is loaded
// only on a page that has a diagram — the library is large.
let _docsMermaid = null;
function _docsLoadMermaid() {
  if (_docsMermaid) return _docsMermaid;
  _docsMermaid = new Promise((ok, err) => {
    const s = document.createElement('script');
    s.src = '/static/vendor/mermaid-10.9.8.js';
    s.onload = () => {
      try {
        window.mermaid.initialize({startOnLoad: false, securityLevel: 'strict', theme: 'base',
          themeVariables: {primaryColor: '#e0ecff', primaryBorderColor: '#2563eb', primaryTextColor: '#1f2937',
                           lineColor: '#64748b', secondaryColor: '#ecfdf5', tertiaryColor: '#fff7ed',
                           fontFamily: 'inherit', fontSize: '14px'}});
        ok(window.mermaid);
      } catch (e) { err(e); }
    };
    s.onerror = err;
    document.head.appendChild(s);
  });
  return _docsMermaid;
}

async function _docsDiagrams(container) {
  const blocks = [...container.querySelectorAll('pre > code.language-mermaid')];
  if (!blocks.length) return;
  const nodes = blocks.map(code => {
    const div = document.createElement('div');
    div.className = 'mermaid docs-diagram';
    div.textContent = code.textContent;
    code.parentElement.replaceWith(div);
    return div;
  });
  try {
    const m = await _docsLoadMermaid();
    await m.run({nodes: nodes});
  } catch (e) {
    nodes.forEach(u => u.classList.add('docs-diagram-err'));
    console.error('Mermaid:', e);
  }
}
