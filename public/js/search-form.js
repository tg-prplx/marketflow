(() => {
  const form = document.getElementById('searchForm');
  if (!form) return;

  const qInput = document.getElementById('qInput');
  const countryInput = document.getElementById('countryInput');
  const cityInput = document.getElementById('cityInput');
  const categoryInput = document.getElementById('searchCategory');
  const subcategoryInput = document.getElementById('searchSubcategory');
  const minPriceInput = document.getElementById('minPriceInput');
  const maxPriceInput = document.getElementById('maxPriceInput');
  const recentWrap = document.getElementById('recentSearches');
  const saveSearchBtn = document.getElementById('saveSearchBtn');
  const quickIntents = document.getElementById('quickIntents');
  const autoFields = [countryInput, cityInput, categoryInput, subcategoryInput, minPriceInput, maxPriceInput].filter(Boolean);
  const dirty = new Set();
  const LS_KEY = 'mkptls_recent_searches_v1';

  autoFields.forEach((field) => {
    const initial = field.value;
    field.dataset.initialValue = initial;
    const markDirty = (event) => {
      if (event && event.isTrusted === false) return;
      if (field.value !== field.dataset.initialValue) dirty.add(field.name);
    };
    field.addEventListener('input', markDirty);
    field.addEventListener('change', markDirty);
  });

  const initialQuery = (qInput?.value || '').trim();
  form.addEventListener('submit', () => {
    const changedQuery = (qInput?.value || '').trim() !== initialQuery;
    if (!changedQuery) return;
    autoFields.forEach((field) => {
      if (!dirty.has(field.name)) field.value = '';
    });
  });

  function readRecent() {
    try {
      const parsed = JSON.parse(localStorage.getItem(LS_KEY) || '[]');
      if (!Array.isArray(parsed)) return [];
      return parsed.filter((item) => item && typeof item.q === 'string' && item.q.trim());
    } catch (_) {
      return [];
    }
  }

  function writeRecent(items) {
    localStorage.setItem(LS_KEY, JSON.stringify(items.slice(0, 6)));
  }

  function currentSearchPayload() {
    return {
      q: (qInput?.value || '').trim(),
      city: (cityInput?.value || '').trim(),
      category: (categoryInput?.value || '').trim(),
      subcategory: (subcategoryInput?.value || '').trim(),
      minPrice: (minPriceInput?.value || '').trim(),
      maxPrice: (maxPriceInput?.value || '').trim(),
      sort: (form.querySelector('select[name="sort"]')?.value || '').trim(),
    };
  }

  function applySearchPayload(payload) {
    if (!payload) return;
    if (qInput) qInput.value = payload.q || '';
    if (cityInput) cityInput.value = payload.city || '';
    if (categoryInput) categoryInput.value = payload.category || '';
    if (subcategoryInput) subcategoryInput.value = payload.subcategory || '';
    if (minPriceInput) minPriceInput.value = payload.minPrice || '';
    if (maxPriceInput) maxPriceInput.value = payload.maxPrice || '';
    const sort = form.querySelector('select[name="sort"]');
    if (sort && payload.sort) sort.value = payload.sort;
  }

  function renderRecent() {
    if (!recentWrap) return;
    const items = readRecent();
    if (!items.length) {
      recentWrap.hidden = true;
      recentWrap.innerHTML = '';
      return;
    }
    recentWrap.hidden = false;
    recentWrap.innerHTML = '';

    const title = document.createElement('div');
    title.className = 'row-inline muted';
    const titleIcon = document.createElement('i');
    titleIcon.className = 'bi bi-clock-history icon';
    title.appendChild(titleIcon);
    title.append(document.createTextNode('Недавние поиски'));

    const intents = document.createElement('div');
    intents.className = 'quick-intents';

    items.forEach((item, idx) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'intent-chip';
      btn.dataset.recentIndex = String(idx);
      btn.textContent = item.q;
      intents.appendChild(btn);
    });

    recentWrap.appendChild(title);
    recentWrap.appendChild(intents);
    recentWrap.querySelectorAll('[data-recent-index]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const index = Number(btn.dataset.recentIndex);
        const chosen = readRecent()[index];
        if (!chosen) return;
        applySearchPayload(chosen);
        form.requestSubmit();
      });
    });
  }

  saveSearchBtn?.addEventListener('click', () => {
    const payload = currentSearchPayload();
    if (!payload.q) return;
    const items = readRecent().filter((item) => item.q !== payload.q);
    items.unshift(payload);
    writeRecent(items);
    renderRecent();
    saveSearchBtn.classList.add('saved');
    saveSearchBtn.innerHTML = '<i class="bi bi-bookmark-check icon"></i>Сохранено';
    setTimeout(() => {
      saveSearchBtn.classList.remove('saved');
      saveSearchBtn.innerHTML = '<i class="bi bi-bookmark-plus icon"></i>Сохранить поиск';
    }, 1400);
  });

  quickIntents?.querySelectorAll('[data-query]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const query = btn.dataset.query || '';
      if (!query) return;
      if (qInput) qInput.value = query;
      dirty.clear();
      autoFields.forEach((field) => { field.dataset.initialValue = field.value; });
      form.requestSubmit();
    });
  });

  form.addEventListener('submit', () => {
    const payload = currentSearchPayload();
    if (!payload.q) return;
    const items = readRecent().filter((item) => item.q !== payload.q);
    items.unshift(payload);
    writeRecent(items);
  });

  renderRecent();

  document.querySelectorAll('.clickable-card').forEach((card) => {
    card.addEventListener('click', (event) => {
      if (event.target.closest('a, button, input, select, textarea, form, label')) return;
      const href = card.dataset.href;
      if (href) window.location.href = href;
    });
  });
})();
