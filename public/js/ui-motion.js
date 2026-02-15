(() => {
  const targets = Array.from(document.querySelectorAll(
    '.card, .list-item, .offer-card, .chat-wrap, .table-wrap, .section-title'
  ));
  if (!targets.length) return;

  targets.forEach((el, idx) => {
    if (el.classList.contains('reveal-init')) return;
    el.classList.add('reveal-init');
    el.style.transitionDelay = `${Math.min(idx * 12, 120)}ms`;
  });

  if (!('IntersectionObserver' in window)) {
    targets.forEach((el) => el.classList.add('in-view'));
    return;
  }

  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add('in-view');
      observer.unobserve(entry.target);
    });
  }, {
    rootMargin: '0px 0px 22% 0px',
    threshold: 0.03,
  });

  targets.forEach((el) => observer.observe(el));
})();
