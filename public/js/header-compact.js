(() => {
  const header = document.querySelector('.topbar');
  if (!header) return;

  let lastY = window.scrollY || 0;
  let ticking = false;
  const downThreshold = 70;
  const upThreshold = 24;

  function applyState() {
    const y = window.scrollY || 0;
    const scrollingDown = y > lastY;

    if (y <= upThreshold) {
      header.classList.remove('compact');
    } else if (scrollingDown && y >= downThreshold) {
      header.classList.add('compact');
    } else if (!scrollingDown && y <= downThreshold) {
      header.classList.remove('compact');
    }

    lastY = y;
    ticking = false;
  }

  window.addEventListener('scroll', () => {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(applyState);
  }, { passive: true });

  applyState();
})();
