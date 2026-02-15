(() => {
  const thumbs = Array.from(document.querySelectorAll('.thumb-img'));
  const mainImage = document.getElementById('mainOfferImage');
  const viewer = document.getElementById('imageViewer');
  if (!mainImage || !viewer) return;

  const viewerImage = document.getElementById('viewerImage');
  const closeBtn = document.getElementById('viewerClose');
  const prevBtn = document.getElementById('viewerPrev');
  const nextBtn = document.getElementById('viewerNext');

  const images = thumbs.length ? thumbs.map((el) => el.dataset.fullSrc) : [mainImage.src];
  let index = 0;
  if (images.length && viewerImage) {
    viewerImage.src = images[0];
  }

  function setMain(src) {
    mainImage.src = src;
    index = images.indexOf(src);
    thumbs.forEach((thumb) => thumb.classList.toggle('active', thumb.dataset.fullSrc === src));
  }

  function openViewer(i) {
    if (!images.length) return;
    index = i;
    if (index < 0 || index >= images.length) index = 0;
    viewer.hidden = false;
    viewerImage.src = images[index];
    document.body.style.overflow = 'hidden';
  }

  function closeViewer() {
    viewer.hidden = true;
    document.body.style.overflow = '';
  }

  thumbs.forEach((thumb, i) => {
    thumb.addEventListener('click', () => setMain(thumb.dataset.fullSrc));
    thumb.addEventListener('dblclick', () => openViewer(i));
  });

  mainImage.addEventListener('click', () => openViewer(index < 0 ? 0 : index));
  prevBtn?.addEventListener('click', () => {
    index = (index - 1 + images.length) % images.length;
    viewerImage.src = images[index];
  });
  nextBtn?.addEventListener('click', () => {
    index = (index + 1) % images.length;
    viewerImage.src = images[index];
  });
  closeBtn?.addEventListener('click', closeViewer);
  viewer.addEventListener('click', (e) => {
    if (e.target === viewer) closeViewer();
  });
  document.addEventListener('keydown', (e) => {
    if (viewer.hidden) return;
    if (e.key === 'Escape') closeViewer();
    if (e.key === 'ArrowLeft') prevBtn?.click();
    if (e.key === 'ArrowRight') nextBtn?.click();
  });
})();
