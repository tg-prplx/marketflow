(() => {
  const input = document.getElementById('avatarFileInput');
  const preview = document.getElementById('avatarPreview');
  if (!input || !preview) return;

  input.addEventListener('change', () => {
    const file = input.files && input.files[0];
    if (!file) return;
    const url = URL.createObjectURL(file);
    preview.src = url;
  });
})();
