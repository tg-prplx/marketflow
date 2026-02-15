(() => {
  const wrap = document.querySelector('.chat-wrap');
  if (!wrap) return;

  const offerId = Number(wrap.dataset.offerId);
  const peerId = Number(wrap.dataset.peerId);
  const username = wrap.dataset.username;
  const currentUserId = Number(wrap.dataset.userId);

  const socket = io();
  socket.emit('chat:join', { offerId, peerId });
  const csrfToken = window.__CSRF_TOKEN || '';

  const form = document.getElementById('chatForm');
  const messages = document.getElementById('messages');
  const textarea = form.querySelector('textarea[name="body"]');
  const chatImageInput = document.getElementById('chatImageInput');
  const attachmentPanel = document.getElementById('chatAttachmentPanel');
  const attachmentThumb = document.getElementById('chatAttachmentThumb');
  const attachmentName = document.getElementById('chatAttachmentName');
  const attachmentSize = document.getElementById('chatAttachmentSize');
  const attachmentRemove = document.getElementById('chatAttachmentRemove');
  let previewUrl = '';

  function formatFileSize(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function clearAttachmentPanel() {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = '';
    if (attachmentPanel) attachmentPanel.hidden = true;
    if (attachmentThumb) {
      attachmentThumb.removeAttribute('src');
    }
    if (attachmentName) attachmentName.textContent = 'Вложение';
    if (attachmentSize) attachmentSize.textContent = '';
  }

  function appendMessage({ senderName, body, senderId, createdAt, messageType, imageUrl }) {
    const div = document.createElement('div');
    const mine = senderName === username || Number(senderId) === currentUserId;
    div.className = `msg msg-enter ${mine ? 'mine' : ''}`;
    const bubble = document.createElement('div');
    bubble.className = 'bubble';

    const meta = document.createElement('div');
    meta.className = 'msg-meta';
    meta.textContent = `${senderName || ''}${createdAt ? ` · ${createdAt}` : ''}`;
    bubble.appendChild(meta);

    if (messageType === 'image' && imageUrl) {
      const img = document.createElement('img');
      img.className = 'chat-image';
      img.alt = 'chat image';
      img.src = imageUrl;
      bubble.appendChild(img);
    } else {
      const text = document.createElement('div');
      text.textContent = body || '';
      bubble.appendChild(text);
    }

    div.appendChild(bubble);
    messages.appendChild(div);
    setTimeout(() => div.classList.remove('msg-enter'), 320);
    messages.scrollTop = messages.scrollHeight;
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = form.body.value.trim();
    const file = chatImageInput?.files?.[0];
    if (!body && !file) return;

    if (file) {
      const fd = new FormData();
      fd.append('image', file);
      const imageResponse = await fetch(`/chats/${offerId}/${peerId}/image`, {
        method: 'POST',
        headers: csrfToken ? { 'x-csrf-token': csrfToken } : {},
        body: fd,
      });
      if (imageResponse.ok) {
        chatImageInput.value = '';
        clearAttachmentPanel();
      }
    }

    let response = { ok: true };
    if (body) {
      response = await fetch(`/chats/${offerId}/${peerId}/message`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(csrfToken ? { 'x-csrf-token': csrfToken } : {}),
        },
        body: JSON.stringify({ body })
      });
    }

    if (response.ok) {
      form.body.value = '';
    }
  });

  chatImageInput?.addEventListener('change', () => {
    const file = chatImageInput.files?.[0];
    if (!file) {
      clearAttachmentPanel();
      return;
    }
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = URL.createObjectURL(file);
    if (attachmentThumb) {
      attachmentThumb.src = previewUrl;
      attachmentThumb.alt = file.name || 'attachment preview';
    }
    if (attachmentName) attachmentName.textContent = file.name || 'Изображение';
    if (attachmentSize) attachmentSize.textContent = formatFileSize(file.size);
    if (attachmentPanel) attachmentPanel.hidden = false;
  });

  attachmentRemove?.addEventListener('click', () => {
    chatImageInput.value = '';
    clearAttachmentPanel();
  });

  socket.on('chat:new-message', (message) => {
    appendMessage(message);
  });

  textarea.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      form.requestSubmit();
    }
  });

  messages.scrollTop = messages.scrollHeight;
  clearAttachmentPanel();
})();
