// Toasts and the custom confirm modal.
import { h, $ } from './util.js';

export function toast(msg, { kind = 'info', title, ttl = 6000, icon } = {}) {
  const box = $('#toasts');
  const icons = { ban: '⚠', ok: '✔', err: '✖', info: 'ℹ' };
  const t = h('div', { class: 'toast ' + kind, role: 'status' },
    h('span', { class: 'ti' }, icon || icons[kind] || icons.info),
    h('div', { class: 'tb' }, title ? h('b', null, title) : null, h('span', null, msg)),
    h('button', { class: 'tx', 'aria-label': 'Dismiss', onclick: () => close() }, '×'));
  const close = () => { t.classList.add('out'); setTimeout(() => t.remove(), 300); };
  box.prepend(t);
  while (box.children.length > 5) box.lastChild.remove();
  setTimeout(close, ttl);
  return t;
}

export function confirmDialog({ title, body, confirmText = 'Confirm', cancelText = 'Cancel', danger = false, onConfirm }) {
  return new Promise((resolve) => {
    const host = $('#modal');
    const prev = document.activeElement;
    const done = (v) => {
      document.removeEventListener('keydown', onKey, true);
      host.hidden = true; host.replaceChildren(); prev?.focus?.(); resolve(v);
    };
    const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); done(false); } };
    const ok = h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), onclick: () => (onConfirm ? onConfirm(ok) : done(true)) }, confirmText);
    host.replaceChildren(h('div', { class: 'panel modal', role: 'alertdialog', 'aria-modal': 'true' },
      h('h3', { class: 'ptitle' }, title), h('div', { class: 'modal-body' }, body),
      h('div', { class: 'modal-act' }, h('button', { class: 'btn ghost', onclick: () => done(false) }, cancelText), ok)));
    host.onclick = (e) => { if (e.target === host) done(false); };
    host.hidden = false;
    document.addEventListener('keydown', onKey, true);
    ok.focus();
  });
}
