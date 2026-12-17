// Login screen inside the SPA.
import { post } from './api.js';
import { $ } from './util.js';
import { LOGO } from './logo.js';

let wired = false;
export function showLogin(onSuccess) {
  $('#app').hidden = true;
  $('#login').hidden = false;
  $('#login-logo').innerHTML = LOGO; // static trusted markup
  if (wired) { wired = onSuccess; return; }
  wired = onSuccess;
  const form = $('#login-form'), err = $('#login-error'), btn = $('#login-submit');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = ''; btn.disabled = true; btn.textContent = 'AUTHENTICATING…';
    try {
      await post('api/login', { username: $('#login-user').value, password: $('#login-pass').value, remember: $('#login-remember').checked });
      $('#login-pass').value = '';
      $('#login').hidden = true;
      wired();
    } catch (ex) {
      err.textContent = ex.message || 'Login failed';
      form.classList.remove('shake'); void form.offsetWidth; form.classList.add('shake');
      $('#login-pass').select();
    } finally { btn.disabled = false; btn.textContent = 'AUTHENTICATE'; }
  });
}
