(function () {
  var btn = document.querySelector('.nav-toggle'), nav = document.querySelector('.nav');
  if (btn && nav) btn.addEventListener('click', function () { var o = nav.classList.toggle('open'); btn.setAttribute('aria-expanded', o ? 'true' : 'false'); });
  var form = document.querySelector('form[action="/api/contact"]');
  if (!form) return;
  var params = new URLSearchParams(location.search), st = params.get('status');
  var ok = document.getElementById('form-success'), err = document.getElementById('form-error');
  if (st === 'success' && ok) { ok.style.display = 'block'; form.style.display = 'none'; ok.scrollIntoView({ block: 'center' }); }
  if (st === 'error' && err) { err.style.display = 'block'; err.scrollIntoView({ block: 'center' }); }
  var sel = form.querySelector('select[name="appraisal-purpose"]'), p = params.get('purpose');
  if (p && sel && sel.querySelector('option[value="' + p.replace(/[^a-z0-9-]/g, '') + '"]')) sel.value = p;
  var eff = document.getElementById('effective-date'); if (eff) eff.max = new Date().toISOString().slice(0, 10).replace(/^\d{4}/, function (y) { return String(+y + 1); });
  fetch('/api/form-token', { credentials: 'same-origin' }).then(function (r) { return r.json(); })
    .then(function (d) { var f = form.querySelector('input[name="form_token"]'); if (f && d && d.token) f.value = d.token; }).catch(function () {});
})();
