'use strict';
const busca = document.getElementById('busca');
if (busca) {
  const limpa = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  busca.addEventListener('input', () => {
    const q = limpa(busca.value);
    document.querySelectorAll('aside nav a, .tile').forEach(a => { a.hidden = !limpa(a.textContent).includes(q); });
    document.querySelectorAll('.grupo').forEach(g => { g.hidden = !g.querySelector('.tile:not([hidden])'); });
  });
  busca.addEventListener('keydown', e => {
    if (e.key === 'Enter') { const a = document.querySelector('.tile:not([hidden]), aside nav a:not([hidden])'); if (a) a.click(); }
  });
  document.addEventListener('keydown', e => {
    if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) { e.preventDefault(); busca.focus(); }
  });
}
document.addEventListener('submit', e => {
  const m = (e.submitter && e.submitter.dataset.confirma) || e.target.dataset.confirma;
  if (m && !confirm(m)) e.preventDefault();
});
document.addEventListener('change', e => { if ('auto' in e.target.dataset) e.target.form.submit(); });
document.addEventListener('click', e => {
  if (!('gerar' in e.target.dataset)) return;
  const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789', campo = e.target.parentNode.querySelector('input');
  let s = '';
  while (s.length < 18) { const n = crypto.getRandomValues(new Uint8Array(1))[0]; if (n < 224) s += abc[n % 56]; }
  campo.type = 'text'; campo.value = s; campo.select();
});
