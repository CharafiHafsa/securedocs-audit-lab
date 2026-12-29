const $ = s => document.querySelector(s), form = $('#doc'), login = $('#login');
let me = JSON.parse(sessionStorage.getItem('me') || 'null'), view = 'mine', editing = null, signup = false;
const say = t => { $('#msg').textContent = t; setTimeout(() => $('#msg').textContent = '', 4000); };

async function api(path, method = 'GET', body) {
  const headers = {};
  if (me) headers.Authorization = 'Bearer ' + me.token;
  if (body && !(body instanceof FormData)) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(body); }
  const r = await fetch('/api' + path, { method, headers, body });
  if (r.status === 401 && me) {
    clearSession();
    say('Session expirée, reconnectez-vous');
    throw new Error('401');}
  if (r.ok && path.endsWith('/file')) return r.blob();
  const text = await r.text();
  let data = null; try { data = JSON.parse(text); } catch {}
  if (!r.ok) { say(data?.message || 'Demande refusée (' + r.status + ')'); throw new Error(r.status); }
  return data;
}
function el(tag, text, cls) {
  const n = document.createElement(tag); n.textContent = text; if (cls) n.className = cls; return n;
}
function button(text, action, cls = 'ghost') { const b = el('button', text, cls); b.onclick = action; return b; }
const size = n => n > 1048576 ? (n / 1048576).toFixed(1) + ' Mo' : Math.ceil(n / 1024) + ' Ko';

function row(tag, title, sub, actions = []) {
  const li = el('li', ''), info = el('div', '', 'info'), name = el('b', ''), box = el('div', '', 'actions');
  // C-02 - Prevent stored XSS
  name.textContent = title; info.append(name, el('small', sub)); box.append(...actions); li.append(el('span', tag, 'tag'), info, box);
  return li;
}
async function load() {
  const mine = view === 'mine';
  document.querySelectorAll('nav button').forEach(b => b.classList.toggle('on', b.dataset.view === view));
  $('#title').textContent = $('nav .on').textContent;
  $('#q').hidden = $('#add').hidden = !mine;
  const data = await api(mine ? '/resources?q=' + encodeURIComponent($('#q').value) : '/admin/' + view);
  let rows;
  if (view === 'stats') rows = [row('U', data.utilisateurs, 'Utilisateurs'), row('D', data.documents, 'Documents'), row('Mo', size(data.octets), 'Stockage utilisé')];
  else if (view === 'users') rows = data.map(u => row(u.role, u.name, u.email + ', identifiant ' + u.id));
  else rows = data.map(d => row(d.type.toUpperCase(), d.name,
    [size(d.size), new Date(d.createdAt).toLocaleDateString('fr'), mine ? d.description : d.owner].filter(Boolean).join(', '),
    mine ? [button('Télécharger', () => download(d)), button('Modifier', () => open_(d)), button('Supprimer', () => remove(d, '/resources/'), 'danger')]
         : [button('Supprimer', () => remove(d, '/admin/resources/'), 'danger')]));
  $('#list').replaceChildren(...rows);
  if (!rows.length) $('#list').append(el('li', 'Aucun document. Ajoutez votre premier fichier.'));
}
async function download(d) {
  const a = el('a', ''); a.href = URL.createObjectURL(await api('/resources/' + d.id + '/file'));
  a.download = d.name; a.click(); URL.revokeObjectURL(a.href);
}
async function remove(d, base) {
  if (!confirm('Supprimer « ' + d.name + ' » ?')) return;
  await api(base + d.id, 'DELETE'); say('Document supprimé'); load();
}
function open_(d) {
  editing = d; form.reset();
  $('#boxTitle').textContent = d ? 'Modifier les informations' : 'Ajouter un document';
  $('#fileField').hidden = !!d; $('#rename').hidden = !d;
  form.elements.file.required = !d; form.elements.name.required = !!d;
  if (d) { form.elements.name.value = d.name; form.elements.description.value = d.description || ''; }
  $('#box').showModal();
}
form.onsubmit = async e => {
  e.preventDefault();
  const f = new FormData(form);
  if (editing) await api('/resources/' + editing.id, 'PUT', { name: f.get('name'), description: f.get('description') });
  else { f.delete('name'); await api('/resources', 'POST', f); }
  $('#box').close(); say('Document enregistré'); load();
};
function show() {
  $('#auth').hidden = !!me; $('#app').hidden = !me; login.reset(); $('#list').replaceChildren(); $('#box').close();
  if (!me) return;
  view = 'mine'; $('#who').textContent = me.email;
  document.querySelectorAll('.admin').forEach(b => b.hidden = me.role !== 'ADMIN');
  load();
}
function clearSession() {
    sessionStorage.removeItem('me');
    me = null;
    show();
}

// SEC-010-C - Revoke JWT on logout
async function logout() {
    let confirmed = !me;

    try {
        if (me) {
            const response = await fetch('/api/auth/logout', {
                method: 'POST',
                headers: {
                    Authorization: 'Bearer ' + me.token
                }
            });

            confirmed = response.status === 204
                || response.status === 401;
        }
    } catch (error) {
        console.error("Erreur de deconnexion");
    } finally {
        clearSession();

        if (!confirmed) {
            say("Deconnexion locale uniquement : revocation non confirmee");
        }
    }
}
login.onsubmit = async e => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(login));
  if (signup) { await api('/auth/register', 'POST', data); $('#mode').click(); say('Compte créé. Connectez-vous.'); return; }
  me = await api('/auth/login', 'POST', data); sessionStorage.setItem('me', JSON.stringify(me)); show();
};
$('#mode').onclick = () => {
  signup = !signup; $('#nameField').hidden = !signup; login.elements.name.required = signup;
  $('#submit').textContent = signup ? 'Créer mon compte' : 'Se connecter';
  $('#mode').textContent = signup ? "J'ai déjà un compte" : 'Créer un compte';
};
document.querySelectorAll('nav button').forEach(b => b.onclick = () => { view = b.dataset.view; load(); });
$('#add').onclick = () => open_(null);
$('#cancel').onclick = () => $('#box').close();
$('#q').oninput = () => load();
$('#logout').onclick = logout;
show();
