const $ = id => document.getElementById(id);
let dossier, selection, source;
const ech = texte => String(texte).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const etiquette = vote => vote === 'habituel' ? 'Habituel' : 'À vérifier';
const appareil = n => Number(n) ? 'Nouveau' : 'Connu';
const cle = s => 'trace:' + dossier.sha256 + ':' + s.id;
function fiche(s) {
  try { return JSON.parse(localStorage.getItem(cle(s))) || {}; }
  catch { return {}; }
}
function badge(s) {
  const couleur = s.priorite === 'Haute' ? 'high' : s.motifs.length ? 'warn' : '';
  return `<span class="badge ${couleur}">${s.priorite}</span>`;
}
function preuve(s) {
  const [echecs, nouveau] = s.profil;
  const succes = s.evenements.some(e => e.resultat === 'succes');
  const conseil = !s.motifs.length ? 'Aucun signal selon ces deux critères.'
    : succes ? 'Priorité haute car une connexion a réussi. Vérifie avec le titulaire si elle est légitime.'
    : 'Vérifie le contexte des échecs et les autres sessions liées.';
  return `<div class="row"><h2>${ech(s.compte)} · Session ${ech(s.id)}</h2>${badge(s)}</div>
  <p class="muted">${ech(s.ip || 'IP absente')} · ${nouveau?'Nouvel appareil':'Appareil connu'} · ${echecs} échec(s)</p>
  <div class="reason"><strong>${s.motifs.join(' · ') || 'Profil habituel'}</strong><p>${conseil}</p></div>
  <h3>Chronologie</h3><div class="timeline">${s.evenements.map(e => {
    const ok = e.resultat === 'succes';
    return `<div class="event ${ok?'ok':''}">${e.heure}<b>${ok?'Succès':'Échec'}</b></div>`;
  }).join('')}</div>
  <h3>Vote du modèle KNN · ${etiquette(s.vote)}</h3>
  <p class="muted">Profil (${s.profil.join(', ')}). On additionne les écarts sur les échecs et l’appareil (connu = 0, nouveau = 1). Les trois exemples les plus proches votent.</p>
  <table><thead><tr><th>Échecs</th><th>Appareil</th><th>Distance</th><th>Vote</th></tr></thead>
  <tbody>${s.voisins.map(v=>`<tr><td>${v.echecs}</td><td>${appareil(v.nouvel_appareil)}</td><td>${v.distance}</td><td>${etiquette(v.classe)}</td></tr>`).join('')}</tbody></table>`;
}
function afficher() {
  if (!dossier) return;
  const filtre = $('filtre').value;
  const terme = $('recherche').value.trim().toLowerCase();
  const visibles = dossier.sessions.filter(s =>
    (filtre === 'Clôturées' ? fiche(s).ferme : !filtre || s.priorite === filtre) &&
    (terme.startsWith('ip:') ? s.ip === terme.slice(3) :
      [s.compte,s.ip,s.id].some(v => v.toLowerCase().includes(terme))));
  if (!visibles.includes(selection)) selection = visibles[0];
  $('liste').replaceChildren();
  for (const s of visibles) {
    const bouton = document.createElement('button');
    bouton.className = 'session' + (selection === s ? ' active' : '');
    bouton.innerHTML = `<span>${ech(s.compte)}${fiche(s).ferme?' ✓':''}<small>${s.evenements[0].heure} · ${ech(s.ip || 'Session '+s.id)}</small></span>${badge(s)}`;
    bouton.onclick = () => { selection=s; afficher(); };
    $('liste').append(bouton);
  }
  const s = selection;
  if (!s) { $('detail').textContent='Aucune session pour cette recherche.'; return; }
  $('detail').innerHTML = preuve(s) + `
    <div class="row"><h3>Notes d’enquête</h3><small>Sur ce navigateur uniquement</small></div>
    <textarea id="note" aria-label="Notes d’enquête" maxlength="3000" placeholder="Consigne tes observations…"></textarea>
    <div class="row"><button id="fermer">${fiche(s).ferme?'Rouvrir':'Clôturer'} la session</button>
    ${s.ip?'<button id="lier">Voir les sessions de cette IP</button>':''}<small id="etat" role="status"></small></div>`;
  $('note').value = fiche(s).note || '';
  function enregistrer(ferme) {
    try {
      localStorage.setItem(cle(s), JSON.stringify({note:$('note').value, ferme}));
      $('etat').textContent = 'Enregistré';
      return true;
    } catch { $('etat').textContent = 'Enregistrement impossible'; return false; }
  }
  $('note').oninput = () => enregistrer(!!fiche(s).ferme);
  $('fermer').onclick = () => { if (enregistrer(!fiche(s).ferme)) afficher(); };
  if (s.ip) $('lier').onclick = () => { $('filtre').value=''; $('recherche').value='ip:'+s.ip; afficher(); };
}
let requete = 0;
async function charger(fichier) {
  const numero = ++requete;
  $('erreur').textContent = '';
  try {
    if (fichier && fichier.size > 1000000) throw Error('Maximum 1 Mo.');
    const corps = fichier || await (await fetch('/scenario.csv')).blob();
    const reponse = await fetch('/analyse', {method:'POST', body:corps});
    const data = await reponse.json();
    if (numero !== requete) return;
    if (!reponse.ok) throw Error(data.erreur);
    dossier = data;
    source = fichier ? fichier.name : 'Scénario fictif · scenario.csv';
    $('source').textContent = source;
    $('empreinte').textContent = 'SHA-256 · ' + dossier.sha256;
    $('recherche').value = $('filtre').value = '';
    const sessions = data.sessions;
    const stats = [['Événements', sessions.reduce((n,s)=>n+s.evenements.length,0)],
      ['Sessions', sessions.length], ['Sessions signalées', sessions.filter(s=>s.motifs.length).length],
      ['Priorité haute', sessions.filter(s=>s.priorite==='Haute').length]];
    $('stats').innerHTML = stats.map(([nom,n])=>`<div>${nom}<b>${n}</b></div>`).join('');
    $('rapport').disabled = false;
    afficher();
  } catch (e) { if (numero===requete) $('erreur').textContent='Import impossible. '+e.message; }
}
$('rapport').onclick = () => {
  const html = `<!doctype html><html lang="fr"><meta charset="utf-8"><title>Rapport DFIR</title>
    <style>body{max-width:850px;margin:auto;padding:24px;font:16px/1.5 sans-serif;color:#18304a;overflow-wrap:anywhere}
    section{border-top:2px solid #16786a;margin-top:25px;break-inside:avoid}td,th{padding:3px 12px;text-align:left}
    .timeline{display:flex;flex-wrap:wrap;gap:12px}.event b{margin-left:6px}pre{white-space:pre-wrap}</style>
    <h1>Rapport d’enquête DFIR</h1>${ech(source)} · ${new Date().toISOString()}<p>SHA-256 · ${dossier.sha256}</p>
    <p>Toutes les sessions. Une alerte appelle une vérification humaine. Le KNN utilise dix exemples fictifs par défaut. La règle IP signale les échecs sur au moins trois comptes distincts dans le fichier et marque toutes les sessions de cette IP.</p>
    ${dossier.sessions.map(s=>`<section>${preuve(s)}<h3>${fiche(s).ferme?'Clôturée':'Ouverte'}</h3><pre>${ech(fiche(s).note || 'Sans note')}</pre></section>`).join('')}</html>`;
  const lien = document.createElement('a');
  lien.href = URL.createObjectURL(new Blob([html], {type:'text/html'}));
  lien.download = 'enquete-'+dossier.sha256.slice(0,10)+'.html';
  lien.click();
  setTimeout(()=>URL.revokeObjectURL(lien.href), 5000);
};
$('recherche').oninput = $('filtre').onchange = afficher;
$('demo').onclick = () => charger();
$('importer').onclick = () => $('fichier').click();
$('fichier').onchange = e => { if(e.target.files[0]) charger(e.target.files[0]); e.target.value=''; };
charger();
