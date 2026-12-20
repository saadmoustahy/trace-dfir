"use strict";
const endpoint = "http://127.0.0.1:8767";
const startButton = document.getElementById("examine");
const statusText = document.getElementById("pc-status");
const help = document.getElementById("pc-help");
const periods = document.querySelectorAll(".period button");
let hours = 24;
let timer;
let running = false;
let ready = false;
let pending = false;
for (const button of periods) {
  button.onclick = () => {
    hours = Number(button.dataset.hours);
    for (const other of periods) other.setAttribute("aria-pressed", String(button === other));
  };
}

async function request(path, options = {}) {
  const result = await fetch(endpoint + path, {
    cache: "no-store", redirect: "error", credentials: "omit",
    signal: AbortSignal.timeout(4500), ...options
  });
  if (!result.ok && result.status !== 409) throw new Error("Lanceur inaccessible");
  return result.json();
}

async function refresh(start = false) {
  if (pending) return;
  pending = true;
  clearTimeout(timer);
  startButton.disabled = true;
  const show = start && ready;
  if (start) statusText.textContent = show ? "Ouverture du rapport…" : "Démarrage de l’examen…";
  let online = false;
  try {
    let state = await request("/status");
    if (show ? state.ready : start && !state.busy) {
      state = await request(show ? "/show" : "/examine/" + hours, {
        method: "POST", headers: {"X-Trace-Session": state.token}
      });
    }
    online = true;
    help.hidden = true;
    ready = Boolean(state.ready);
    statusText.textContent = ready ? "Rapport prêt dans une fenêtre privée. Ferme-la pour terminer la session."
      : state.busy ? "Lecture et analyse des journaux de ce PC…"
      : state.failed ? "Ouverture impossible. Vérifie que Python avec Tk est installé."
      : running ? "Session terminée. Aucun rapport enregistré." : "Prêt";
    running = state.busy;
  } catch {
    statusText.textContent = "Lanceur déconnecté";
    help.hidden = false;
  } finally {
    pending = false;
    startButton.disabled = !online || (running && !ready);
    startButton.textContent = ready && online ? "Afficher le rapport"
      : running && online ? "Examen en cours…" : "Examiner mon PC";
    for (const button of periods) button.disabled = running && online;
    timer = setTimeout(() => refresh(), running || !online ? 3000 : 30000);
  }
}
startButton.onclick = () => refresh(true);
document.getElementById("retry").onclick = () => refresh();
refresh();
