"use strict";

const sets = JSON.parse(document.querySelector("#demo-data").textContent);
const filter = document.querySelector("#filter");
const counter = document.querySelector("#count");
const context = document.querySelector("#context");
const results = document.querySelector("#results");
const template = document.querySelector("#alert-card");
const controls = Array.from(document.querySelectorAll("[data-scenario]"));
const observations = {
  failure: "Autenticación fallida",
  success: "Autenticación exitosa",
  "identity.group_change": "Cambio de membresía",
  "process.start": "Inicio de proceso",
  "file.change": "Cambio de archivo",
  "network.connection": "Conexión observada",
  "privilege.session_change": "Cambio de privilegio de sesión",
};
const explanations = {
  base: "Lote de laboratorio con autenticación y cinco tipos de observaciones defensivas.",
  adapted: "Autenticación y muestras normalizadas de Wazuh/Sysmon y Suricata, sin instalar un SIEM.",
};
let current = "base";

function render() {
  const set = sets[current];
  const show = set.alerts.filter(alert => !filter.value || alert.rule === filter.value);
  context.textContent = explanations[current];
  const countLabel = show.length === 1 ? "alerta visible" : "alertas visibles";
  counter.textContent = set.events + " eventos · " + show.length + " " + countLabel + " de " + set.alerts.length;
  results.replaceChildren();
  for (const alert of show) {
    const fragment = template.content.cloneNode(true);
    fragment.querySelector(".rule").textContent = alert.rule;
    fragment.querySelector(".title").textContent = alert.title;
    fragment.querySelector(".why").textContent = alert.why;
    fragment.querySelector(".review").textContent = alert.review;
    for (const event of alert.evidence) {
      const row = document.createElement("tr");
      for (const value of [event.id, event.time, observations[event.type] || event.type]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      fragment.querySelector("tbody").append(row);
    }
    results.append(fragment);
  }
}

function selectScenario(scenario) {
  if (!Object.hasOwn(explanations, scenario)) return;
  current = scenario;
  for (const button of controls) button.setAttribute("aria-pressed", String(button.dataset.scenario === current));
  filter.replaceChildren(new Option("Todas las reglas", ""));
  for (const alert of sets[current].alerts) filter.append(new Option(alert.rule, alert.rule));
  render();
}

for (const button of controls) button.addEventListener("click", () => selectScenario(button.dataset.scenario));
filter.addEventListener("change", render);
selectScenario(current);
