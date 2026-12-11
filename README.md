# Detection Engineering Lab

Laboratorio defensivo y reproducible en Python: convierte eventos ficticios en alertas que explican qué observar y qué revisar. Funciona localmente, sin SIEM ni dependencias externas.

**[Abrir la demo interactiva](https://detection-lab-demo-0xstyx507.famouswallaby5.chatgpt.site/)**. Alterna escenarios, filtra por regla y abre la evidencia de una alerta. La demo lee resultados precalculados; no recibe archivos ni ejecuta detecciones en el navegador.

## Reproducir

Con Python 3.11 o 3.12, desde la raíz:

```bash
python -m detection_lab.triage --auth fixtures/authentication.jsonl --telemetry fixtures/telemetry.jsonl --format markdown
python -m unittest discover -s tests -v
python -m detection_lab.demo build-demo
python -m http.server 8000 --bind 127.0.0.1 --directory build-demo
```

El escenario principal procesa **16 eventos y 6 alertas**. El escenario con muestras de Wazuh/Sysmon y Suricata EVE procesa **10 eventos y 3 alertas**. El [catálogo de reglas](docs/RULES.md) describe casos positivos y negativos; la [guía de adaptadores](docs/ADAPTERS.md) explica cómo reproducir el segundo escenario.

La entrada está marcada expresamente como sintética. El laboratorio no recolecta registros reales ni activa acciones en infraestructura. La regla Sigma incluida es un borrador con prueba de paridad local, no una regla validada en producción.

## CloudOps local: rollback de un artefacto estático

El [laboratorio de Floci](labs/floci-artifact/) empaqueta la demo, verifica su SHA-256 en S3 emulado y restaura exactamente los bytes del respaldo tras introducir un objeto inválido. CloudWatch Logs emulado confirma las tres fases. No usa AWS ni cambia la demo publicada.
