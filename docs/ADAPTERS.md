# Adaptadores de laboratorio sin SIEM

Este sprint normaliza archivos locales inventados con forma de Wazuh/Sysmon y Suricata EVE. No requiere instalar ni conectarse a un colector. Cada línea envuelve la observación de ejemplo con event_id, scope y synthetic: true; ese envoltorio es del laboratorio, no de los productos originales.

## Cadena reproducible

Desde la raíz del repo:

    python -m detection_lab.adapters wazuh-sysmon fixtures/wazuh-sysmon.jsonl > observations.jsonl
    python -m detection_lab.adapters suricata-eve fixtures/suricata-eve.jsonl >> observations.jsonl
    python -m detection_lab.triage --auth fixtures/authentication.jsonl --telemetry observations.jsonl --format markdown

Resultado esperado: cuatro observaciones normalizadas (dos por fuente), seis eventos de autenticación y tres alertas: AUTH-001, PROC-001 y NET-001. Es un ejemplo alternativo al lote de seis reglas; no pretende alimentar aún IAM, FILE ni PRIV desde estos formatos.

- **Wazuh/Sysmon:** admite únicamente Sysmon Process Create (evento 1). Extrae la hora y los nombres de imágenes ficticias, no las líneas de comando ni las rutas completas. [Wazuh, formato de eventos](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html) · [Microsoft, eventos Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).
- **Suricata:** admite registros EVE de flujo establecido con tráfico en ambas direcciones y únicamente los identificadores de red del ejemplo. Normaliza a «observado»: no atribuye una decisión al firewall. Las IP del ejemplo pasan a identificadores ficticios en el reporte. [Formato EVE de Suricata](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).
- **Sigma:** [PROC-001](../sigma/proc-001.yml) es un borrador experimental para creación de procesos, serializado como JSON compatible con YAML. La prueba de paridad evalúa sus selectores frente al mismo caso positivo y negativo que el motor Python. No se validó en un backend Sigma ni se instaló en un SIEM. AUTH-001 y su ventana de correlación no se sustituyen por esta regla de evento individual. [Especificación de reglas](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) · [Especificación de correlaciones](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html).
