# Catálogo de detecciones sintéticas

El motor procesa observaciones pasivas inventadas. No reproduce técnicas, inicia procesos, envía tráfico ni cambia usuarios o privilegios. Ninguna regla confirma por sí sola un incidente.

| Regla | Fuente y condición de laboratorio | Caso que no alerta | Qué revisar |
|---|---|---|---|
| AUTH-001 | Fallos repetidos y luego éxito para la misma cuenta y ámbito dentro de la ventana. | Un solo fallo antes de un acceso válido. | [Ficha de autenticación](AUTH-001.md). |
| IAM-001 | Alta en el grupo ficticio protegido sin solicitud registrada. | La misma alta con solicitud. | Historial de membresía y autorización. |
| PROC-001 | Un iniciador conocido registra una aplicación hija no contemplada en la línea base ficticia. | Aplicación aprobada para ese iniciador. | Inventario y cambios a la línea base. |
| FILE-001 | Cambio en un recurso etiquetado como crítico sin solicitud. | Cambio en el mismo recurso con solicitud. | Versión y aprobación del cambio. |
| NET-001 | Observación de una conexión observada o permitida de un servicio conocido a un destino fuera de su lista. | Destino previsto o conexión bloqueada. | Alcance documentado del servicio. |
| PRIV-001 | La sesión cambia de nivel usuario a administrador sin aprobación. | Cambio de nivel aprobado. | Registro de autorizaciones. |

Cada observación requiere identificador, fecha con zona horaria, ámbito, sujeto ficticio, tipo, marca sintética y atributos tipados del evento. No admite nombres reales, credenciales, comandos ni tráfico de red en los fixtures. La línea base es deliberadamente pequeña; desconocer un servicio o iniciador no basta para clasificarlo como anómalo. Los resultados miden cobertura de estos escenarios, no efectividad en producción.
