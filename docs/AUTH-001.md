# AUTH-001 · Fallos de autenticación seguidos de un éxito

**Estado:** experimental. **Fuente:** lote local JSONL de eventos ficticios. **Hipótesis:** un éxito tras varios fallos de una misma identidad merece revisión, pero también puede ser un error seguido de un acceso legítimo.

## Esquema

Cada línea admite exclusivamente event_id, timestamp (ISO 8601 con zona), scope, account, outcome (failure o success) y synthetic (true). Usa identificadores ficticios. No se importan contraseñas, tokens, IP ni registros reales. Se leen hasta 10 000 líneas de hasta 4 096 caracteres por línea.

- La clave de correlación es ámbito y cuenta; distintas cuentas o ámbitos no se mezclan.
- Se cuentan fallos anteriores al éxito. El límite inferior de la ventana es inclusivo; un fallo en el mismo instante que el éxito no cuenta porque no prueba precedencia.
- Las observaciones duplicadas se ignoran en el mismo ámbito; un ID reutilizado con otros datos se rechaza.
- Cualquier éxito cierra esa secuencia, incluso si no se cruza el umbral. La alerta devuelve IDs, horas y resultados para reconstruirla.

## Triage

1. Confirmar el orden y que los eventos pertenecen a la misma identidad y ámbito.
2. Verificar la ventana de correlación y descartar duplicados y discrepancias de zona horaria.
3. Documentar la hipótesis y qué evidencia faltaría para descartar un acceso legítimo. El laboratorio no se conecta a fuentes externas ni modifica cuentas.

## Validación

Positivo: tres fallos y un éxito posterior en una cuenta ficticia. Negativo: un solo fallo seguido de un éxito. Las pruebas cubren también ventanas, empates, repetición de alertas, separación entre ámbitos, duplicados y entrada inválida.
