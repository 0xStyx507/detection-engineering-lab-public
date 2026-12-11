# Recuperar un artefacto estático en Floci

Desde la raíz del proyecto (Python 3.11+; Docker con Compose v2, `jq` y utilidades GNU):

```bash
bash labs/floci-artifact/run.sh
```

1. Empaqueta dos veces los mismos tres archivos de la demo sintética con orden y metadatos fijos. Los ZIP y sus manifiestos SHA-256 deben coincidir byte por byte.
2. Publica el ZIP en el objeto S3 `releases/current/demo.zip` y deja otra copia en un prefijo de respaldo que el ensayo no vuelve a escribir. Vuelve a leer el objeto y comprueba el digest de la compilación local.
3. Coloca un archivo **deliberadamente inválido** en el objeto `current` del emulador. Comprueba que la lectura obtuvo precisamente esos bytes y que la verificación SHA-256 falla. No es un rechazo preventivo ni una prueba de explotación.
4. Lee y valida el respaldo, lo escribe en `current` y vuelve a descargarlo. El SHA-256 y la comparación binaria deben confirmar que recuperó exactamente el artefacto anterior. Los tres marcadores de fase y digest se comprueban leyendo CloudWatch Logs emulado.

El laboratorio usa un proyecto Compose desechable, una red interna sin puertos publicados y Floci fijado por digest. Las peticiones usan solo el endpoint local dentro del contenedor y credenciales ficticias. La limpieza retira contenedor, red y volumen. No usa cuentas de AWS, un SIEM ni la demo pública, y no valida políticas de acceso, protección criptográfica del manifiesto, versionado nativo, CDN ni rollback en producción.
