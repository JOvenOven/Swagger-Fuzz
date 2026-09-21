# swagger_fuzz

Fuzzer de APIs OpenAPI/Swagger estilo ffuf. Descarga un spec, genera requests aleatorios por endpoint y muestra resultados con filtros por codigo y tamano.

## Requisitos

- Python 3.10+

## Uso rapido

1. Con spec remoto:

```bash
python swagger_fuzz.py https://tu-api/v3/api-docs
```

2. Con spec local:

```bash
python swagger_fuzz.py --local-spec openapi.json
```

3. Con cookie y token:

```bash
python swagger_fuzz.py https://tu-api/v3/api-docs -c "SESSION=abc" -t "<jwt>"
```

4. Con headers custom (repetible con `-H`):

```bash
python swagger_fuzz.py https://tu-api/v3/api-docs -H "X-Api-Key: abc123" -H "X-Tenant-Id: 1"
```

Si el swagger declara ese header como parametro (`in: header`), por ejemplo un token de autenticacion propio de la API, swagger_fuzz no inventa un valor para el: siempre usa el valor exacto que le diste con `-H`, en todos los endpoints.

5. Guardando resultados en un archivo:

```bash
python swagger_fuzz.py https://tu-api/v3/api-docs -o resultados.jsonl
python swagger_fuzz.py https://tu-api/v3/api-docs -o resultados.csv --format csv
```

Solo se guardan las respuestas que pasan los filtros activos (las mismas que se ven en pantalla).

## Probar el mismo swagger contra otro(s) host(s)

Si el spec se descarga/lee de un host (p. ej. un ambiente de pruebas) pero
quieres disparar las peticiones contra otro(s) host(s) equivalentes (dev,
stage, prod, otro balanceador, etc.), usa `--target`/`-T` (repetible). El
spec se obtiene igual que siempre, pero solo se usa para conocer los paths
y schemas; el host+esquema de cada request se reemplaza por el/los que
indiques, conservando el basePath del spec.

```bash
python swagger_fuzz.py https://api-test.example.com/swagger/v1/swagger.json \
  -T api.example.com \
  -T api-stage.example.com \
  -T api-preprod.example.com
```

Esto corre el fuzzing completo una vez por cada `-T`, en secuencia. Cada
`--target` acepta:

- Solo host: `api.example.com` (se usa el mismo esquema que el spec original)
- Host con puerto: `api.example.com:8443`
- URL completa: `https://host/otro-basePath` (si incluye path, reemplaza el basePath del spec)

Si además usas `--output`, cada target escribe a su propio archivo
(`resultados.<host>.jsonl`) para no mezclar resultados.

> Nota: `spec_url` debe apuntar al **JSON** del spec (ej. `/swagger/v1/swagger.json`
> o `/v3/api-docs`), no a la página HTML de Swagger UI (`/swagger/index.html`).
> Si no sabes la ruta exacta, ábrela en el navegador: Swagger UI la pide via
> fetch/XHR y aparece en la pestaña Network, normalmente como `/swagger/v1/swagger.json`.

## Filtros utiles

- Mostrar solo exitosas: `--mc 2xx`
- Ocultar 404 y 405: `--fc 404,405`
- Mostrar solo respuestas grandes: `--ms >1k`

## Rendimiento y seguridad de la corrida

- `--threads` controla la concurrencia (default: 10). Las conexiones HTTP se
  reutilizan (keep-alive) por thread, así que subir threads sí mejora el
  throughput sin recrear TLS en cada petición.
- `--delay` ahora es un rate limit **global** (repartido entre todos los
  threads), no un sleep por thread — sirve para no disparar ráfagas que un
  WAF pueda contar y bloquear.
- `--timeout` ajusta el timeout por petición (default: 15s).
- `--verify-tls` activa la verificación real de certificados (por default
  está deshabilitada, pensado para ambientes de prueba con certs self-signed).
- Si la combinación de flags (`--all-methods`, `--spoof-ip`) va a generar más
  de 20,000 peticiones, se pide confirmación antes de arrancar. Usa `--yes`/`-y`
  para saltarte el aviso en scripts no interactivos.
- `--no-color` desactiva los colores ANSI (se desactivan solos si la salida
  no es una terminal, por ejemplo al redirigir a un archivo).

## Nota

Si no usas `--local-spec`, debes enviar `spec_url` como argumento posicional.
Si tu spec no declara `servers` (OpenAPI 3) ni `host` (Swagger 2.0), swagger_fuzz
usa el origen de `spec_url` como URL base — por eso conviene pasar también la
URL remota original aunque estés usando `--local-spec`.
