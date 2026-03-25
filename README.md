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

## Filtros utiles

- Mostrar solo exitosas: `--mc 2xx`
- Ocultar 404 y 405: `--fc 404,405`
- Mostrar solo respuestas grandes: `--ms >1k`

## Nota

Si no usas `--local-spec`, debes enviar `spec_url` como argumento posicional.
