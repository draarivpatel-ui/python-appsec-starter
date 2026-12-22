# Framework adapter guide

The core controls are framework independent. Optional adapters are thin integration layers and do not import a framework until runtime use.

## Flask

```python
from flask import Flask
from appsec_starter.adapters.flask import install_flask_security

app = Flask(__name__)
install_flask_security(app)
```

The adapter registers a `before_request` query audit and an `after_request` security-header hook. Route-level JSON and CSRF policy should still be explicit. Do not disable the strict query firewall globally just because one route needs bracket syntax; use a route-local parser with an explicit schema instead.

## Django

```python
MIDDLEWARE = [
    "appsec_starter.adapters.django.AppSecDjangoMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]
```

Keep Django's own CSRF middleware enabled for Django forms and session-authenticated views. The starter middleware is additive: strict query filtering and response headers. It does not replace Django authentication, authorization, form validation, output escaping, or CSRF tokens.

## FastAPI and ASGI

```python
from fastapi import FastAPI
from appsec_starter.adapters.fastapi import wrap_fastapi_app

app = FastAPI()
app = wrap_fastapi_app(app, csrf_protect_paths=("/api/submit",))
```

The wrapper is a pure ASGI middleware. It does not depend on FastAPI or Starlette and can wrap any ASGI callable. Validate request models with FastAPI as usual after the firewall rejects hostile parser states.

## WSGI and stdlib servers

```python
from appsec_starter import AppSecWSGIMiddleware, SecurityConfig

application = AppSecWSGIMiddleware(application, config=SecurityConfig())
```

The demo can run through `wsgiref` or `http.server`. Production deployments normally sit behind a production WSGI or ASGI server and a TLS-terminating reverse proxy.

## Allowlist query keys and values

`parse_query_params` rejects parser attacks such as duplicate keys, semicolon separators and malformed encodings. It does not know which parameters a route expects. Add the application allowlist right after it:

<!-- allowlist-example -->
```python
from appsec_starter import parse_query_params

def read_listing_query(query_string):
    params = parse_query_params(query_string)
    if not params.keys() <= {"page", "sort"}:
        raise ValueError("unexpected query parameter")
    page, sort = params.get("page", "1"), params.get("sort", "new")
    if not (page.isascii() and page.isdecimal() and len(page) <= 4 and int(page) >= 1):
        raise ValueError("page must be an integer from 1 to 9999")
    if sort not in {"new", "top"}:
        raise ValueError("sort must be new or top")
    return int(page), sort
```

Unknown keys, non-ASCII digits, oversized numbers and unknown sort values are all rejected. The error messages never echo the submitted value. In a framework, map `ValueError` to a `400` response.
