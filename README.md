# JWT em Cookies httpOnly com DRF + SimpleJWT

Implementação completa de autenticação JWT via cookies httpOnly com Django REST Framework e SimpleJWT — login, refresh, logout e blacklist.

---

## Instalação

instale os pacotes necessários:

```bash
pip install djangorestframework-simplejwt django-cors-headers python-decouple
```

- `djangorestframework-simplejwt` — autenticação JWT para DRF
- `django-cors-headers` — configuração de CORS para requisições cross-origin
- `python-decouple` — leitura de variáveis de ambiente via `.env`

---

## Setup padrão do SimpleJWT

configure o SimpleJWT no `settings.py`:

```python
INSTALLED_APPS = [
    ...
    'rest_framework_simplejwt',
]

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ],
}
```

no arquivo `authentication/urls.py` chamamos as rotas padrão do SimpleJWT:

```python
from django.urls import path
from rest_framework_simplejwt.views import (
    TokenObtainPairView,
    TokenRefreshView,
    TokenVerifyView,
)

urlpatterns = [
    path('token/', TokenObtainPairView.as_view(), name='token_obtain_pair'),
    path('token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('token/verify/', TokenVerifyView.as_view(), name='token_verify'),
]
```

observe que no meu caso eu criei uma app `authentication` específica para autenticação. esse arquivo é importado no `urls.py` geral da aplicação assim:

```python
path('api/v1/', include('authentication.urls')),
```

temos basicamente:

- rota `token/` — login enviando usuário e senha, retorna um par de tokens
- rota `token/refresh/` — resgata um novo access token quando o original expirar
- rota `token/verify/` — valida se um token está válido ou não

---

## O problema

por padrão o SimpleJWT devolve os tokens no **body** da resposta HTTP:

```json
{
    "access": "eyJ0eXAiOiJKV1...",
    "refresh": "eyJ0eXAiOiJKV1..."
}
```

o frontend precisa capturar esse valor e armazená-lo em algum lugar. as opções mais comuns são `localStorage` ou `sessionStorage` — e ambas são **vulneráveis a ataques XSS** (Cross-Site Scripting). qualquer script malicioso injetado na página consegue ler o token e se passar pelo usuário autenticado.

|  | localStorage | httpOnly Cookie |
| --- | --- | --- |
| Acessível via JavaScript | Sim | **Não** |
| Vulnerável a XSS | Sim | **Não** |
| Enviado automaticamente pelo navegador | Não | **Sim** |
| Proteção contra CSRF | Não precisa | Requer `samesite` |

a solução é armazenar os tokens em **cookies httpOnly**: o navegador não permite que nenhum JavaScript acesse esse cookie, nem mesmo `document.cookie`. ele é enviado automaticamente em cada requisição para o mesmo domínio, transparente para o frontend.

---

## Customizando para cookies

estrutura da app `authentication`:

```
authentication/
├── __init__.py   ← arquivo vazio, necessário para o Python reconhecer como módulo
├── backends.py   ← lê e valida o token vindo do cookie
├── views.py      ← login, refresh e logout customizados
└── urls.py       ← rotas atualizadas
```

o `__init__.py` deve ser criado vazio — sem conteúdo. o Python exige ele para reconhecer a pasta como um módulo importável.

---

### `backends.py`

```python
from rest_framework_simplejwt.authentication import JWTAuthentication


class CookieJWTAuthentication(JWTAuthentication):
    def authenticate(self, request):
        raw_token = request.COOKIES.get('access_token')
        if raw_token is None:
            return None
        validated_token = self.get_validated_token(raw_token)
        return self.get_user(validated_token), validated_token
```

esse arquivo é o responsável por encontrar e validar o access token vindo da requisição. criamos uma classe estendida de `JWTAuthentication` e reescrevemos o método `authenticate`:

- capturamos o `access_token` a partir dos `COOKIES` da requisição
- se o token for nulo retornamos `None` imediatamente — o DRF interpreta isso como "não autenticado"
- usamos `get_validated_token` para verificar se o token é válido, caso não seja o DRF retorna automaticamente um `401 Unauthorized`
- caso passe, retornamos o usuário da requisição junto com o token validado

atualizamos o `settings.py` para apontar para o backend customizado:

```python
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'authentication.backends.CookieJWTAuthentication',
    ],
}
```

---

### `views.py`

```python
from decouple import config
from django.contrib.auth import authenticate
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

SECURE_COOKIE = config('DJANGO_ENV', default='development').upper() == 'PRODUCTION'
```

**explicação das importações:**

- `config` — lê variáveis de ambiente do `.env` via `python-decouple`
- `authenticate` — função do Django que verifica se um par username/senha é válido no banco
- `status` — contém os códigos HTTP como `200`, `201`, `401`
- `AllowAny`, `IsAuthenticated` — classes de permissão do DRF. `AllowAny` libera o endpoint para qualquer usuário, `IsAuthenticated` exige autenticação
- `Response` — ferramenta para envio de respostas HTTP no DRF
- `APIView` — classe base genérica do DRF para criação de endpoints
- `TokenError` — exceção do SimpleJWT lançada quando um token é inválido ou expirado
- `RefreshToken` — classe do SimpleJWT para criar e manipular tokens

**`SECURE_COOKIE`:** lê a variável `DJANGO_ENV` do `.env`. o `.upper()` garante que independente de como estiver escrita (`production`, `Production`, `PRODUCTION`) a comparação sempre vai funcionar. em desenvolvimento o cookie é enviado via HTTP, em produção exige HTTPS.

---

```python
class CookieLoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        username = request.data.get('username')
        password = request.data.get('password')
        user = authenticate(username=username, password=password)

        if not user:
            return Response(
                {'detail': 'Credenciais inválidas'},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        refresh = RefreshToken.for_user(user)
        response = Response({'detail': 'Login realizado com sucesso'})
        response.set_cookie(
            key='access_token',
            value=str(refresh.access_token),
            httponly=True,
            secure=SECURE_COOKIE,
            samesite='Lax',
            max_age=60 * 60,       # 1 hora
            path='/',
        )
        response.set_cookie(
            key='refresh_token',
            value=str(refresh),
            httponly=True,
            secure=SECURE_COOKIE,
            samesite='Lax',
            max_age=60 * 60 * 24,  # 24 horas
            path='/',
        )
        return response
```

permissão como `AllowAny` pois a página de login deve estar acessível para qualquer usuário. o método `post` valida o `username` e `password` usando `authenticate` do Django. caso o usuário não exista ou a senha esteja errada, retornamos `401 Unauthorized`. caso passe, usamos `RefreshToken.for_user(user)` para criar um par de tokens e os anexamos à resposta via `set_cookie`:

- `httponly=True` — impede que qualquer JavaScript acesse este cookie
- `secure=SECURE_COOKIE` — em produção exige HTTPS, em desenvolvimento permite HTTP
- `samesite='Lax'` — o cookie não será enviado em requisições de outros sites, proteção contra CSRF
- `max_age` — tempo de vida em segundos (`60 * 60` = 1h para o access, `60 * 60 * 24` = 24h para o refresh)
- `path='/'` — cookie válido para todas as rotas do site

**por que dois cookies?** o `access_token` tem vida curta (1h) e é usado em toda requisição autenticada. o `refresh_token` tem vida longa (24h) e serve exclusivamente para gerar um novo `access_token` quando ele expirar — sem precisar fazer login novamente.

---

```python
class CookieTokenRefreshView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_token = request.COOKIES.get('refresh_token')
        if not refresh_token:
            return Response(
                {'detail': 'Refresh token não encontrado'},
                status=status.HTTP_401_UNAUTHORIZED,
            )
        try:
            refresh = RefreshToken(refresh_token)
            new_access = str(refresh.access_token)
        except TokenError:
            return Response(
                {'detail': 'Refresh token inválido ou expirado'},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        response = Response({'detail': 'Token renovado'})
        response.set_cookie(
            key='access_token',
            value=new_access,
            httponly=True,
            secure=SECURE_COOKIE,
            samesite='Lax',
            max_age=60 * 60,
            path='/',
        )
        return response
```

view responsável por gerar um novo `access_token` quando o antigo expirar. capturamos o `refresh_token` dos cookies — caso não exista retornamos `401`. usamos `except TokenError` especificamente: capturar `Exception` genérico mascararia outros erros inesperados, dificultando o debug. caso o refresh seja inválido ou expirado retornamos `401`. o `refresh_token` não é alterado nesta operação.

---

```python
class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        refresh_token = request.COOKIES.get('refresh_token')
        if refresh_token:
            try:
                token = RefreshToken(refresh_token)
                token.blacklist()
            except TokenError:
                pass

        response = Response({'detail': 'Logout realizado com sucesso'})
        response.delete_cookie('access_token', path='/')
        response.delete_cookie('refresh_token', path='/')
        return response
```

exige `IsAuthenticated` — apenas usuários logados podem fazer logout. adicionamos o `refresh_token` à blacklist: isso impede que mesmo após o logout alguém use o mesmo token para gerar um novo `access_token`. o `except TokenError: pass` é intencional — se o token já expirou naturalmente não há problema, o logout deve continuar. ao final deletamos ambos os cookies.

---

### `urls.py`

```python
from django.urls import path
from rest_framework_simplejwt.views import TokenVerifyView
from .views import CookieLoginView, CookieTokenRefreshView, LogoutView

urlpatterns = [
    path('login/', CookieLoginView.as_view(), name='login'),
    path('token/refresh/', CookieTokenRefreshView.as_view(), name='token_refresh'),
    path('token/verify/', TokenVerifyView.as_view(), name='token_verify'),
    path('logout/', LogoutView.as_view(), name='logout'),
]
```

o `TokenVerifyView` permanece o padrão do SimpleJWT pois ele apenas verifica se um token passado no body é válido — não precisa de customização.

---

### Adicionando a Blacklist

para o `token.blacklist()` funcionar, adicione no `INSTALLED_APPS`:

```python
'rest_framework_simplejwt.token_blacklist',
```

e rode as migrations:

```bash
python manage.py migrate
```

---

## Configurando CORS

quando o frontend e o backend estão em domínios diferentes (o caso mais comum em arquiteturas desacopladas), o Django precisa de configuração específica de CORS. sem isso, os cookies não chegam ao backend em produção — é a parte que mais quebra na prática.

instalamos o pacote `django-cors-headers`:

```bash
pip install django-cors-headers
```

no `settings.py` adicionamos `corsheaders` no `INSTALLED_APPS` e o middleware correspondente:

```python
INSTALLED_APPS = [
    'corsheaders',  # deve ser o primeiro do INSTALLED_APPS
    ...
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',  # deve ser o primeiro do MIDDLEWARE
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.common.CommonMiddleware',
    ...
]
```

**atenção:** o `CorsMiddleware` precisa estar antes de todos os outros middlewares — a ordem importa.

### separando desenvolvimento e produção

o padrão recomendado é separar as configurações de CORS por ambiente. em desenvolvimento a flexibilidade é necessária, em produção as origens devem ser explícitas:

```python
IS_PRODUCTION = config('DJANGO_ENV', default='development').upper() == 'PRODUCTION'

if IS_PRODUCTION:
    CORS_ALLOWED_ORIGINS = [
        'https://seudominio.com',
        'https://www.seudominio.com',
    ]
    CSRF_TRUSTED_ORIGINS = [        # obrigatório para cookies em produção
        'https://seudominio.com',
        'https://www.seudominio.com',
    ]
else:
    CORS_ALLOW_ALL_ORIGINS = True   # libera todas as origens em desenvolvimento

CORS_ALLOW_CREDENTIALS = True       # obrigatório para envio de cookies cross-origin
```

três pontos importantes:

- `CORS_ALLOW_CREDENTIALS = True` é obrigatório — sem ele o navegador bloqueia os cookies mesmo com `withCredentials: true` no Axios
- `CSRF_TRUSTED_ORIGINS` é necessário em produção para que o Django aceite requisições com cookies vindas do frontend
- `CORS_ALLOW_ALL_ORIGINS = True` em desenvolvimento funciona com `CORS_ALLOW_CREDENTIALS = True` porque o `django-cors-headers` reflete a origem da requisição em vez de enviar `*` — mas nunca use esse padrão em produção

---

## Configurando o SIMPLE_JWT

por padrão o SimpleJWT usa lifetimes genéricos. vale definir explicitamente para alinhar com o `max_age` dos cookies:

```python
from datetime import timedelta

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=60),  # igual ao max_age do access_token
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),     # igual ao max_age do refresh_token
}
```

manter `ACCESS_TOKEN_LIFETIME` e `max_age` do cookie sincronizados evita o caso onde o cookie ainda existe mas o token dentro dele já expirou — ou o inverso.

---

## O que muda no Frontend

praticamente **nada** — e esse é o ponto central da abordagem. o navegador envia o cookie automaticamente em toda requisição para o mesmo domínio. a única configuração necessária no Axios é:

```typescript
// lib/api.ts
const api = axios.create({
    baseURL: process.env.NEXT_PUBLIC_API_URL,
    withCredentials: true,  // envia cookies mesmo em requisições cross-origin
})
```

sem `localStorage.setItem('token', ...)`. sem header `Authorization`. o frontend nunca toca no token.

---

## Stack

- Python + Django
- Django REST Framework
- djangorestframework-simplejwt
- django-cors-headers
- python-decouple
- Next.js + Axios (frontend)