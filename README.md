# JWT em Cookies httpOnly com DRF + SimpleJWT

Implementação completa de autenticação JWT via cookies httpOnly com Django REST Framework e SimpleJWT — login, refresh, logout e blacklist.

> esta é a **parte 1** — cobre o fluxo completo para o cenário same-site (frontend e backend no mesmo domínio ou subdomínios). a parte 2 cobre proteção CSRF, SameSite cross-domain, rotação de refresh e o refinamento do interceptor.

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

antes de customizar, é importante entender como o SimpleJWT funciona por padrão. configure no `settings.py`:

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

no arquivo `authentication/urls.py` chamamos as rotas padrão:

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
| Proteção contra CSRF | Não precisa | Requer atenção (ver parte 2) |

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
from django.conf import settings
from django.contrib.auth import authenticate
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

SECURE_COOKIE = config('DJANGO_ENV', default='development').upper() == 'PRODUCTION'

ACCESS_TOKEN_AGE = int(settings.SIMPLE_JWT['ACCESS_TOKEN_LIFETIME'].total_seconds())
REFRESH_TOKEN_AGE = int(settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME'].total_seconds())


def set_auth_cookie(response, key, value, max_age):
    response.set_cookie(
        key=key,
        value=value,
        httponly=True,
        secure=SECURE_COOKIE,
        samesite='Lax',
        max_age=max_age,
        path='/',
    )


def delete_auth_cookie(response, key):
    response.delete_cookie(key, path='/', samesite='Lax')
```

**explicação das importações:**

- `config` — lê variáveis de ambiente do `.env` via `python-decouple`
- `settings` — acessa as configurações do Django, usado para ler os lifetimes do `SIMPLE_JWT`
- `authenticate` — função do Django que verifica se um par username/senha é válido no banco
- `status` — contém os códigos HTTP como `200`, `201`, `401`
- `AllowAny` — libera o endpoint para qualquer usuário, autenticado ou não
- `Response` — ferramenta para envio de respostas HTTP no DRF
- `APIView` — classe base genérica do DRF para criação de endpoints
- `TokenError` — exceção do SimpleJWT lançada quando um token é inválido ou expirado
- `RefreshToken` — classe do SimpleJWT para criar e manipular tokens

**`SECURE_COOKIE`:** lê a variável `DJANGO_ENV` do `.env`. em desenvolvimento o cookie é enviado via HTTP, em produção exige HTTPS.

**`ACCESS_TOKEN_AGE` e `REFRESH_TOKEN_AGE`:** lê os lifetimes diretamente do `SIMPLE_JWT` — centraliza a configuração em um lugar só. se você mudar o lifetime do token, o `max_age` do cookie atualiza automaticamente.

**`set_auth_cookie` e `delete_auth_cookie`:** centralizam a criação e deleção dos cookies numa função só. os atributos precisam ser idênticos nos dois momentos — para deletar um cookie o navegador exige que `path` e `samesite` batam com os da criação. se não baterem, ele entende como cookie diferente e o logout não apaga nada.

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
        set_auth_cookie(response, 'access_token', str(refresh.access_token), ACCESS_TOKEN_AGE)
        set_auth_cookie(response, 'refresh_token', str(refresh), REFRESH_TOKEN_AGE)
        return response
```

permissão como `AllowAny` pois a página de login deve estar acessível para qualquer usuário. o método `post` valida o `username` e `password` usando `authenticate` do Django. caso o usuário não exista ou a senha esteja errada, retornamos `401 Unauthorized`. caso passe, usamos `RefreshToken.for_user(user)` para criar um par de tokens e os anexamos à resposta via `set_auth_cookie`.

os atributos do cookie:

- `httponly=True` — impede que qualquer JavaScript acesse este cookie
- `secure=SECURE_COOKIE` — em produção exige HTTPS, em desenvolvimento permite HTTP
- `samesite='Lax'` — o cookie não é enviado em requisições de outros sites, proteção base contra CSRF
- `max_age` — tempo de vida em segundos, lido do `SIMPLE_JWT`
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
        except TokenError:
            return Response(
                {'detail': 'Refresh token inválido ou expirado'},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        response = Response({'detail': 'Token renovado'})
        set_auth_cookie(response, 'access_token', str(refresh.access_token), ACCESS_TOKEN_AGE)
        return response
```

view responsável por gerar um novo `access_token` quando o antigo expirar. capturamos o `refresh_token` dos cookies — caso não exista retornamos `401`. usamos `except TokenError` especificamente: capturar `Exception` genérico mascararia outros erros inesperados, dificultando o debug. o `refresh_token` não é alterado nesta operação.

---

```python
class LogoutView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_token = request.COOKIES.get('refresh_token')
        if refresh_token:
            try:
                token = RefreshToken(refresh_token)
                token.blacklist()
            except TokenError:
                pass

        response = Response({'detail': 'Logout realizado com sucesso'})
        delete_auth_cookie(response, 'access_token')
        delete_auth_cookie(response, 'refresh_token')
        return response
```

`AllowAny` aqui é intencional — não é descuido de segurança. se o `access_token` expirou, o `CookieJWTAuthentication` retorna `401` antes da view rodar. com `IsAuthenticated`, o usuário clicaria em "Sair" e nada aconteceria. a segurança do logout vem da blacklist do `refresh_token` e da deleção dos cookies, não da permissão da view.

---

### `urls.py`

```python
from django.urls import path
from .views import CookieLoginView, CookieTokenRefreshView, LogoutView

urlpatterns = [
    path('login/', CookieLoginView.as_view(), name='login'),
    path('token/refresh/', CookieTokenRefreshView.as_view(), name='token_refresh'),
    path('logout/', LogoutView.as_view(), name='logout'),
]
```

o `TokenVerifyView` padrão do SimpleJWT espera `{"token": "..."}` no body da requisição. como o frontend não tem acesso ao token httpOnly, a rota seria inutilizável. se precisar checar se o usuário está autenticado, crie uma rota `me/` com `IsAuthenticated` — ver parte 2.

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

quando o frontend e o backend estão em origens diferentes (incluindo subdomínios), o Django precisa de configuração específica de CORS. sem isso, os cookies não chegam ao backend em produção.

no `settings.py`:

```python
INSTALLED_APPS = [
    'corsheaders',
    ...
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.common.CommonMiddleware',
    ...
]
```

separando desenvolvimento e produção:

```python
IS_PRODUCTION = config('DJANGO_ENV', default='development').upper() == 'PRODUCTION'

if IS_PRODUCTION:
    CORS_ALLOWED_ORIGINS = [
        'https://seudominio.com',
        'https://www.seudominio.com',
    ]
    CSRF_TRUSTED_ORIGINS = [
        'https://seudominio.com',
        'https://www.seudominio.com',
    ]
else:
    CORS_ALLOW_ALL_ORIGINS = True

CORS_ALLOW_CREDENTIALS = True
```

- `CORS_ALLOW_CREDENTIALS = True` — obrigatório para envio de cookies cross-origin
- `CORS_ALLOW_ALL_ORIGINS = True` em desenvolvimento funciona com `CORS_ALLOW_CREDENTIALS` porque o `django-cors-headers` reflete a origem em vez de enviar `*` — nunca use em produção

---

## Configurando o SIMPLE_JWT

defina os lifetimes explicitamente para alinhar com o `max_age` dos cookies:

```python
from datetime import timedelta

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=60),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),
}
```

manter `ACCESS_TOKEN_LIFETIME` e `max_age` sincronizados evita o caso onde o cookie ainda existe mas o token dentro dele já expirou — ou o inverso.

---

## O que muda no Frontend

o frontend nunca toca no token — sem `localStorage.setItem`, sem header `Authorization` montado na mão. o navegador envia o cookie automaticamente em toda requisição para o mesmo domínio. mas só o `withCredentials` não basta: o `access_token` expira a cada 1h e, quando isso acontece, o backend responde `401`. sem ninguém reagindo a esse `401`, o usuário é deslogado na cara. por isso o frontend precisa de duas coisas:

**1. o cliente Axios:**

```typescript
import axios, { AxiosError, AxiosResponse } from 'axios'

const api = axios.create({
    baseURL: process.env.NEXT_PUBLIC_API_URL,
    withCredentials: true,
})
```

**2. o interceptor de refresh:** ele intercepta o `401`, chama `/token/refresh/` (que renova o cookie do access nos bastidores) e **refaz a requisição original** — o usuário nem percebe que o token tinha expirado.

```typescript
api.interceptors.response.use(
    (response: AxiosResponse) => response,
    async (error: AxiosError) => {
        const original = error.config

        const isAuthRoute =
            original?.url?.includes('/token/refresh/') ||
            original?.url?.includes('/login/')

        if (error.response?.status === 401 && !original?._retry && !isAuthRoute) {
            original._retry = true
            try {
                await api.post('/token/refresh/')
                return api(original)
            } catch (refreshError) {
                if (typeof window !== 'undefined') {
                    window.location.href = '/login'
                }
                return Promise.reject(refreshError)
            }
        }

        return Promise.reject(error)
    },
)

export default api
```

os detalhes que evitam dor de cabeça: o `_retry` impede loop infinito (só tenta renovar uma vez por requisição) e o `isAuthRoute` evita tentar renovar em cima do próprio refresh. se o refresh também falhar, aí a sessão acabou de vez e mandamos pro login.

> esta é a versão essencial do interceptor. a parte 2 cobre o refinamento dele (tratar várias requisições que estouram `401` ao mesmo tempo sem disparar refreshes em paralelo) além da camada de proteção CSRF.

---

## Stack

- Python + Django
- Django REST Framework
- djangorestframework-simplejwt
- django-cors-headers
- python-decouple
- Next.js + Axios (frontend)
