# JWT em Cookies httpOnly com DRF + SimpleJWT

Implementação completa de autenticação JWT via cookies httpOnly com Django REST Framework e SimpleJWT — login, refresh, logout e blacklist.

---

## Por que cookies httpOnly?

Por padrão o SimpleJWT devolve os tokens no **body** da resposta HTTP:

```json
{
    "access": "eyJ0eXAiOiJKV1...",
    "refresh": "eyJ0eXAiOiJKV1..."
}
```

O frontend precisa capturar esse valor e armazená-lo em algum lugar. As opções mais comuns são `localStorage` ou `sessionStorage` — e ambas são **vulneráveis a ataques XSS** (Cross-Site Scripting). Qualquer script malicioso injetado na página consegue ler o token e se passar pelo usuário autenticado.

|  | localStorage | httpOnly Cookie |
| --- | --- | --- |
| Acessível via JavaScript | Sim | **Não** |
| Vulnerável a XSS | Sim | **Não** |
| Enviado automaticamente pelo navegador | Não | **Sim** |
| Proteção contra CSRF | Não precisa | Requer `samesite` |

A solução é armazenar os tokens em **cookies httpOnly**: o navegador não permite que nenhum JavaScript acesse esse cookie, nem mesmo `document.cookie`. Ele é enviado automaticamente em cada requisição para o mesmo domínio, transparente para o frontend.

---

## Instalação

```bash
pip install djangorestframework-simplejwt
```

### Configuração inicial no `settings.py`

```python
INSTALLED_APPS = [
    ...
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist',  # necessário para o logout com blacklist
]

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ],
}
```

Após adicionar o `token_blacklist`, rode as migrations:

```bash
python manage.py migrate
```

---

## Estrutura da app `authentication`

```
authentication/
├── __init__.py
├── backends.py   ← lê e valida o token vindo do cookie
├── views.py      ← login, refresh e logout customizados
└── urls.py       ← rotas atualizadas
```

---

## `backends.py`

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

Criamos uma classe estendida de `JWTAuthentication` e reescrevemos o método `authenticate`:

- Captura o `access_token` a partir dos `COOKIES` da requisição
- Se o token for nulo retorna `None` — o DRF interpreta como "não autenticado"
- Usa `get_validated_token` para verificar validade — token inválido retorna `401 Unauthorized` automaticamente
- Caso passe, retorna o usuário junto com o token validado

### Atualizando o `settings.py`

```python
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'authentication.backends.CookieJWTAuthentication',
    ],
}
```

---

## `views.py`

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

### Por que dois cookies?

- `access_token` — vida curta (1h), usado em toda requisição autenticada
- `refresh_token` — vida longa (24h), serve exclusivamente para gerar um novo `access_token` sem precisar fazer login novamente

### `SECURE_COOKIE`

Lê a variável `DJANGO_ENV` do `.env`. O `.upper()` garante que independente de como estiver escrita (`production`, `Production`, `PRODUCTION`) a comparação sempre funciona. Em desenvolvimento o cookie é enviado via HTTP, em produção exige HTTPS.

### Blacklist no logout

O `token.blacklist()` invalida o refresh token mesmo antes de expirar — impede que após o logout alguém use o mesmo token para gerar um novo access token. O `except TokenError: pass` é intencional: se o token já expirou naturalmente, o logout deve continuar sem erro.

---

## `urls.py`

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

O `TokenVerifyView` permanece o padrão do SimpleJWT — ele verifica se um token passado no body é válido e não precisa de customização.

No `urls.py` principal da aplicação:

```python
path('api/v1/', include('authentication.urls')),
```

---

## Frontend — `api.ts`

Praticamente **nada** muda. O navegador envia o cookie automaticamente em toda requisição para o mesmo domínio. A única configuração necessária no Axios é:

```typescript
// lib/api.ts
const api = axios.create({
    baseURL: process.env.NEXT_PUBLIC_API_URL,
    withCredentials: true,  // envia cookies mesmo em requisições cross-origin
})
```

Sem `localStorage.setItem('token', ...)`. Sem header `Authorization`. O frontend nunca toca no token.

---

## Stack utilizada

- Python + Django
- Django REST Framework
- djangorestframework-simplejwt
- python-decouple
- Next.js + Axios (frontend)