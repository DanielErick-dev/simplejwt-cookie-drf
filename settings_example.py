from datetime import timedelta
from decouple import config

# lê o ambiente do .env
DJANGO_ENV = config('DJANGO_ENV', default='development').upper()
IS_PRODUCTION = DJANGO_ENV == 'PRODUCTION'

INSTALLED_APPS = [
    'corsheaders',                              # deve ser o primeiro
    ...
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist', # necessário para blacklist no logout
    'authentication',                           # sua app de autenticação
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',    # deve ser o primeiro
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.common.CommonMiddleware',
    ...
]

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'authentication.backends.CookieJWTAuthentication',
    ],
}

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=60), # sincronizado com max_age do cookie
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),    # sincronizado com max_age do cookie
}

# CORS — separado por ambiente
if IS_PRODUCTION:
    CORS_ALLOWED_ORIGINS = [
        'https://seudominio.com',
        'https://www.seudominio.com',
    ]
    CSRF_TRUSTED_ORIGINS = [                    # obrigatório para cookies em produção
        'https://seudominio.com',
        'https://www.seudominio.com',
    ]
else:
    CORS_ALLOW_ALL_ORIGINS = True               # libera todas as origens em desenvolvimento

CORS_ALLOW_CREDENTIALS = True                   # obrigatório para cookies cross-origin