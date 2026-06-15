from datetime import timedelta
from decouple import config

DJANGO_ENV = config('DJANGO_ENV', default='development').upper()
IS_PRODUCTION = DJANGO_ENV == 'PRODUCTION'

INSTALLED_APPS = [
    'corsheaders',
    ...
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist',
    'authentication',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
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
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=60),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),
}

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
