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
