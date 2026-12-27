from django.contrib import admin
from django.urls import path
from .views import *

urlpatterns = [
    path('api/whatsapp/verify_webhook', verify_webhook, name='verify_webhook'),
]
