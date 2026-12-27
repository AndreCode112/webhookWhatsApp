from datetime import datetime, timezone
import json


from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from rest_framework import status

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny

from django.conf import settings


@api_view(["GET"])
@permission_classes([AllowAny])
def verify_webhook(request):
    mode = request.query_params.get("hub.mode")
    token = request.query_params.get("hub.verify_token")
    challenge = request.query_params.get("hub.challenge")

    if (
        mode == "subscribe"
        and token
        and token == settings.VERIFY_TOKEN
        and challenge
    ):
        return HttpResponse(
            challenge,
            content_type="text/plain",
            status=status.HTTP_200_OK
        )

    return JsonResponse(
        {"detail": "Token de verificação inválido."},
        status=status.HTTP_403_FORBIDDEN
    )




@api_view(["POST"])
@permission_classes([AllowAny])
def receive_webhook(request):
    payload = request.data

    for entry in payload.get("entry", []):

        for change in entry.get("changes", []):

            field = change.get("field")
            value = change.get("value", {})

            match field:

                case "messages":
                    process_messages(value)
                    process_statuses(value)

                case "account_alerts":
                    print("Alerta da conta:", value)

                case _:
                    print(f"Evento recebido: {field}")

    return JsonResponse({"status": "ok"})


def process_messages(value: dict):

    contacts = {
        contact.get("wa_id"): contact
        for contact in value.get("contacts", [])
    }

    for message in value.get("messages", []):

        sender = message.get("from")
        message_id = message.get("id")
        message_type = message.get("type")
        timestamp = message.get("timestamp")

        contact = contacts.get(sender, {})
        name = contact.get("profile", {}).get("name")

        date = (
            datetime.fromtimestamp(int(timestamp), tz=timezone.utc)
            if timestamp else None
        )

        print("\n--- NOVA MENSAGEM ---")
        print(f"Nome: {name}")
        print(f"Telefone: {sender}")
        print(f"ID: {message_id}")
        print(f"Data: {date}")
        print(f"Tipo: {message_type}")

        match message_type:

            case "text":
                body = message.get("text", {}).get("body")
                print(f"Mensagem: {body}")

            case "image":
                print("Imagem:", message.get("image"))

            case "audio":
                print("Áudio:", message.get("audio"))

            case "video":
                print("Vídeo:", message.get("video"))

            case "document":
                print("Documento:", message.get("document"))

            case "location":
                print("Localização:", message.get("location"))

            case "interactive":
                print("Interação:", message.get("interactive"))

            case _:
                print(json.dumps(message, ensure_ascii=False))


def process_statuses(value: dict):

    for status in value.get("statuses", []):

        print("\n--- STATUS DA MENSAGEM ---")
        print(f"ID: {status.get('id')}")
        print(f"Destinatário: {status.get('recipient_id')}")
        print(f"Status: {status.get('status')}")
        print(f"Timestamp: {status.get('timestamp')}")

        if status.get("status") == "failed":
            print("Erros:", status.get("errors", []))









