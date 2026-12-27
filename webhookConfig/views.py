import hashlib
import hmac
import json

from datetime import datetime, timezone

from django.conf import settings
from django.http import JsonResponse, HttpResponse

from rest_framework import status
from rest_framework.decorators import (
    api_view,
    permission_classes,
    authentication_classes,
)
from rest_framework.permissions import AllowAny


@api_view(["GET", "POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def webhook(request):

    if request.method == "GET":
        return verify_webhook(request)

    if request.method == "POST":
        return receive_webhook(request)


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
        print("Webhook verificado com sucesso!", flush=True)

        return HttpResponse(
            challenge,
            content_type="text/plain",
            status=status.HTTP_200_OK,
        )

    return JsonResponse(
        {"detail": "Token de verificação inválido."},
        status=status.HTTP_403_FORBIDDEN,
    )


def validate_signature(request):

    signature = request.headers.get("X-Hub-Signature-256")

    if not signature or not settings.APP_SECRET:
        return False

    expected_signature = hmac.new(
        settings.APP_SECRET.encode("utf-8"),
        request.body,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(
        signature.encode("utf-8"),
        f"sha256={expected_signature}".encode("utf-8"),
    )


def receive_webhook(request):

    if not validate_signature(request):
        return JsonResponse(
            {"detail": "Assinatura inválida."},
            status=status.HTTP_403_FORBIDDEN,
        )

    payload = request.data

    if not isinstance(payload, dict):
        return JsonResponse(
            {"detail": "Payload inválido."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    for entry in payload.get("entry", []):

        for change in entry.get("changes", []):

            field = change.get("field")
            value = change.get("value", {})

            match field:

                case "messages":
                    process_messages(value)
                    process_statuses(value)

                case "account_alerts":
                    print("Alerta da conta recebido.", flush=True)

                case _:
                    print(f"Evento recebido: {field}", flush=True)

    return JsonResponse(
        {"status": "ok"},
        status=status.HTTP_200_OK,
    )


def process_messages(value: dict):

    contacts = {
        contact.get("wa_id"): contact
        for contact in value.get("contacts", [])
    }

    metadata = value.get("metadata", {})

    phone_number_id = metadata.get("phone_number_id")
    display_phone_number = metadata.get("display_phone_number")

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
        print(f"Data UTC: {date}")
        print(f"Tipo: {message_type}", flush=True)

        if not settings.WEBHOOK_VERBOSE:
            continue

        print(f"Empresa: {display_phone_number}")
        print(f"Phone Number ID: {phone_number_id}")
        print(f"Nome: {name}")
        print(f"Telefone: {sender}")
        print(f"ID: {message_id}")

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

            case "sticker":
                print("Figurinha:", message.get("sticker"))

            case "reaction":
                print("Reação:", message.get("reaction"))

            case "contacts":
                print("Contatos:", message.get("contacts"))

            case "button":
                print("Botão:", message.get("button"))

            case _:
                print(json.dumps(message, ensure_ascii=False))

        print("---------------------", flush=True)


def process_statuses(value: dict):

    for message_status in value.get("statuses", []):

        print("\n--- STATUS DA MENSAGEM ---")
        print(f"Status: {message_status.get('status')}")
        print(f"Timestamp: {message_status.get('timestamp')}", flush=True)

        if settings.WEBHOOK_VERBOSE:

            print(f"ID: {message_status.get('id')}")
            print(f"Destinatário: {message_status.get('recipient_id')}")

            if message_status.get("status") == "failed":
                print("Erros:", message_status.get("errors", []))

            print("--------------------------", flush=True)