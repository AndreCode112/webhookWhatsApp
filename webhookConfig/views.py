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


# ============================================================
# WEBHOOK PRINCIPAL
# ============================================================

@api_view(["GET", "POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def webhook(request):

    if request.method == "GET":
        return verify_webhook(request)

    if request.method == "POST":
        return receive_webhook(request)

    return JsonResponse(
        {"detail": "Método não permitido."},
        status=status.HTTP_405_METHOD_NOT_ALLOWED,
    )


# ============================================================
# VERIFICAÇÃO DO WEBHOOK
# ============================================================

def verify_webhook(request):

    mode = request.GET.get("hub.mode")
    token = request.GET.get("hub.verify_token")
    challenge = request.GET.get("hub.challenge")

    if (
        mode == "subscribe"
        and token
        and token == settings.VERIFY_TOKEN
        and challenge
    ):
        print(
            "\n[WEBHOOK] Verificado com sucesso!",
            flush=True,
        )

        return HttpResponse(
            challenge,
            content_type="text/plain",
            status=status.HTTP_200_OK,
        )

    print(
        "\n[WEBHOOK] Falha na verificação.",
        flush=True,
    )

    return JsonResponse(
        {"detail": "Token de verificação inválido."},
        status=status.HTTP_403_FORBIDDEN,
    )


# ============================================================
# VALIDAÇÃO DA ASSINATURA DA META
# ============================================================

def validate_signature(request) -> bool:

    signature = request.headers.get("X-Hub-Signature-256")

    if not signature or not settings.APP_SECRET:
        return False

    expected_signature = hmac.new(
        key=settings.APP_SECRET.encode("utf-8"),
        msg=request.body,
        digestmod=hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(
        signature.encode("utf-8"),
        f"sha256={expected_signature}".encode("utf-8"),
    )


# ============================================================
# RECEBIMENTO DOS EVENTOS
# ============================================================

def receive_webhook(request):

    if not validate_signature(request):

        print(
            "\n[WEBHOOK] Assinatura inválida.",
            flush=True,
        )

        return JsonResponse(
            {"detail": "Assinatura inválida."},
            status=status.HTTP_403_FORBIDDEN,
        )

    try:
        payload = json.loads(request.body)

    except (json.JSONDecodeError, UnicodeDecodeError):

        return JsonResponse(
            {"detail": "JSON inválido."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not isinstance(payload, dict):

        return JsonResponse(
            {"detail": "Payload inválido."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    print(
        "\n[WEBHOOK] Evento recebido.",
        flush=True,
    )

    for entry in get_items(payload, "entry"):

        for change in get_items(entry, "changes"):

            field = change.get("field")
            value = change.get("value")

            if not isinstance(value, dict):
                continue

            match field:

                case "messages":
                    process_messages(value)
                    process_statuses(value)

                case "account_alerts":

                    print(
                        "[WEBHOOK] Alerta da conta recebido.",
                        flush=True,
                    )

                    if settings.WEBHOOK_VERBOSE:
                        print(
                            json.dumps(
                                value,
                                indent=4,
                                ensure_ascii=False,
                            ),
                            flush=True,
                        )

                case _:

                    print(
                        f"[WEBHOOK] Evento recebido: {field}",
                        flush=True,
                    )

    return JsonResponse(
        {"status": "ok"},
        status=status.HTTP_200_OK,
    )


# ============================================================
# TRATAMENTO DE LISTAS DO PAYLOAD
# ============================================================

def get_items(data: dict, key: str) -> list:

    items = data.get(key, [])

    if not isinstance(items, list):
        return []

    return [
        item
        for item in items
        if isinstance(item, dict)
    ]


# ============================================================
# CONVERSÃO DE TIMESTAMP
# ============================================================

def convert_timestamp(timestamp) -> datetime | None:

    if timestamp is None:
        return None

    try:
        return datetime.fromtimestamp(
            int(timestamp),
            tz=timezone.utc,
        )

    except (ValueError, TypeError, OverflowError, OSError):
        return None


# ============================================================
# PROCESSAMENTO DE MENSAGENS
# ============================================================

def process_messages(value: dict) -> None:

    contacts = {
        contact.get("wa_id"): contact
        for contact in get_items(value, "contacts")
        if contact.get("wa_id")
    }

    metadata = value.get("metadata") or {}

    if not isinstance(metadata, dict):
        metadata = {}

    phone_number_id = metadata.get("phone_number_id")

    display_phone_number = metadata.get("display_phone_number")

    for message in get_items(value, "messages"):

        sender = message.get("from")
        message_id = message.get("id")
        message_type = message.get("type")
        timestamp = message.get("timestamp")

        contact = contacts.get(sender, {})
        profile = contact.get("profile") or {}

        name = (
            profile.get("name")
            if isinstance(profile, dict)
            else None
        )

        date = convert_timestamp(timestamp)

        print("\n========== NOVA MENSAGEM ==========")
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

                text = message.get("text") or {}

                body = (
                    text.get("body")
                    if isinstance(text, dict)
                    else None
                )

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

            case "order":

                print("Pedido:", message.get("order"))

            case "system":

                print("Sistema:", message.get("system"))

            case _:

                print(
                    json.dumps(
                        message,
                        indent=4,
                        ensure_ascii=False,
                    )
                )

        print(
            "===================================",
            flush=True,
        )


# ============================================================
# PROCESSAMENTO DOS STATUS DAS MENSAGENS
# ============================================================

def process_statuses(value: dict) -> None:

    for message_status in get_items(value, "statuses"):

        message_id = message_status.get("id")
        recipient_id = message_status.get("recipient_id")
        current_status = message_status.get("status")
        timestamp = message_status.get("timestamp")

        date = convert_timestamp(timestamp)

        print("\n======= STATUS DA MENSAGEM =======")
        print(f"Status: {current_status}")
        print(f"Data UTC: {date}", flush=True)

        if settings.WEBHOOK_VERBOSE:

            print(f"ID: {message_id}")
            print(f"Destinatário: {recipient_id}")

            if current_status == "failed":

                errors = message_status.get("errors", [])

                print(
                    "Erros:",
                    json.dumps(
                        errors,
                        indent=4,
                        ensure_ascii=False,
                    ),
                )

        print(
            "===================================",
            flush=True,
        )