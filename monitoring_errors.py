import asyncio
import ssl

import httpx


def monitoring_error(exc, stage):
    """Describe the failure without exposing URLs, tokens or response bodies."""
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        message = {
            401: "неуспешна автентикация",
            403: "отказан достъп",
            404: "API адресът не е намерен",
        }.get(status)
        return f"HTTP {status} — {message}" if message else f"HTTP {status}"
    if isinstance(exc, (asyncio.TimeoutError, httpx.TimeoutException)):
        return "изтекло време за отговор"
    cause = exc
    while cause is not None:
        if isinstance(cause, ssl.SSLError):
            return "грешка при TLS или проверката на сертификата"
        cause = cause.__cause__
    if isinstance(exc, httpx.TransportError):
        return "няма връзка или връзката е прекъсната"
    if stage == "configuration":
        return "невалидни настройки или недостъпен CA файл"
    return "невалиден API отговор"
