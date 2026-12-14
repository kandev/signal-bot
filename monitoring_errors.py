import asyncio
import errno
import socket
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
    pending = [exc]
    seen = set()
    while pending:
        cause = pending.pop()
        if id(cause) in seen:
            continue
        seen.add(id(cause))
        if isinstance(cause, ssl.SSLCertVerificationError):
            return "неуспешна проверка на TLS сертификата"
        if isinstance(cause, ssl.SSLError):
            return "грешка при TLS или проверката на сертификата"
        if isinstance(cause, socket.gaierror):
            return "DNS грешка при разрешаване на името"
        if isinstance(cause, OSError):
            message = {
                errno.ECONNREFUSED: "отказана TCP връзка",
                errno.ECONNRESET: "прекъсната TCP връзка",
                errno.ENETUNREACH: "недостъпна мрежа",
                errno.EHOSTUNREACH: "недостъпен хост",
                errno.ETIMEDOUT: "изтекло време за връзка",
            }.get(cause.errno)
            if message:
                return message
        pending.extend(getattr(cause, "exceptions", ()))
        nested = cause.__cause__ or cause.__context__
        if nested is not None:
            pending.append(nested)
    if isinstance(exc, httpx.TransportError):
        return "няма връзка или връзката е прекъсната"
    if stage == "configuration":
        return "невалидни настройки или недостъпен CA файл"
    return "невалиден API отговор"
