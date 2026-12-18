import asyncio
import json

import websockets

import config
from audit import log_unknown_private_message
from config import (
    ALLOWED_GROUPS,
    ALLOWED_USERS,
    SIGNAL_API_HOST,
    SIGNAL_API_PORT,
    SIGNAL_NUMBER,
)
from intent_router import detect_intent
from memory import (
    get_group_memory_key,
    get_private_memory_key,
    save_bot_to_memory,
    save_to_memory,
)
from nagios import (
    format_status_report,
    get_nagios_problems,
)
from ollama import ask_ollama, summarize_status
from monitoring_format import literal
from signal_client import (
    find_group,
    send_signal,
)
from vulnerabilities import VulnerabilityMonitor
from zabbix import ZABBIX_COMMANDS, format_zabbix_report, zabbix_results, zabbix_status

vulnerability_monitor = VulnerabilityMonitor()


async def combined_status():
    async def nagios_status():
        if getattr(config, "NAGIOS_SERVERS", None) == []:
            return "", 0, True
        data = await get_nagios_problems()
        return format_status_report(data), data["total_incidents"], data["complete"]

    async def zabbix_report():
        results = await zabbix_results()
        count = sum(len(alarms) for _, (alarms, error) in results if error is None)
        complete = all(error is None for _, (_, error) in results)
        return format_zabbix_report(results), count, complete

    results = await asyncio.gather(nagios_status(), zabbix_report(), return_exceptions=True)
    reports = []
    total = 0
    complete = True
    for name, result in zip(("Nagios", "Zabbix"), results):
        if isinstance(result, Exception):
            reports.append(f"{name} · проверката не успя. Провери настройките.")
            complete = False
            continue
        report, count, success = result
        if report:
            reports.append(report)
        total += count
        complete = complete and success
    if not reports:
        return "Няма настроени сървъри."

    report = "\n\n".join(reports)
    if not getattr(config, "OLLAMA_SUMMARY_ENABLED", True):
        return report

    if not complete:
        fallback = f"Непълна проверка. Потвърдени инциденти: {total}."
    elif total:
        fallback = f"Активни инциденти: {total}."
    else:
        fallback = "Няма аларми! Браво, екип — заслужихте си почивка и нещо вкусно! 🌹"
    if not complete and not total:
        return report + "\n\n" + fallback
    try:
        summary = await summarize_status(report, total, complete)
    except Exception as exc:
        print(f"Status summary: {type(exc).__name__}")
        summary = fallback
    return report + "\n\n" + literal(summary)


SIGNAL_WS = (
    f"ws://{SIGNAL_API_HOST}:{SIGNAL_API_PORT}"
    f"/v1/receive/{SIGNAL_NUMBER}"
)


GENERAL_ERROR_MESSAGE = (
    "Съжалявам, възникна техническа грешка при обработката "
    "на съобщението. Моля, опитайте отново след малко."
)

STATUS_ERROR_MESSAGE = (
    "Съжалявам, в момента не успявам да получа данните от Nagios. "
    "Моля, опитайте отново след малко."
)

EMPTY_ANSWER_MESSAGE = (
    "Съжалявам, не успях да генерирам отговор. "
    "Моля, опитайте отново след малко."
)


async def send_error_message(
    message,
    is_group,
    group_id,
    source,
    memory_key,
    group_name,
):
    """Send a Bulgarian error reply and remember it if delivered."""

    try:
        if is_group:
            await send_signal(
                message,
                group_id=group_id,
            )
        else:
            await send_signal(
                message,
                recipient=source,
            )

        save_bot_to_memory(
            memory_key,
            group_name if is_group else None,
            message,
        )

    except Exception as e:
        # If Signal itself is unavailable, there is no remaining
        # channel through which the bot can report the failure.
        print(
            f"Could not send error message: "
            f"{type(e).__name__}: {repr(e)}"
        )


async def receive_messages():
    while True:
        try:
            print(
                "Connecting to Signal..."
            )

            async with websockets.connect(
                SIGNAL_WS
            ) as ws:

                print(
                    "Connected to Signal"
                )

                async for raw in ws:
                    try:
                        data = json.loads(raw)
                    except json.JSONDecodeError:
                        print(
                            "Received invalid JSON"
                        )
                        continue

                    if not isinstance(data, dict):
                        continue
                    envelope = data.get("envelope")
                    if not isinstance(envelope, dict):
                        continue

                    source = envelope.get("sourceNumber") or envelope.get("source")
                    if not isinstance(source, str) or not source or source == SIGNAL_NUMBER:
                        continue

                    source_name = envelope.get(
                        "sourceName"
                    )

                    data_message = envelope.get("dataMessage")
                    if not isinstance(data_message, dict):
                        continue

                    text = data_message.get(
                        "message"
                    )

                    if not isinstance(text, str) or not text.strip():
                        continue

                    text = text.lstrip(
                        "\uFFFC"
                    ).strip()

                    if not text:
                        continue
                    group_info = data_message.get("groupInfo")
                    if "groupInfo" in data_message and group_info is not None and not isinstance(group_info, dict):
                        continue

                    mentions = data_message.get("mentions") or []
                    if not isinstance(mentions, list):
                        mentions = []

                    is_group = (
                        group_info is not None
                    )

                    group_id = None
                    group_name = None
                    memory_key = None

                    # ================================================
                    # GROUP MESSAGE
                    # ================================================

                    if is_group:
                        internal_id = group_info.get(
                            "groupId"
                        )

                        if not isinstance(internal_id, str) or not internal_id:
                            continue
                        group_name = group_info.get("groupName")

                        try:
                            group = await find_group(
                                internal_id
                            )
                        except Exception as e:
                            print(
                                f"Could not retrieve Signal groups: "
                                f"{type(e).__name__}: {repr(e)}"
                            )
                            continue

                        if not group:
                            print(
                                "Unknown Signal group. "
                                "Ignoring message."
                            )
                            continue

                        group_id = group.get(
                            "id"
                        )

                        if group_id not in ALLOWED_GROUPS:
                            print(
                                f"Ignoring unauthorized group: "
                                f"{group_name}"
                            )
                            continue

                        memory_key = (
                            get_group_memory_key(
                                group_id
                            )
                        )

                        # Passive conversation in an allowed group is
                        # remembered but is never sent to Ollama.
                        if not any(
                            isinstance(mention, dict)
                            and mention.get("number") == SIGNAL_NUMBER
                            for mention in mentions
                        ):
                            save_to_memory(
                                memory_key,
                                source,
                                source_name,
                                group_name,
                                text,
                            )
                            continue

                        print(
                            f"\nBot mentioned in allowed group "
                            f"'{group_name}' by {source}:"
                        )
                        # Message content remains in per-chat memory, not journal.

                    # ================================================
                    # PRIVATE MESSAGE
                    # ================================================

                    else:
                        if source not in ALLOWED_USERS:
                            log_unknown_private_message(
                                source,
                                source_name,
                                text,
                            )

                            print(
                                f"Ignoring unauthorized private "
                                f"message from {source}"
                            )
                            continue

                        memory_key = (
                            get_private_memory_key(
                                source
                            )
                        )

                        print(
                            f"\nAuthorized private message "
                            f"from {source}:"
                        )
                        # Message content remains in per-chat memory, not journal.

                    # ================================================
                    # FAST MONITORING STATUS COMMAND
                    # ================================================

                    command = " ".join(text.lower().split())
                    if command in ZABBIX_COMMANDS + (
                        "status",
                        "статус",
                    ):
                        save_to_memory(
                            memory_key,
                            source,
                            source_name,
                            (
                                group_name
                                if is_group
                                else None
                            ),
                            text,
                        )

                        try:
                            if command in ZABBIX_COMMANDS:
                                answer = await zabbix_status() or "Няма настроени Zabbix сървъри."
                            else:
                                answer = await combined_status()

                            if is_group:
                                await send_signal(
                                    answer,
                                    styled=True,
                                    group_id=group_id,
                                )
                            else:
                                await send_signal(
                                    answer,
                                    styled=True,
                                    recipient=source,
                                )

                            save_bot_to_memory(
                                memory_key,
                                (
                                    group_name
                                    if is_group
                                    else None
                                ),
                                answer,
                            )

                        except Exception as e:
                            print(
                                f"Status command error: "
                                f"{type(e).__name__}: "
                                f"{repr(e)}"
                            )

                            await send_error_message(
                                GENERAL_ERROR_MESSAGE if command in ZABBIX_COMMANDS else STATUS_ERROR_MESSAGE,
                                is_group,
                                group_id,
                                source,
                                memory_key,
                                group_name,
                            )

                        continue

                    # ================================================
                    # DETERMINISTIC INTENT ROUTER
                    # ================================================

                    intent = detect_intent(
                        text
                    )

                    print(
                        f"Detected intent: {intent}"
                    )

                    # ================================================
                    # REQUEST HANDLER
                    # ================================================

                    try:
                        # ask_ollama() reads existing memory before
                        # the current message is appended.
                        if intent == "vulnerabilities":
                            answer = await vulnerability_monitor.report()
                        else:
                            answer = await ask_ollama(
                                text,
                                memory_key,
                                intent,
                            )

                    except Exception as e:
                        print(
                            f"Request processing error: "
                            f"{type(e).__name__}: "
                            f"{repr(e)}"
                        )

                        # Remember the request even when its handler fails.
                        save_to_memory(
                            memory_key,
                            source,
                            source_name,
                            (
                                group_name
                                if is_group
                                else None
                            ),
                            text,
                        )

                        await send_error_message(
                            GENERAL_ERROR_MESSAGE,
                            is_group,
                            group_id,
                            source,
                            memory_key,
                            group_name,
                        )
                        continue

                    # Append after processing, avoiding duplication in model prompts.
                    save_to_memory(
                        memory_key,
                        source,
                        source_name,
                        (
                            group_name
                            if is_group
                            else None
                        ),
                        text,
                    )

                    print("Response prepared")

                    if (
                        not isinstance(answer, str)
                        or not answer.strip()
                    ):
                        await send_error_message(
                            EMPTY_ANSWER_MESSAGE,
                            is_group,
                            group_id,
                            source,
                            memory_key,
                            group_name,
                        )
                        continue

                    try:
                        if is_group:
                            await send_signal(
                                answer,
                                group_id=group_id,
                            )
                        else:
                            await send_signal(
                                answer,
                                recipient=source,
                            )

                        save_bot_to_memory(
                            memory_key,
                            (
                                group_name
                                if is_group
                                else None
                            ),
                            answer,
                        )

                    except Exception as e:
                        print(
                            f"Signal send error: "
                            f"{type(e).__name__}: "
                            f"{repr(e)}"
                        )

                        await send_error_message(
                            GENERAL_ERROR_MESSAGE,
                            is_group,
                            group_id,
                            source,
                            memory_key,
                            group_name,
                        )

        except Exception as e:
            print(
                f"Signal connection error: "
                f"{type(e).__name__}: "
                f"{repr(e)}"
            )

        # Back off on clean closes as well as connection errors.
        print("Reconnecting in 5 seconds...")
        await asyncio.sleep(5)


async def main():
    monitor_task = asyncio.create_task(vulnerability_monitor.run(send_signal))
    try:
        await receive_messages()
    finally:
        monitor_task.cancel()
        await asyncio.gather(monitor_task, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(main())
