import re

from web_settings import WEB_SEARCH_KEYWORDS
from vulnerabilities import is_vulnerability_request


# The router intentionally uses only the CURRENT Signal message.
# It is conservative: ambiguous/general language stays "normal" so an
# external data source is never exposed just because one vague word matched.

WEATHER_STRONG_PATTERNS = [
    # English: explicit meteorological concepts.
    r"\bweather\b",
    r"\btemperature(?:s)?\b",
    r"\bhumidity\b",
    r"\bprecipitation\b",
    r"\brain(?:ing|y)?\b",
    r"\bsnow(?:ing|y)?\b",
    r"\bthunderstorm(?:s)?\b",
    r"\bstorm(?:y|s)?\b",
    r"\bheatwave\b",
    r"\bfrost\b",
    r"\bfog(?:gy)?\b",
    r"\bmeteorolog(?:y|ical|ically)\b",
    r"\bwind\s+(?:speed|direction|gusts?)\b",
    r"\bhow\s+(?:strong|fast)\s+is\s+the\s+wind\b",
    r"\bis\s+it\s+windy\b",

    # Bulgarian: explicit meteorological concepts, including definite forms.
    r"\bвремето\b",
    r"\bтемператур(?:а|ата|и|ите)\b",
    r"\bвлажност(?:та)?\b",
    r"\bвалеж(?:ът|а|и|ите)?\b",
    r"\bвали\b",
    r"\bдъжд(?:ът|а|ове|овете)?\b",
    r"\bдъждовн(?:о|а|и)\b",
    r"\bсняг(?:ът|а)?\b",
    r"\bснежи\b",
    r"\bснежн(?:о|а|и)\b",
    r"\bгръмотевичн(?:а|и|о)\b",
    r"\bбур(?:я|ята|и|ите)\b",
    r"\bмъгл(?:а|ата|иво)\b",
    r"\bметеоролог(?:ия|ичен|ична|ично|ични)\b",
    r"\bскорост(?:та)?\s+на\s+вятъра\b",
    r"\bпосока(?:та)?\s+на\s+вятъра\b",
    r"\bсилен\s+ли\s+е\s+вятърът\b",
    r"\bветровито\b",
]


# "forecast" / "прогноза" can mean sales, finance, demand, etc.  Route them
# to weather only when the same CURRENT message also contains a clearly
# meteorological/time/location-style cue.
FORECAST_WORDS = [
    r"\bforecast\b",
    r"\bпрогноз(?:а|ата)\b",
]

FORECAST_WEATHER_CONTEXT = [
    # Time expressions typical of a weather forecast.
    r"\btoday\b",
    r"\btonight\b",
    r"\btomorrow\b",
    r"\bweekend\b",
    r"\bnext\s+(?:day|days|week)\b",
    r"\bthis\s+(?:afternoon|evening|week|weekend)\b",
    r"\b(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b",
    r"\bднес\b",
    r"\bдовечера\b",
    r"\bутре\b",
    r"\bуикенд(?:а|ът)?\b",
    r"\bследващ(?:ия|ите|ата)?\s+(?:ден|дни|седмица)\b",
    r"\b(?:понеделник|вторник|сряда|четвъртък|петък|събота|неделя)\b",

    # Explicit weather/location phrasing.
    r"\bfor\s+(?:the\s+)?weather\b",
    r"\bweather\s+forecast\b",
    r"\bпрогноз(?:а|ата)\s+за\s+времето\b",
]


NAGIOS_PATTERNS = [
    r"\b(?:nagios|zabbix|забикс|заббикс)\b",
    r"\b(?:анализ|анализирай)\s+(?:на\s+)?алармите\b",
    r"\bnagios\s+status\b",
    r"\bnagios\s+alarms?\b",
    r"\bmonitoring\s+(?:status|problems?|alarms?|issues?)\b",
    r"\bcurrent\s+monitoring\s+status\b",
    r"\bcritical\s+services?\b",
    r"\bdisrupted\s+services?\b",
    r"\bhosts?\s+(?:are\s+)?down\b",
    r"\bservices?\s+(?:are\s+)?down\b",
    r"\bmonitored\s+hosts?\b",
    r"\bmonitored\s+services?\b",

    r"\bнагиос\b",
    r"\bстатус(?:ът)?\s+на\s+мониторинга\b",
    r"\bпроблеми\s+в\s+мониторинга\b",
    r"\bаларми\s+в\s+мониторинга\b",
    r"\bкритични\s+услуги\b",
    r"\bпаднал\s+хост\b",
    r"\bпаднали\s+хостове\b",
    r"\bпаднала\s+услуга\b",
    r"\bпаднали\s+услуги\b",
    r"\bнаблюдавани\s+хостове\b",
    r"\bнаблюдавани\s+услуги\b",
]


# In this specific bot these short phrases intentionally mean
# "show current Nagios problems".  Keep the set narrow and explicit.
NAGIOS_GENERIC_PHRASES = {
    "are there any problems",
    "are there any problems?",
    "any problems",
    "any problems?",
    "any issues",
    "any issues?",
    "what is down",
    "what is down?",
    "what's down",
    "what's down?",

    "има ли проблеми",
    "има ли проблеми?",
    "има ли някакви проблеми",
    "има ли някакви проблеми?",
    "какви проблеми има",
    "какви проблеми има?",
    "какво не работи",
    "какво не работи?",
    "има ли аларми",
    "има ли аларми?",
}


def normalize(text):
    return " ".join(
        str(text).strip().split()
    )


def matches_any(text, patterns):
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in patterns
    )


# Exclude clear non-weather domains and general explanations. This remains
# a heuristic, not a semantic classifier.
NON_WEATHER = [
    r"\b(?:sales|revenue|financial|stock|demand|budget)\s+forecast\b",
    r"\bforecast\s+(?:for|of)\s+(?:sales|revenue|demand|stocks|budget)\b",
    r"\bпрогноз(?:а|ата)\s+за\s+(?:продажбите|приходите|бюджета)\b",
    r"\b(?:cpu|gpu|processor|server|body|water|coffee)\s+temperature\b",
    r"\btemperature\s+of\s+(?:the\s+)?(?:cpu|gpu|processor|server|body|water|coffee)\b",
    r"\bтемператур(?:а|ата)\s+на\s+(?:процесора|видеокартата|сървъра|кафето|водата|тялото)\b",
    r"^(?:what is|what are|define|explain)\s+(?:humidity|precipitation|weather|temperature|rain|snow|fog)\s*[?.!]*$",
    r"^(?:какво е|какво означава|каква е)\s+(?:влажност|влажността|температура|температурата|валеж)\s*[?.!]*$",
]


def detect_weather(text):
    if matches_any(text, NON_WEATHER):
        return False
    if matches_any(text, WEATHER_STRONG_PATTERNS):
        return True

    has_forecast_word = matches_any(
        text,
        FORECAST_WORDS,
    )

    if not has_forecast_word:
        return False

    return matches_any(
        text,
        FORECAST_WEATHER_CONTEXT,
    )


def detect_nagios(text):
    normalized_lower = normalize(text).lower()
    if re.match(r"^(?:what is|what does|how to install|how to configure|explain|какво е|какво представлява|как се инсталира|как да конфигурирам)\s+", normalized_lower) and re.search(r"\b(?:nagios|нагиос|zabbix|забикс|заббикс)\b", normalized_lower) and not re.search(r"\b(?:status|problems?|alarms?|статус|проблеми|аларми)\b", normalized_lower):
        return False

    return (
        normalized_lower in NAGIOS_GENERIC_PHRASES
        or matches_any(
            text,
            NAGIOS_PATTERNS,
        )
    )


WEB_PATTERNS = [
    r"https?://", r"\b(?:search|look up|find)\s+(?:the\s+)?(?:web|internet|online)\b",
    r"\b(?:search|look up|find)\s+.{1,150}\s+(?:on the web|online|on the internet)\b",
    r"\b(?:latest|current)\s+(?:version|news|release|price)\b",
    r"\b(?:потърси|търси|провери|намери)\s+.{0,150}(?:интернет|мрежата|онлайн|уеб)\b",
    r"\b(?:последн(?:а|ата|и|ите|ият)|най-нов(?:а|ата|и|ите|ият)|актуалн(?:а|ата|и|ите|ият))\s+(?:версия|версията|новини|цена)\b",
    r"\b(?:search the web|web search|интернет търсене)\b",
    r"^/web(?:\s|$)",
]


def matches_web_keyword(text):
    # Treat configured phrases as literal whole words, never regular expressions.
    for keyword in WEB_SEARCH_KEYWORDS:
        phrase = r"\s+".join(re.escape(word) for word in keyword.split())
        if re.search(r"(?<!\w)" + phrase + r"(?!\w)", text, re.IGNORECASE):
            return True
    return False


def detect_intent(message):
    """Return one of: vulnerabilities, web, weather, nagios, normal.

    Only the current Signal message is inspected. Conversation memory and
    system memory are deliberately not involved in routing.
    """

    text = normalize(message)

    if is_vulnerability_request(text):
        return "vulnerabilities"

    # Explicit URLs/web requests never expose internal Nagios tools.
    if matches_any(text, WEB_PATTERNS) or matches_web_keyword(text):
        return "web"

    weather = detect_weather(text)
    nagios = detect_nagios(text)

    # Ambiguous input is deliberately treated as normal. This is the
    # conservative/fail-closed behavior: do not expose an external tool
    # if the router cannot choose exactly one tool family.
    if weather and nagios:
        return "normal"

    if weather:
        return "weather"

    if nagios:
        return "nagios"

    return "normal"
