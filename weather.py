import httpx

from config import (
    WEATHER_API_URL,
    WEATHER_GEOCODING_URL,
    WEATHER_TIMEOUT,
    DEFAULT_WEATHER_LOCATION,
)


WEATHER_CODES = {
    0: "clear sky",
    1: "mainly clear",
    2: "partly cloudy",
    3: "overcast",
    45: "fog",
    48: "depositing rime fog",
    51: "light drizzle",
    53: "moderate drizzle",
    55: "dense drizzle",
    56: "light freezing drizzle",
    57: "dense freezing drizzle",
    61: "slight rain",
    63: "moderate rain",
    65: "heavy rain",
    66: "light freezing rain",
    67: "heavy freezing rain",
    71: "slight snow",
    73: "moderate snow",
    75: "heavy snow",
    77: "snow grains",
    80: "slight rain showers",
    81: "moderate rain showers",
    82: "violent rain showers",
    85: "slight snow showers",
    86: "heavy snow showers",
    95: "thunderstorm",
    96: "thunderstorm with slight hail",
    99: "thunderstorm with heavy hail",
}


def _daily_value(daily, key, index):
    values = daily.get(key) or []
    if index < len(values):
        return values[index]
    return None


async def get_weather(location=None):
    """Return current weather plus a 7-day daily forecast."""

    if not location or not str(location).strip():
        location = DEFAULT_WEATHER_LOCATION

    async with httpx.AsyncClient(
        timeout=WEATHER_TIMEOUT
    ) as client:

        geo = await client.get(
            WEATHER_GEOCODING_URL,
            params={
                "name": location,
                "count": 1,
                "language": "en",
                "format": "json",
            },
        )
        geo.raise_for_status()

        results = geo.json().get("results", [])

        if not results:
            return {
                "error": (
                    "Не успях да намеря посоченото "
                    f"място: {location}"
                )
            }

        place = results[0]

        weather = await client.get(
            WEATHER_API_URL,
            params={
                "latitude": place["latitude"],
                "longitude": place["longitude"],
                "current": (
                    "temperature_2m,"
                    "relative_humidity_2m,"
                    "apparent_temperature,"
                    "precipitation,"
                    "weather_code,"
                    "wind_speed_10m,"
                    "wind_direction_10m"
                ),
                "daily": (
                    "weather_code,"
                    "temperature_2m_max,"
                    "temperature_2m_min,"
                    "apparent_temperature_max,"
                    "apparent_temperature_min,"
                    "precipitation_sum,"
                    "precipitation_probability_max,"
                    "wind_speed_10m_max,"
                    "sunrise,"
                    "sunset"
                ),
                "forecast_days": 7,
                "timezone": "auto",
            },
        )
        weather.raise_for_status()

    data = weather.json()
    current = data.get("current", {})
    current_units = data.get("current_units", {})
    daily = data.get("daily", {})
    daily_units = data.get("daily_units", {})

    if not current.get("time") or current.get("temperature_2m") is None or not daily.get("time"):
        raise RuntimeError("Open-Meteo returned incomplete weather data")
    current_code = current.get("weather_code")

    forecast = []

    for index, date in enumerate(daily.get("time", [])):
        code = _daily_value(
            daily,
            "weather_code",
            index,
        )

        forecast.append({
            "date": date,
            "condition": WEATHER_CODES.get(
                code,
                f"weather code {code}",
            ),
            "temperature_max": _daily_value(
                daily,
                "temperature_2m_max",
                index,
            ),
            "temperature_min": _daily_value(
                daily,
                "temperature_2m_min",
                index,
            ),
            "temperature_unit": daily_units.get(
                "temperature_2m_max",
                "°C",
            ),
            "feels_like_max": _daily_value(
                daily,
                "apparent_temperature_max",
                index,
            ),
            "feels_like_min": _daily_value(
                daily,
                "apparent_temperature_min",
                index,
            ),
            "precipitation_sum": _daily_value(
                daily,
                "precipitation_sum",
                index,
            ),
            "precipitation_unit": daily_units.get(
                "precipitation_sum",
                "mm",
            ),
            "precipitation_probability_max": _daily_value(
                daily,
                "precipitation_probability_max",
                index,
            ),
            "precipitation_probability_unit": daily_units.get(
                "precipitation_probability_max",
                "%",
            ),
            "wind_speed_max": _daily_value(
                daily,
                "wind_speed_10m_max",
                index,
            ),
            "wind_speed_unit": daily_units.get(
                "wind_speed_10m_max",
                "km/h",
            ),
            "sunrise": _daily_value(
                daily,
                "sunrise",
                index,
            ),
            "sunset": _daily_value(
                daily,
                "sunset",
                index,
            ),
        })

    return {
        "location": (
            f"{place.get('name')}, "
            f"{place.get('country')}"
        ),
        "timezone": data.get("timezone"),
        "current": {
            "time": current.get("time"),
            "condition": WEATHER_CODES.get(
                current_code,
                f"weather code {current_code}",
            ),
            "temperature": current.get(
                "temperature_2m"
            ),
            "temperature_unit": current_units.get(
                "temperature_2m",
                "°C",
            ),
            "feels_like": current.get(
                "apparent_temperature"
            ),
            "humidity": current.get(
                "relative_humidity_2m"
            ),
            "humidity_unit": current_units.get(
                "relative_humidity_2m",
                "%",
            ),
            "precipitation": current.get(
                "precipitation"
            ),
            "precipitation_unit": current_units.get(
                "precipitation",
                "mm",
            ),
            "wind_speed": current.get(
                "wind_speed_10m"
            ),
            "wind_speed_unit": current_units.get(
                "wind_speed_10m",
                "km/h",
            ),
            "wind_direction": current.get(
                "wind_direction_10m"
            ),
            "wind_direction_unit": current_units.get(
                "wind_direction_10m",
                "°",
            ),
        },
        "forecast_days": forecast,
    }
