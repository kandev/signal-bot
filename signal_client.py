import httpx
from config import SIGNAL_API_HOST, SIGNAL_API_PORT, SIGNAL_NUMBER, SIGNAL_TIMEOUT

SIGNAL_SEND = f"http://{SIGNAL_API_HOST}:{SIGNAL_API_PORT}/v2/send"
SIGNAL_GROUPS = f"http://{SIGNAL_API_HOST}:{SIGNAL_API_PORT}/v1/groups/{SIGNAL_NUMBER}"

async def get_signal_groups():
    async with httpx.AsyncClient(timeout=SIGNAL_TIMEOUT) as client:
        r = await client.get(SIGNAL_GROUPS)
        r.raise_for_status()
        return r.json()

async def find_group(internal_id):
    if not isinstance(internal_id, str) or not internal_id:
        return None
    for group in await get_signal_groups():
        if isinstance(group, dict) and group.get("internal_id") == internal_id:
            return group
    return None

async def send_signal(message, recipient=None, group_id=None, *, styled=False):
    payload = {"message": message, "number": SIGNAL_NUMBER}
    if styled:
        payload["text_mode"] = "styled"
    if group_id:
        payload["recipients"] = [group_id]
        print(f"Sending message to group: {group_id}")
    elif recipient:
        payload["recipients"] = [recipient]
        print(f"Sending message to: {recipient}")
    else:
        raise ValueError("Either recipient or group_id is required")
    async with httpx.AsyncClient(timeout=SIGNAL_TIMEOUT) as client:
        r = await client.post(SIGNAL_SEND, json=payload)
        r.raise_for_status()
