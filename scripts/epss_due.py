"""Daily EPSS due check; corrupt artifacts are not evidence of a completed run."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
from build_feed import load_payload, age_hours

def due(path: Path, now: datetime) -> bool:
    payload = load_payload(path)
    stamp = payload.get("generated_at")
    if age_hours(stamp, now) is None:
        return True
    published = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    target = (now if now.hour >= 12 else now-timedelta(days=1)).date()
    return published.date() < target

if __name__ == "__main__":
    print("yes" if due(Path("data/movers.json"), datetime.now(timezone.utc)) else "no")
