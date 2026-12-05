"""Timezone-aware wall-clock schedules, UTC storage, no external delivery."""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

DEFAULT = dict(timezone="UTC", quiet_enabled=True, quiet_start="22:00", quiet_end="07:00",
               digest="twice", override_high=False)


def minute(value):
    h,m=map(int,value.split(":"))
    return h*60+m


def wall_slot(day, value, zone):
    # Resolve skipped local minutes forward; choose first occurrence of folds.
    naive=datetime.combine(day, datetime.min.time())+timedelta(minutes=minute(value))
    for _ in range(180):
        candidate=naive.replace(tzinfo=zone,fold=0)
        stamp=candidate.timestamp()
        if datetime.fromtimestamp(stamp,zone).replace(tzinfo=None)==naive:
            return stamp
        naive+=timedelta(minutes=1)
    raise ValueError("Unsupported local time transition")


def quiet_until(now,p):
    if not p["quiet_enabled"]:
        return now
    z=ZoneInfo(p["timezone"])
    local=datetime.fromtimestamp(now,z)
    start,end=minute(p["quiet_start"]),minute(p["quiet_end"])
    m=local.hour*60+local.minute
    if start<end:
        inside=start<=m<end
        day=local.date()
    else:
        inside=m>=start or m<end
        day=local.date()+timedelta(days=int(m>=start))
    if not inside:
        return now
    # Fold-safe: if first occurrence of end already passed, use second.
    stamp=wall_slot(day,p["quiet_end"],z)
    if stamp<now:
        later=datetime.fromtimestamp(stamp,z).replace(fold=1).timestamp()
        stamp=max(stamp,later)
    return max(now,stamp)


def due(now,priority,p):
    if priority=="P3":
        return None
    if priority=="P0":
        return now if p["override_high"] else quiet_until(now,p)
    if p["digest"]=="manual":
        return None
    zone=ZoneInfo(p["timezone"])
    day=datetime.fromtimestamp(now,zone).date()
    slots=["09:00","18:00"] if p["digest"]=="twice" else ["09:00"]
    for offset in (0,1,2):
        for value in slots:
            stamp=wall_slot(day+timedelta(days=offset),value,zone)
            if stamp>=now:
                return quiet_until(stamp,p)
    raise ValueError("No digest slot")
