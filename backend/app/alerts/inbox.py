"""Compose authorized local inbox items while keeping source actions separate."""

from fastapi import HTTPException


class PersonalInbox:
    def __init__(self, alerts, gmail_warnings):
        self.alerts = alerts
        self.gmail = gmail_warnings

    def inbox(self, db, account, limit, offset):
        gmail_rows = self.gmail.visible_rows(db, account, limit + offset)
        if not gmail_rows:
            return self.alerts.inbox(db, account, limit, offset)

        entries = [(row["priority"], -row["created"], row["id"], None)
                   for row in self.alerts.inbox_index(db, account, limit + offset)]
        entries.extend((row["priority"], -row["created_at"], "gmail-" + row["id"], row) for row in gmail_rows)
        entries.sort(key=lambda entry: entry[:3])
        return [self.gmail.inbox_item(row) if row is not None else self.alerts.details(db, account, identifier)
                for _, _, identifier, row in entries[offset:offset + limit]]

    def summary(self, db, account):
        summary = self.alerts.summary(db, account)
        effective, total, unread = self.gmail.counts(db, account)
        return {**summary, "effective": summary["effective"] or effective,
                "total": summary["total"] + total, "unread": summary["unread"] + unread,
                "legacy_effective": summary["effective"],
                "gmail_fixture": {"effective": effective, "total": total, "unread": unread}}

    def details(self, db, account, identifier):
        if not identifier.startswith("gmail-"):
            return self.alerts.details(db, account, identifier)
        row = self.gmail.details(db, account, identifier.removeprefix("gmail-"))
        if row is None:
            raise HTTPException(404, "Alert not found")
        return self.gmail.inbox_item(row)

    def acknowledge(self, db, account, identifier):
        if not identifier.startswith("gmail-"):
            return self.alerts.acknowledge(db, account, identifier)
        row = self.gmail.acknowledge(db, account, identifier.removeprefix("gmail-"))
        if row is None:
            raise HTTPException(404, "Alert not found")
        return self.gmail.inbox_item(row)
