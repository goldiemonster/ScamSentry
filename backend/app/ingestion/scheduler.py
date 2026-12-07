"""Single-process local simulation scheduler; no external service."""
import logging
from threading import Event, Thread


class Scheduler:
    def __init__(self, ingestion, interval, *, gmail_fixtures=None):
        self.ingestion, self.interval = ingestion, interval
        self.gmail_fixtures = gmail_fixtures
        self.stop_event = Event()
        self.wake = Event()
        self.thread = Thread(target=self.run, name="synthetic-ingestion", daemon=True)

    def run(self):
        after = ""
        gmail_after = ""
        while not self.stop_event.is_set():
            self.wake.clear()
            try:
                after = self.ingestion.cycle(after)
            except Exception:
                # Never log exception payloads or message content.
                logging.getLogger(__name__).warning("Synthetic scheduler cycle failed")
            if self.gmail_fixtures is not None:
                try:
                    gmail_after = self.gmail_fixtures.cycle(gmail_after)
                except Exception:
                    logging.getLogger(__name__).warning("Synthetic Gmail scheduler cycle failed")
            self.wake.wait(self.interval)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        self.wake.set()
        self.thread.join()
