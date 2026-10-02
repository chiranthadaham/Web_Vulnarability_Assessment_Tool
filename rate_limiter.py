"""Request pacing without a total-request cap."""
import threading
import time


class RateLimiter:
    def __init__(self, delay=0.1, clock=time.monotonic, sleeper=time.sleep):
        if delay < 0:
            raise ValueError('Request delay must not be negative')
        self.delay, self.clock, self.sleeper = delay, clock, sleeper
        self.last = None
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            wait = 0 if self.last is None else max(0,self.delay-(self.clock()-self.last))
            if wait:
                self.sleeper(wait)
            self.last = self.clock()
            return wait
