"""Cooperative cancellation that detector error handlers must not swallow."""
class ScanCancelled(BaseException):
    pass

def check_cancelled(event):
    if event is not None and event.is_set():
        raise ScanCancelled('Scan stopped by user')
