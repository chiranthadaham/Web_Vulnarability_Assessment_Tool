"""Shared scanner logging with rotating files and basic credential redaction."""
import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path


class CredentialFilter(logging.Filter):
    def filter(self, record):
        message = record.getMessage()
        message = re.sub(r'(?i)([?&](?:password|token|api_key|session|sessionid|phpsessid)=)[^&\s]+',r'\1[REDACTED]',message)
        message = re.sub(r'(?i)(https?://)[^/\s:@]+:[^/\s@]+@',r'\1[REDACTED]@',message)
        record.msg, record.args = message, ()
        return True


def configure_logging(directory, level=logging.INFO):
    directory = Path(directory)
    directory.mkdir(parents=True,exist_ok=True)
    root = logging.getLogger()
    root.setLevel(level)
    destination = str((directory / 'scanner.log').resolve())
    if not any(isinstance(handler,RotatingFileHandler) and handler.baseFilename == destination for handler in root.handlers):
        handler = RotatingFileHandler(destination,maxBytes=5_000_000,backupCount=3,encoding='utf-8')
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s'))
        handler.addFilter(CredentialFilter())
        root.addHandler(handler)
    return logging.getLogger('scanner')
