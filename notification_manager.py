"""Local completion events. No email, webhook or external messaging by default."""
import json
import threading
from datetime import datetime, timezone
from pathlib import Path


class NotificationManager:
    lock = threading.Lock()

    def __init__(self, event_file):
        self.path = Path(event_file)

    def notify(self, scan):
        event = {'scan_id':scan['scan_id'],'target':scan['target'],'status':scan['status'],
                 'findings':len(scan.get('findings',[])),'timestamp':datetime.now(timezone.utc).isoformat()}
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.lock, self.path.open('a',encoding='utf-8') as handle:
            handle.write(json.dumps(event,ensure_ascii=False) + '\n')
        return event

    def events(self, scan_id=None):
        if not self.path.exists():
            return []
        with self.lock:
            values = [json.loads(line) for line in self.path.read_text(encoding='utf-8').splitlines() if line.strip()]
        return [value for value in values if scan_id is None or value['scan_id'] == scan_id]
