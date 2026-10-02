"""Validated persisted scanner settings, with unlimited coverage by default."""
import json
import os
import tempfile
import math
from pathlib import Path


class ConfigurationManager:
    defaults = {'timeout':10.0,'delay':0.02,'max_pages':None,'max_depth':None,'max_requests':None,
                'verification':True,'pdf_reports':True,'plugins':[],'crawl_workers':4,'intensity':4}

    def __init__(self, path):
        self.path = Path(path)

    def validate(self, values):
        unknown = set(values) - set(self.defaults)
        if unknown:
            raise ValueError('Unknown settings: ' + ', '.join(sorted(unknown)))
        result = {**self.defaults, **values}
        for name in ('timeout','delay'):
            value = result[name]
            if isinstance(value,bool) or not isinstance(value,(float,int)) or not math.isfinite(value) or value < 0 or name == 'timeout' and value == 0:
                raise ValueError('Invalid ' + name)
        for name in ('max_pages','max_depth','max_requests'):
            value = result[name]
            if value is not None and (isinstance(value,bool) or not isinstance(value,int) or value < (0 if name == 'max_depth' else 1)):
                raise ValueError('Invalid ' + name)
        for name in ('verification','pdf_reports'):
            if not isinstance(result[name],bool):
                raise ValueError(name + ' must be true or false')
        from scan_profiles import profile
        profile(result['intensity'])
        workers=result['crawl_workers']
        if isinstance(workers,bool) or not isinstance(workers,int) or not 1 <= workers <= 32:
            raise ValueError('crawl_workers must be between 1 and 32')
        if not isinstance(result['plugins'],list) or not all(isinstance(item,str) for item in result['plugins']):
            raise ValueError('plugins must be a list of trusted local file paths')
        return result

    def load(self):
        values = json.loads(self.path.read_text(encoding='utf-8')) if self.path.exists() else {}
        if not isinstance(values,dict):
            raise ValueError('Settings must be a JSON object')
        return self.validate(values)

    def save(self, values):
        result = self.validate(values)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile('w',encoding='utf-8',dir=self.path.parent,delete=False) as handle:
            json.dump(result,handle,indent=2)
            temporary = handle.name
        os.replace(temporary,self.path)
        return result
