"""Register detector plugins; load only explicitly configured trusted local code."""
import importlib.util
from pathlib import Path
from detector_registry import DETECTOR_CLASSES


class PluginManager:
    def __init__(self):
        self.registry = {cls.key:cls for cls in DETECTOR_CLASSES}

    def register(self, detector_class):
        key = getattr(detector_class,'key',None)
        if not isinstance(key,str) or not key or not callable(getattr(detector_class,'scan',None)):
            raise ValueError('Plugin must expose a key and scan(context) method')
        if key in self.registry or key in ('security','xss','sqli'):
            raise ValueError('Duplicate detector key: ' + key)
        self.registry[key] = detector_class

    def load_file(self, path):
        path = Path(path).resolve()
        if path.suffix != '.py' or not path.is_file():
            raise ValueError('Plugin must be an existing Python file')
        spec = importlib.util.spec_from_file_location('scanner_plugin_' + path.stem,path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.register(module.DETECTOR_CLASS)

    def detectors(self):
        return list(self.registry.values())
