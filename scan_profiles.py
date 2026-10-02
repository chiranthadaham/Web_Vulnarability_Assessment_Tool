"""Explicit coverage presets; maximum remains unlimited by default."""
PROFILES = {
    1: {'name': 'Quick', 'max_pages': 20, 'max_depth': 2, 'time_based': False, 'thorough': False,
        'description': '20 pages · basic probes · no timing tests'},
    2: {'name': 'Balanced', 'max_pages': 75, 'max_depth': 4, 'time_based': False, 'thorough': True,
        'description': '75 pages · expanded probes · no timing tests'},
    3: {'name': 'Deep', 'max_pages': 250, 'max_depth': 8, 'time_based': True, 'thorough': True,
        'description': '250 pages · all probes, including timing tests'},
    4: {'name': 'Maximum', 'max_pages': None, 'max_depth': None, 'time_based': True, 'thorough': True,
        'description': 'Unlimited discovery · all probes'},
}

def profile(level):
    if isinstance(level, bool) or not isinstance(level, int) or level not in PROFILES:
        raise ValueError('Intensity must be a whole number from 1 to 4')
    return {'level': level, **PROFILES[level]}

def apply_profile(level, max_pages, max_depth, time_based, thorough):
    selected = profile(level)
    def ceiling(current, preset):
        if preset is None: return current
        return preset if current is None else min(current, preset)
    return (ceiling(max_pages, selected['max_pages']), ceiling(max_depth, selected['max_depth']),
            time_based and selected['time_based'], thorough and selected['thorough'])
