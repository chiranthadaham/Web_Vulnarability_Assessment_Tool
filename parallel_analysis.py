"""Run independent, read-only analyses with ordered result collection."""
from concurrent.futures import ThreadPoolExecutor
from scan_control import check_cancelled

# Audited built-ins: these consume discovery evidence without sending requests
# or changing scan/session state. Unknown plugins are always sequential.
READ_ONLY_DETECTORS = frozenset({'security','csrf','sensitive_data','misconfiguration','cve'})

def analyze_independently(tasks, workers=4, cancel_event=None):
    results, errors = {}, {}
    def run(task):
        check_cancelled(cancel_event)
        return task()
    with ThreadPoolExecutor(max_workers=workers,thread_name_prefix='evidence-analysis') as pool:
        futures = {name:pool.submit(run,task) for name,task in tasks.items()}
        for name,future in futures.items():
            try:
                results[name] = future.result()
            except Exception as error:
                errors[name] = str(error)
            check_cancelled(cancel_event)
    return results, errors
