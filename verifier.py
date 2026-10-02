"""Recheck supported evidence while keeping exploitability claims conservative."""
import copy
from detector_registry import DETECTOR_CLASSES


class VulnerabilityVerifier:
    replayable = {'open_redirect','command_injection','ssti','cors','http_method','ssrf','xxe','authorization','authentication'}

    def verify(self, findings, context, enabled=True):
        summary = {'reproduced':0,'not_reproduced':0,'not_verified':0,'errors':{}}
        classes = {cls.key:cls for cls in DETECTOR_CLASSES}
        grouped = {}
        for finding in findings:
            finding['status'] = 'Potential'
            finding['verification_status'] = 'Not verified'
            finding['verification_reason'] = 'This finding needs an independent workflow or manual impact assessment.'
            if enabled and context is not None and finding['method'] == 'GET' and finding['detector'] in self.replayable:
                grouped.setdefault(finding['detector'],[]).append(finding)
        for detector, group in grouped.items():
            try:
                # Recheck only affected surfaces; POST forms are never replayed here.
                limited = copy.copy(context)
                limited.crawl = copy.copy(context.crawl)
                urls = {item['url'] for item in group}
                limited.crawl.urls = urls
                limited.crawl.urls_with_params = urls & context.crawl.urls_with_params
                limited.crawl.parameters = {url:context.crawl.parameters.get(url,set()) for url in urls}
                limited.crawl.forms = []
                limited.responses = {url:response for url,response in context.responses.items() if url in urls}
                result = classes[detector]().scan(limited)
                context.extra_requests = limited.extra_requests
                keys = {(f['url'],f.get('parameter'),f['vulnerability_type']) for f in result.findings}
                for finding in group:
                    matched = (finding['url'],finding.get('parameter'),finding['title']) in keys
                    if matched:
                        finding['verification_status'] = 'Reproduced'
                        finding['verification_reason'] = 'Independent detector probes reproduced the evidence. Application-specific exploitability remains unconfirmed.'
                        finding['status'] = 'Reproduced'
                    elif result.errors or result.coverage in ('requires_configuration','indicator_only','not_applicable'):
                        finding['verification_reason'] = 'Verification was inconclusive or lacked required setup; original evidence retained.'
                    else:
                        finding['verification_status'] = 'Not reproduced'
                        finding['verification_reason'] = 'Follow-up probes did not reproduce the finding. This does not prove the original finding was false.'
                if result.errors:
                    summary['errors'][detector] = result.errors
            except Exception as error:
                summary['errors'][detector] = str(error)
        for finding in findings:
            key = {'Reproduced':'reproduced','Not reproduced':'not_reproduced'}.get(finding['verification_status'],'not_verified')
            summary[key] += 1
        return summary
