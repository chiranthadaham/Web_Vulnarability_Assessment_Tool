"""Scan workflow and native desktop entry point."""
import argparse
import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
import requests
from target_validator import validate_url
from scope_manager import ScopeManager
from session_manager import SessionManager
from http_engine import HTTPEngine
from web_crawler import WebCrawler, CrawlResult
from js_analyzer import JavaScriptAnalyzer
from technology_detector import TechnologyDetector
from endpoint_analyzer import EndpointAnalyzer
from security_detector import SecurityDetector
from xss_detector import XSSDetector
from sqli_detector import SQLiDetector
from detector_common import ScanContext
from detector_registry import DETECTOR_CLASSES, DETECTOR_NAMES
from finding_manager import FindingManager
from verifier import VulnerabilityVerifier
from risk_manager import RiskManager
from database_manager import DatabaseManager
from export_manager import ExportManager
from notification_manager import NotificationManager
from plugin_manager import PluginManager
from config_manager import ConfigurationManager
from logger import configure_logging
from scan_control import ScanCancelled, check_cancelled
from scan_profiles import profile, apply_profile
from parallel_analysis import READ_ONLY_DETECTORS, analyze_independently


def run_scan(target, *, active=False, max_depth=None, max_pages=None, max_requests=None,
             timeout=10, delay=0.02, output="results", allowed_hosts=None, allowed_ports=None,
             allowed_paths=None, headers=None, cookies=None, time_based=False, thorough=False, progress=None,
             detector_options=None, verification=True, pdf_reports=False, plugins=None,
             scan_id=None, owner=None, cancel_event=None, crawl_workers=4, intensity=4):
    def update(stage, percent):
        if 5 < percent < 95:
            check_cancelled(cancel_event)
        if progress:
            progress(stage, percent)
    selected_profile = profile(intensity)
    max_pages, max_depth, time_based, thorough = apply_profile(intensity, max_pages, max_depth, time_based, thorough)
    update("Validating target", 5)
    target = target.strip()
    if isinstance(crawl_workers,bool) or not isinstance(crawl_workers,int) or not 1 <= crawl_workers <= 32:
        raise ValueError('crawl_workers must be between 1 and 32')
    if "://" not in target:
        target = "https://" + target
    if time_based and not active:
        raise ValueError("Time-based SQLi requires active testing")
    if (max_pages is not None and max_pages < 1) or (max_depth is not None and max_depth < 0):
        raise ValueError("Invalid crawl limits")
    scope = ScopeManager(target, allowed_hosts, allowed_ports, allowed_paths)
    context = None
    scan_id = scan_id or uuid.uuid4().hex
    plugin_manager = PluginManager()
    for path in plugins or []:
        plugin_manager.load_file(path)
    detector_classes = plugin_manager.detectors()
    manager = SessionManager(headers=headers, cookies=cookies)
    engine = HTTPEngine(scope, manager.session, timeout, max_requests, delay, cancel_event=cancel_event)
    started = datetime.now(timezone.utc)
    folder = Path(output) / (started.strftime("%Y%m%dT%H%M%S%fZ"))
    result = {"scan_id":scan_id,"target": target, "started_at": started.isoformat(), "status": "running", "errors": {},
              "active_testing": active, "scan_limits": {"max_pages": max_pages, "max_depth": max_depth, "max_requests": max_requests}, "limitations": ["Verification rechecks supported evidence; reproduced behavior is not proof of application-specific exploitability. XSS execution, SQLi impact and unsupported workflows still require independent assessment.",
              "Static crawling may miss browser-generated pages and endpoints."]}
    result['intensity'] = selected_profile
    if intensity < 4:
        result['limitations'].append(f"{selected_profile['name']} intensity limits discovery and/or probes. Results are provisional; use Maximum for fuller coverage.")
    result["detector_catalog"] = {"security": "Security configuration", "xss": "Cross-site scripting", "sqli": "SQL injection", **DETECTOR_NAMES}
    result['detector_catalog'].update({cls.key:getattr(cls,'name',cls.key) for cls in detector_classes})
    try:
        validation = validate_url(target, session=engine, timeout=timeout)
        result["validation"] = validation
        if not validation["valid"]:
            result["status"] = "validation_failed"
            if active and validation.get("error_type") == "SSLError":
                from tls_detector import TLSDetector
                context = ScanContext(CrawlResult(target), engine, {}, active=active)
                update("Checking TLS validation failure", 50)
                result["detectors"] = {"tls": TLSDetector().scan(context).to_dict()}
        else:
            update("Discovering pages and forms", 15)
            logging.info("Crawling %s", target)
            crawler = WebCrawler(target, max_depth=max_depth, max_pages=max_pages,
                                 timeout=timeout, max_workers=crawl_workers, session=engine, scope_manager=scope)
            with engine.parallel_requests():
                crawl = crawler.crawl()
            result['crawl_workers'] = crawl_workers
            result["crawl"] = crawl.to_dict()
            update("Analyzing technologies and endpoints", 40)
            analyses, analysis_errors = analyze_independently({
                'javascript':lambda:JavaScriptAnalyzer().analyze(engine.responses,scope),
                'technologies':lambda:TechnologyDetector().detect(engine.responses)},crawl_workers,cancel_event)
            if analysis_errors:
                raise ValueError('Discovery analysis failed: '+str(analysis_errors))
            result["javascript"] = analyses['javascript']
            crawl.js_endpoints.update(result["javascript"]["endpoints"])
            result["crawl"] = crawl.to_dict()
            result["technologies"] = analyses['technologies']
            result["attack_surface"] = EndpointAnalyzer().analyze(crawl, scope)
            context = ScanContext(crawl, engine, dict(engine.responses), result["technologies"],
                                  result["javascript"], active, detector_options or {})
            result["detectors"] = {}
            detectors = {"security": lambda: SecurityDetector().scan(crawl)}
            if active:
                detectors.update({"xss": lambda: XSSDetector(session=engine, timeout=timeout, thorough=thorough).scan_crawl_result(crawl),
                                  "sqli": lambda: SQLiDetector(session=engine, timeout=timeout, enable_time_based=time_based).scan_crawl_result(crawl)})
            for cls in detector_classes:
                detectors[cls.key] = lambda cls=cls: cls().scan(context)
            update('Analyzing independent evidence checks',44)
            independent, independent_errors = analyze_independently(
                {name:scan for name,scan in detectors.items() if name in READ_ONLY_DETECTORS},crawl_workers,cancel_event)
            result['parallelism'] = {'workers':crawl_workers,'parallel_stages':['crawling','javascript and technology analysis','read-only evidence detectors'],
                                    'sequential_stages':['active probes','timing comparisons','verification','storage']}
            for index, (name, scan) in enumerate(detectors.items()):
                update("Checking " + result["detector_catalog"][name], 45 + int(48 * index / len(detectors)))
                logging.info("Running %s analysis", name)
                try:
                    if name in independent_errors:
                        raise ValueError(independent_errors[name])
                    result["detectors"][name] = (independent[name] if name in independent else scan()).to_dict()
                    result["detectors"][name].setdefault("coverage", "completed")
                    if result["detectors"][name].get("errors"):
                        result["errors"][name] = result["detectors"][name]["errors"]
                except Exception as error:
                    logging.exception("Detector %s failed", name)
                    result["errors"][name] = str(error)
            if crawl.errors:
                result["errors"]["crawl"] = crawl.errors
            result["status"] = "partial" if result["errors"] or intensity < 4 else "completed"
            result["crawl_exports"] = crawl.export_all(str(folder / "crawl"))
        update('Normalizing findings and rechecking supported evidence',94)
        result['findings'] = FindingManager(scan_id).collect(result.get('detectors',{}))
        result['verification'] = VulnerabilityVerifier().verify(result['findings'],context,enabled=active and verification)
        if result['verification']['errors']:
            result['errors']['verification'] = result['verification']['errors']
            if result['status'] == 'completed':
                result['status'] = 'partial'
        result['risk_summary'] = RiskManager().assess(result['findings'])
    except ScanCancelled:
        result['status'] = 'cancelled'
        result['limitations'].append('Stopped by user. Results contain only findings collected before cancellation; coverage is incomplete.')
        result['findings'] = FindingManager(scan_id).collect(result.get('detectors',{}))
        result['risk_summary'] = RiskManager().assess(result['findings'])
    except (requests.exceptions.RequestException, ValueError) as error:
        result["status"] = "failed"
        result["errors"]["scan"] = str(error)
    finally:
        manager.close()
    result.update({"finished_at": datetime.now(timezone.utc).isoformat(), "requests_sent": engine.requests_sent,
                   "blocked_requests": engine.blocked_requests})
    if context is not None:
        result["requests_sent"] += context.extra_requests
    for key in ("authorization", "ssrf", "file_upload", "xxe", "prototype_pollution", "deserialization"):
        coverage = result.get("detectors", {}).get(key, {})
        if coverage.get("coverage") in ("requires_configuration", "indicator_only"):
            result["limitations"].extend(coverage.get("notes", []))
    update("Saving results", 95)
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder / "scan_results.json"
    result.setdefault('findings',[])
    result.setdefault('risk_summary',RiskManager().assess(result['findings']))
    try:
        ExportManager().export_scan(result,folder,pdf=pdf_reports)
    except Exception as error:
        logging.exception('Report/export generation failed')
        result['errors']['reporting'] = str(error)
        if result['status'] == 'completed': result['status'] = 'partial'
        ExportManager().write_text(destination,json.dumps(result,indent=2,ensure_ascii=False))
    try:
        DatabaseManager(Path(output)/'scanner.db').save_scan(result,owner=owner)
        result['storage'] = {'database':'scanner.db','saved':True}
        DatabaseManager(Path(output)/'scanner.db').save_scan(result,owner=owner)
    except Exception as error:
        logging.exception('Scan database persistence failed')
        result['storage'] = {'saved':False}
        result['errors']['storage'] = str(error)
        if result['status'] == 'completed': result['status'] = 'partial'
    try:
        result['notification'] = NotificationManager(Path(output)/'completion_events.jsonl').notify(result)
        if result.get('storage',{}).get('saved'):
            DatabaseManager(Path(output)/'scanner.db').save_scan(result,owner=owner)
    except Exception as error:
        result.setdefault('warnings',[]).append('Completion metadata could not be saved: '+str(error))
    ExportManager().write_text(destination,json.dumps(result,indent=2,ensure_ascii=False))
    update("Finished", 100)
    return result, destination


def main(argv=None):
    from native_app import main as desktop_main
    desktop_main(argv)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
