"""Local Flask dashboard with background scans."""
import copy
import hashlib
import hmac
import secrets
import threading
import uuid
from pathlib import Path
from flask import Flask, jsonify, render_template, request, session
from flask import Response
from scope_manager import ScopeManager
from database_manager import DatabaseManager
from export_manager import ExportManager
from report_generator import ReportGenerator
from config_manager import ConfigurationManager


def create_app(scan_runner=None, output=None, settings=None):
    if scan_runner is None:
        from main import run_scan
        scan_runner = run_scan
    app = Flask(__name__)
    app.config['TEMPLATES_AUTO_RELOAD'] = True
    @app.context_processor
    def asset_versions():
        def asset_version(filename):
            return hashlib.sha256((Path(app.static_folder)/filename).read_bytes()).hexdigest()[:12]
        return {'asset_version':asset_version}
    output = output or str(Path(__file__).resolve().parents[1] / "results")
    output_path = Path(output)
    output_path.mkdir(parents=True,exist_ok=True)
    secret_file = output_path/'dashboard_session.key'
    try:
        with secret_file.open('x',encoding='utf-8') as handle:
            handle.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    app.secret_key = secret_file.read_text(encoding='utf-8').strip()
    if len(app.secret_key) < 32:
        raise ValueError('Invalid dashboard session key')
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=8192)
    settings = ConfigurationManager(output_path/'settings.json').validate(settings or {})
    database = DatabaseManager(output_path/'scanner.db')
    app.extensions['database'] = database
    jobs, lock = {}, threading.RLock()
    cancel_events = {}
    app.extensions['scan_cancel_events'] = cancel_events
    app.extensions["scan_jobs"] = jobs

    @app.get("/")
    def index():
        session.setdefault("owner", uuid.uuid4().hex)
        session.setdefault("csrf", secrets.token_urlsafe(32))
        return render_template("index.html", csrf=session["csrf"])

    @app.post("/api/scans")
    def start_scan():
        if not session.get("csrf") or not hmac.compare_digest(request.headers.get("X-CSRF-Token", ""), session["csrf"]):
            return jsonify(error="Refresh this page before starting a test."), 403
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("target"), str):
            return jsonify(error="Enter a website URL."), 400
        target = data["target"].strip()
        if not target or len(target) > 2048:
            return jsonify(error="Enter a valid website URL."), 400
        if "://" not in target:
            target = "https://" + target
        try:
            ScopeManager(target)
        except ValueError:
            return jsonify(error="Enter an HTTP or HTTPS URL without embedded credentials."), 400
        try:
            from scan_profiles import profile
            profile(data.get('intensity',4))
        except ValueError:
            return jsonify(error='Choose an intensity from 1 to 4.'),400
        with lock:
            if any(job["status"] in ('running','stopping') for job in jobs.values()):
                return jsonify(error="A website test is already running. Wait for it to finish."), 409
            if len(jobs) >= 20:
                jobs.pop(next(iter(jobs)))
            scan_id = uuid.uuid4().hex
            cancel_events[scan_id] = threading.Event()
            jobs[scan_id] = {"owner": session["owner"], "id": scan_id, "target": target,
                             "status": "running", "stage": "Starting website test", "progress": 0, "result": None}
            owner = session['owner']
            scan_settings = {**settings,'crawl_workers':session.get('parallel_workers',settings['crawl_workers']),'intensity':data.get('intensity',4)}

        def update(stage, percent):
            with lock:
                if jobs[scan_id]['status'] != 'stopping':
                    jobs[scan_id].update(stage=stage, progress=percent)

        def worker():
            try:
                result, _ = scan_runner(target, active=True, time_based=True, thorough=True,
                                       output=output, progress=update, scan_id=scan_id, owner=owner, cancel_event=cancel_events[scan_id], **scan_settings)
                result.setdefault('scan_id',scan_id)
                result.setdefault('target',target)
                database.save_scan(result,owner=owner)
                with lock:
                    jobs[scan_id].update(status=result["status"], result=result, progress=100,
                                         stage="Scan stopped" if result['status']=='cancelled' else "Test finished" if result["status"] == "completed" else "Test finished with issues")
            except Exception:
                app.logger.exception("Website scan failed")
                failed = {'scan_id':scan_id,'target':target,'status':'failed','findings':[],
                          'errors':{'scan':'The test could not finish. Check the server log for details.'}}
                try:
                    database.save_scan(failed,owner=owner)
                except Exception:
                    app.logger.exception('Could not persist failed scan')
                with lock:
                    jobs[scan_id].update(status="failed", stage="Test failed", progress=100,
                                         error="The test could not finish. Check the server log for details.")
            finally:
                with lock:
                    cancel_events.pop(scan_id,None)
        threading.Thread(target=worker, name="website-scan-" + scan_id, daemon=True).start()
        return jsonify(id=scan_id), 202

    def owned_job(scan_id):
        with lock:
            job = jobs.get(scan_id)
            if not job:
                if not session.get('owner'):
                    return None
                result = database.get_scan(scan_id,owner=session['owner'])
                return {'id':scan_id,'target':result['target'],'status':result['status'],
                        'stage':'Saved test results','progress':100,'result':result} if result else None
            if job["owner"] != session.get("owner"):
                return None
            snapshot = copy.deepcopy(job)
            snapshot.pop("owner")
            return snapshot

    @app.get("/api/scans/<scan_id>")
    def scan_status(scan_id):
        job = owned_job(scan_id)
        return (jsonify(job), 200) if job is not None else (jsonify(error="Test not found. Start a new test."), 404)

    @app.post('/api/scans/<scan_id>/stop')
    def stop_scan(scan_id):
        if not session.get('csrf') or not hmac.compare_digest(request.headers.get('X-CSRF-Token',''),session['csrf']):
            return jsonify(error='Refresh this page before stopping a scan.'),403
        with lock:
            job=jobs.get(scan_id)
            if job is None or job['owner']!=session.get('owner'):
                return jsonify(error='Active scan not found.'),404
            if job['status'] not in ('running','stopping'):
                return jsonify(status=job['status']),200
            cancel_events[scan_id].set()
            job.update(status='stopping',stage='Stopping scan — waiting for the current request')
        return jsonify(status='stopping'),202

    @app.get("/api/scans/<scan_id>/download")
    def download(scan_id):
        job = owned_job(scan_id)
        if job is None:
            return jsonify(error="Test not found."), 404
        if job.get("result") is None:
            return jsonify(error="Results are not ready yet."), 409
        format = request.args.get('format','json')
        if format == 'json':
            response = jsonify(job['result'])
        elif format == 'csv':
            response = Response(ExportManager().render_csv(job['result']),mimetype='text/csv')
        elif format == 'html':
            response = Response(ReportGenerator().render_html(job['result']),mimetype='text/html')
        elif format == 'pdf':
            from flask import send_file
            import io
            import tempfile
            try:
                with tempfile.TemporaryDirectory() as folder:
                    path = ReportGenerator().generate_pdf(job['result'],Path(folder)/'report.pdf')
                    content = path.read_bytes()
            except ImportError:
                return jsonify(error='PDF support needs the reportlab dependency.'),503
            response = send_file(io.BytesIO(content),mimetype='application/pdf')
        else:
            return jsonify(error='Unsupported export format.'),400
        response.headers["Content-Disposition"] = f'attachment; filename="scan-{scan_id}.{format}"'
        return response

    @app.get('/api/history')
    def history():
        if not session.get('owner'):
            return jsonify(scans=[])
        return jsonify(scans=database.history(owner=session['owner']))

    @app.get('/api/settings')
    def get_settings():
        return jsonify(parallel_workers=session.get('parallel_workers',settings['crawl_workers']),minimum=1,maximum=32)

    @app.post('/api/settings')
    def save_settings():
        if not session.get('csrf') or not hmac.compare_digest(request.headers.get('X-CSRF-Token',''),session['csrf']):
            return jsonify(error='Refresh this page before saving settings.'),403
        data=request.get_json(silent=True)
        value=data.get('parallel_workers') if isinstance(data,dict) else None
        try:
            ConfigurationManager(output_path/'settings.json').validate({**settings,'crawl_workers':value})
        except ValueError:
            return jsonify(error='Enter a whole number from 1 to 32.'),400
        session['parallel_workers']=value
        return jsonify(parallel_workers=value,message='Saved. Applies to your next scan.')

    @app.get('/api/scans/<scan_id>/findings')
    def filtered_findings(scan_id):
        if owned_job(scan_id) is None:
            return jsonify(error='Test not found.'),404
        return jsonify(findings=database.findings(scan_id,severity=request.args.get('severity'),
                       category=request.args.get('category'),verification_status=request.args.get('verification')))

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        return response

    return app
