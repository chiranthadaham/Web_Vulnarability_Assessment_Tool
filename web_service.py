"""Managed loopback-only dashboard with authenticated graceful shutdown."""
import hmac
import json
import os
from pathlib import Path
import secrets
import threading
import time
import webbrowser
import requests
from app_paths import user_directory


def service_record(folder=None):
    return Path(folder or user_directory()) / 'web-service.json'


def stop_service(folder=None, timeout=120):
    record=service_record(folder)
    if not record.exists():return 'Web service is already stopped.'
    state=json.loads(record.read_text(encoding='utf-8'))
    port=state.get('port');token=state.get('token')
    if isinstance(port,bool) or not isinstance(port,int) or not 1<=port<=65535 or not isinstance(token,str):
        raise ValueError('Invalid web service record')
    # Never kill unrelated Python processes or services occupying a port.
    with requests.Session() as session:
        session.trust_env=False
        try:
            response=session.post(f'http://127.0.0.1:{port}/__wva/stop',headers={'X-WVA-Service-Token':token},timeout=5)
        except requests.ConnectionError:return 'Web service is not running.'
        response.raise_for_status()
    deadline=time.monotonic()+timeout
    while record.exists():
        if time.monotonic()>=deadline:raise TimeoutError('Stop requested. The service is still saving results; allow it to finish.')
        time.sleep(.1)
    return 'Web service stopped. Collected scan results were saved.'


def run_web(port=5000, open_browser=False, folder=None, scan_runner=None):
    from flask import request,jsonify
    from werkzeug.serving import make_server
    from config_manager import ConfigurationManager
    from web.app import create_app
    folder=Path(folder or user_directory());folder.mkdir(parents=True,exist_ok=True)
    record=service_record(folder)
    if record.exists():
        state=json.loads(record.read_text(encoding='utf-8'))
        with requests.Session() as session:
            session.trust_env=False
            try:
                response=session.get(f"http://127.0.0.1:{int(state['port'])}/__wva/ping",headers={'X-WVA-Service-Token':state['token']},timeout=2)
                if response.status_code==200:
                    if open_browser:webbrowser.open(f"http://127.0.0.1:{state['port']}/")
                    return
            except (requests.RequestException,KeyError,ValueError):pass
    defaults=ConfigurationManager(Path(__file__).parent/'config'/'scanner.json').load()
    settings=ConfigurationManager(folder/'scanner.json').validate(defaults)
    if (folder/'scanner.json').exists():settings=ConfigurationManager(folder/'scanner.json').load()
    app=create_app(scan_runner=scan_runner,output=str(folder/'results'),settings=settings)
    token=secrets.token_urlsafe(32);stopping=threading.Event()
    @app.before_request
    def refuse_new_scans_during_shutdown():
        if stopping.is_set() and request.path=='/api/scans' and request.method=='POST':
            return jsonify(error='Web service is stopping.'),503
    def authorized():return hmac.compare_digest(request.headers.get('X-WVA-Service-Token',''),token)
    @app.get('/__wva/ping')
    def ping():
        if not authorized():return jsonify(error='Not found'),404
        return jsonify(application='WVA',pid=os.getpid())
    def wait_for_scans():
        for event in list(app.extensions['scan_cancel_events'].values()):event.set()
        while any(job['status'] in ('running','stopping') for job in list(app.extensions['scan_jobs'].values())):time.sleep(.1)
    def shutdown():
        wait_for_scans();server.shutdown()
    @app.post('/__wva/stop')
    def stop():
        if not authorized():return jsonify(error='Not found'),404
        if not stopping.is_set():
            stopping.set();threading.Thread(target=shutdown,name='web-shutdown',daemon=True).start()
        return jsonify(status='stopping'),202
    server=make_server('127.0.0.1',port,app,threaded=True)
    state={'pid':os.getpid(),'port':server.server_port,'token':token}
    temporary=record.with_suffix('.tmp');temporary.write_text(json.dumps(state),encoding='utf-8');temporary.replace(record)
    try:
        if open_browser:webbrowser.open(f'http://127.0.0.1:{server.server_port}/')
        server.serve_forever()
    except KeyboardInterrupt:pass
    finally:
        wait_for_scans();server.server_close()
        if record.exists() and json.loads(record.read_text(encoding='utf-8')).get('token')==token:record.unlink()


def smoke_test(destination):
    """Exercise the real local server and stop workflow without external scans."""
    import tempfile
    from bs4 import BeautifulSoup
    from database_manager import DatabaseManager
    started=threading.Event()
    def fake_scan(target,**kwargs):
        started.set();kwargs['cancel_event'].wait(10)
        result={'scan_id':kwargs['scan_id'],'target':target,'status':'cancelled',
                'crawl':{},'findings':[],'errors':{},'detectors':{},'limitations':[],
                'intensity':{'level':kwargs['intensity'],'name':'Quick'}}
        path=Path(kwargs['output'])/'saved-fixture.json';path.write_text(json.dumps(result),encoding='utf-8')
        return result,path
    with tempfile.TemporaryDirectory() as directory:
        folder=Path(directory);failure=[]
        def serve():
            try:run_web(0,False,folder,fake_scan)
            except BaseException as error:failure.append(error)
        worker=threading.Thread(target=serve,daemon=True);worker.start()
        record=service_record(folder);deadline=time.monotonic()+15
        while not record.exists():
            if failure:raise failure[0]
            if time.monotonic()>deadline:raise TimeoutError('Web service did not start')
            time.sleep(.05)
        state=json.loads(record.read_text());url=f"http://127.0.0.1:{state['port']}"
        with requests.Session() as client:
            client.trust_env=False
            page=client.get(url+'/',timeout=5);page.raise_for_status()
            soup=BeautifulSoup(page.text,'html.parser');assert soup.find(id='intensity')['value']=='4'
            assert client.post(url+'/__wva/stop',headers={'X-WVA-Service-Token':'wrong'},timeout=5).status_code==404
            assert worker.is_alive()
            csrf=soup.find('meta',attrs={'name':'csrf-token'})['content']
            response=client.post(url+'/api/scans',json={'target':'http://fixture.test','intensity':1},headers={'X-CSRF-Token':csrf},timeout=5)
            assert response.status_code==202,response.text
            scan_id=response.json()['id'];assert started.wait(5)
        stop_service(folder);worker.join(10)
        assert not worker.is_alive() and not failure
        assert (folder/'results'/'saved-fixture.json').exists()
        assert DatabaseManager(folder/'results'/'scanner.db').get_scan(scan_id)['status']=='cancelled'
    Path(destination).write_text(json.dumps({'passed':True,'checks':['real loopback web dashboard','Maximum intensity default','unauthorized stop rejected','graceful scan cancellation','results saved','service stopped']}),encoding='utf-8')
