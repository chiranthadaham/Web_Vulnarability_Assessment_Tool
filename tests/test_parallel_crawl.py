import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import requests
from http_engine import HTTPEngine, RequestLimitError, ScopeError
from scope_manager import ScopeManager
from scan_control import ScanCancelled
from web_crawler import WebCrawler
from test_core_integration import response

class ParallelCrawlTests(unittest.TestCase):
    def test_crawl_requests_overlap_with_isolated_sessions(self):
        target='http://lab.test';barrier=threading.Barrier(4);sessions=set();guard=threading.Lock()
        def request(session,method,url,**kwargs):
            if url.rstrip('/')==target:
                return response(url,''.join(f'<a href="/page{i}">Page</a>' for i in range(4)))
            if '/page' in url:
                with guard:sessions.add(id(session))
                barrier.wait(timeout=3)
                answer=response(url,'<p>Done</p>');answer.cookies.set('visited'+url[-1],'yes',domain='lab.test',path='/')
                return answer
            return response(url,'',status=404)
        with requests.Session() as session:
            engine=HTTPEngine(ScopeManager(target),session,delay=0)
            crawler=WebCrawler(target,session=engine,scope_manager=engine.scope,max_workers=4,max_depth=1)
            with patch.object(requests.Session,'request',request),engine.parallel_requests():
                result=crawler.crawl()
            self.assertEqual(result.pages_crawled,5)
            self.assertEqual(len(sessions),4)
            self.assertEqual(len(session.cookies),4)
            self.assertFalse(engine._parallel)
            self.assertEqual(engine._worker_sessions,[])

    def test_parallel_budget_is_atomic(self):
        sent=[];guard=threading.Lock()
        def request(session,method,url,**kwargs):
            with guard:sent.append(url)
            return response(url)
        with requests.Session() as session:
            engine=HTTPEngine(ScopeManager('http://lab.test'),session,max_requests=3,delay=0)
            def fetch(index):
                try:engine.get('http://lab.test/page'+str(index));return True
                except RequestLimitError:return False
            with patch.object(requests.Session,'request',request),engine.parallel_requests(),ThreadPoolExecutor(max_workers=8) as pool:
                outcomes=list(pool.map(fetch,range(20)))
            self.assertEqual(sum(outcomes),3)
            self.assertEqual(len(sent),3)
            self.assertEqual(engine.requests_sent,3)

    def test_parallel_redirect_scope_and_cancellation(self):
        event=threading.Event();calls=[]
        def request(session,method,url,**kwargs):
            calls.append(url)
            return response(url,status=302,headers={'Location':'http://outside.test/'})
        with requests.Session() as session:
            engine=HTTPEngine(ScopeManager('http://lab.test'),session,delay=0,cancel_event=event)
            with patch.object(requests.Session,'request',request),engine.parallel_requests():
                with self.assertRaises(ScopeError):engine.get('http://lab.test/')
                event.set()
                with self.assertRaises(ScanCancelled):engine.get('http://lab.test/other')
            self.assertEqual(calls,['http://lab.test/'])
