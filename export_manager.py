"""Atomic JSON and formula-safe CSV exports with consolidated reports."""
import csv
import io
import json
import os
import tempfile
from pathlib import Path
from report_generator import ReportGenerator


class ExportManager:
    def write_text(self, path, content):
        path = Path(path); path.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile('w',encoding='utf-8',dir=path.parent,delete=False,newline='') as handle:
            handle.write(content); temporary = handle.name
        os.replace(temporary,path)
        return path

    def render_csv(self, scan):
        stream = io.StringIO(newline='')
        fields = ['finding_id','title','category','url','method','parameter','severity','confidence','verification_status','risk_score','evidence','recommendation']
        writer = csv.DictWriter(stream,fieldnames=fields)
        writer.writeheader()
        for finding in scan.get('findings',[]):
            row = {}
            for field in fields:
                value = '' if finding.get(field) is None else str(finding.get(field))
                if value.lstrip().startswith(('=','+','-','@','\t','\r')):
                    value = "'" + value
                row[field] = value
            writer.writerow(row)
        return stream.getvalue()

    def export_scan(self, scan, directory, pdf=True):
        directory = Path(directory)
        files = {'json':'scan_results.json','csv':'findings.csv','html':'report.html'}
        self.write_text(directory/files['csv'],self.render_csv(scan))
        ReportGenerator().generate_html(scan,directory/files['html'])
        if pdf:
            try:
                ReportGenerator().generate_pdf(scan,directory/'report.pdf')
                files['pdf'] = 'report.pdf'
            except ImportError:
                scan.setdefault('warnings',[]).append('PDF export unavailable: install reportlab from requirements.txt.')
        scan['exports'] = files
        self.write_text(directory/files['json'],json.dumps(scan,indent=2,ensure_ascii=False))
        return files
