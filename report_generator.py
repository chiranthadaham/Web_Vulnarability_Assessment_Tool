"""Organized HTML and PDF exports using the desktop's shared rating."""
from collections import Counter
from html import escape
from pathlib import Path
from native_rating import assessment, LEVELS

COLORS = {'Critical':'#AE365B','High':'#DC704F','Medium':'#D5A43D','Low':'#5392B7','Informational':'#A0AFB8'}


def ordered_findings(scan):
    return sorted(scan.get('findings', []), key=lambda f: (LEVELS.index(f.get('severity')) if f.get('severity') in LEVELS else 4, f.get('category', f.get('detector', 'Other')), f.get('title', '')))


class ReportGenerator:
    def render_html(self, scan):
        def text(value): return escape('' if value is None else str(value), quote=True)
        rating = assessment(scan)
        parts = ['''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Web Vulnerability Analyzer report</title><style>
        *{box-sizing:border-box}body{max-width:1060px;margin:32px auto;padding:28px;font:15px/1.65 system-ui;color:#193b43;background:#f4f7fa}h1,h2,h3{line-height:1.3}h1{font-size:32px}h2{font-size:22px;margin-top:32px}header,.finding,.panel{background:white;border-radius:16px;padding:24px;margin-bottom:18px}.eyebrow{color:#187e70;font-size:12px;font-weight:700;letter-spacing:1px}.meta{color:#607685;overflow-wrap:anywhere}.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.metric{padding:20px;background:white;border-radius:14px}.value{font-size:32px;font-weight:700}.risk{display:flex;flex-wrap:wrap;gap:12px}.badge{padding:5px 12px;background:#f1f5f7;border-radius:20px;font-size:13px}table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:12px;text-align:left;border-bottom:1px solid #e6edef}th{background:#edf4f4}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.6 monospace;background:#f5f8fa;border-radius:10px;padding:16px}.finding{break-inside:auto;border-left:4px solid #187e70}p{overflow-wrap:anywhere}.muted{color:#607685}.note{color:#607685}@media print{body{background:white;margin:0;padding:0}.metric,.panel,header,.finding{border:1px solid #e6edef}h2,h3{break-after:avoid}}@media(max-width:600px){.metrics{grid-template-columns:1fr}}
        </style></head><body><header><span class="eyebrow">WVA / SECURITY ASSESSMENT</span><h1>Website security report</h1>''']
        parts.append('<p class="meta">'+text(scan.get('target'))+'</p><p class="meta">'+text(scan.get('started_at',''))+' · '+text(scan.get('status','').title())+' · '+text(scan.get('intensity',{}).get('name','Maximum'))+' intensity</p></header>')
        score = str(rating['score']) if rating['score'] is not None else '—'
        parts.append('<div class="metrics"><div class="metric"><span class="muted">Security score</span><div class="value">'+score+' / 100</div><span class="muted">'+('Provisional assessment' if rating['provisional'] else 'Assessment complete')+'</span></div><div class="metric"><span class="muted">Grade</span><div class="value">'+rating['grade']+'</div></div><div class="metric"><span class="muted">Findings</span><div class="value">'+str(len(scan.get('findings',[])))+'</div></div></div>')
        parts.append('<section class="panel"><h2>Risk overview</h2><div class="risk">'+''.join('<span class="badge" style="border-left:3px solid '+COLORS[level]+'">'+level+': '+str(rating['counts'][level])+'</span>' for level in LEVELS)+'</div><p class="muted">'+str(scan.get('crawl',{}).get('pages_crawled',0))+' pages · '+str(scan.get('requests_sent',0))+' requests · '+str(rating['completed'])+' / '+str(rating['total'])+' checks completed</p></section>')
        parts.append('<h2>Detailed findings</h2>')
        for index,finding in enumerate(ordered_findings(scan),1):
            category = scan.get('detector_catalog',{}).get(finding.get('category',finding.get('detector')),finding.get('category','Other').replace('_',' ').title())
            parts.append('<article class="finding" style="border-left-color:'+COLORS.get(finding.get('severity'),'#a0afb8')+'"><span class="eyebrow">'+text(category)+'</span><h3>'+str(index)+'. '+text(finding.get('title',finding.get('vulnerability_type','Finding')))+'</h3><p>'+text(finding.get('severity'))+' · '+text(finding.get('confidence'))+' confidence · '+text(finding.get('verification_status','Not verified'))+'</p><p class="meta">'+text(finding.get('method','GET'))+' '+text(finding.get('url'))+'<br>Parameter: '+text(finding.get('parameter') or 'None')+'</p>')
            for label,key in (('Description','description'),('Impact','impact'),('Recommended action','recommendation')):
                if finding.get(key):parts.append('<p><strong>'+label+'</strong><br>'+text(finding[key])+'</p>')
            evidence='\n\n'.join(finding.get('evidence_items',[])) or finding.get('evidence','')
            if evidence:parts.append('<strong>Evidence</strong><pre>'+text(evidence)+'</pre>')
            if finding.get('verification_reason'):parts.append('<p class="note">'+text(finding['verification_reason'])+'</p>')
            parts.append('</article>')
        if not scan.get('findings'):parts.append('<section class="panel">No findings in the assessed surfaces. This does not establish that the website is vulnerability-free.</section>')
        parts.append('<section class="panel"><h2>Detection coverage</h2><table><tr><th>Check</th><th>Coverage</th><th>Findings</th></tr>')
        for key,label in scan.get('detector_catalog',{}).items():
            detector=scan.get('detectors',{}).get(key,{})
            parts.append('<tr><td>'+text(label)+'</td><td>'+text(detector.get('coverage','Not completed').replace('_',' '))+'</td><td>'+str(len(detector.get('findings',[])))+'</td></tr>')
        parts.append('</table>')
        for key,label in scan.get('detector_catalog',{}).items():
            notes=scan.get('detectors',{}).get(key,{}).get('notes',[])
            if notes:parts.append('<p class="note"><strong>'+text(label)+'</strong><br>'+text('; '.join(notes))+'</p>')
        parts.append('</section><section class="panel"><h2>Methodology and limitations</h2><p class="note">Automated scoped discovery, evidence-based checks and supported rechecks. Scores are heuristic, not CVSS or a security guarantee. Provisional results reflect limited coverage.</p><p class="note">Score: 100 minus severity weights (20 / 12 / 4 / 1) multiplied by the square root of the count at each severity. Critical caps at 59; high caps at 79.</p>')
        for note in scan.get('limitations',[]):parts.append('<p class="note">'+text(note)+'</p>')
        if scan.get('errors'):
            import json
            parts.append('<h3>Scan errors</h3><pre>'+text(json.dumps(scan['errors'],indent=2))+'</pre>')
        parts.append('<p class="meta">Scan ID: '+text(scan.get('scan_id'))+'</p></section></body></html>')
        return ''.join(parts)

    def generate_html(self,scan,path):
        path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(self.render_html(scan),encoding='utf-8');return path

    def generate_pdf(self,scan,path):
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,PageBreak,Flowable
        from math import cos,sin,pi
        fonts=Path(__file__).parent/'assets'/'fonts'
        for name,file in (('WVA','Vera.ttf'),('WVA-Bold','VeraBd.ttf')):
            if name not in pdfmetrics.getRegisteredFontNames():pdfmetrics.registerFont(TTFont(name,str(fonts/file)))
        pdfmetrics.registerFontFamily('WVA',normal='WVA',bold='WVA-Bold',italic='WVA',boldItalic='WVA-Bold')
        teal=colors.HexColor('#187E70');ink=colors.HexColor('#193B43');muted=colors.HexColor('#607685');pale=colors.HexColor('#F2F6F8')
        styles={
            'body':ParagraphStyle('body',fontName='WVA',fontSize=9,leading=14,textColor=ink,spaceAfter=7,wordWrap='CJK'),
            'small':ParagraphStyle('small',fontName='WVA',fontSize=8,leading=12,textColor=muted,spaceAfter=5,wordWrap='CJK'),
            'title':ParagraphStyle('title',fontName='WVA-Bold',fontSize=27,leading=34,textColor=ink,spaceAfter=14),
            'section':ParagraphStyle('section',fontName='WVA-Bold',fontSize=17,leading=23,textColor=ink,spaceBefore=16,spaceAfter=12,keepWithNext=True),
            'finding':ParagraphStyle('finding',fontName='WVA-Bold',fontSize=13,leading=19,textColor=ink,spaceAfter=9,keepWithNext=True,wordWrap='CJK'),
            'metric':ParagraphStyle('metric',fontName='WVA-Bold',fontSize=26,leading=34,textColor=ink,spaceAfter=3),
            'label':ParagraphStyle('label',fontName='WVA-Bold',fontSize=8,leading=12,textColor=teal,spaceAfter=5,keepWithNext=True),
            'evidence':ParagraphStyle('evidence',fontName='WVA',fontSize=8,leading=12,textColor=ink,backColor=pale,borderPadding=9,spaceBefore=8,spaceAfter=12,wordWrap='CJK'),
        }
        def p(value,style='body'):
            return Paragraph(escape('' if value is None else str(value)).replace('\n','<br/>'),styles[style])
        width=A4[0]-88;story=[];rating=assessment(scan)
        class RiskChart(Flowable):
            def __init__(self):super().__init__();self.width=width;self.height=145
            def draw(self):
                c=self.canv;total=sum(rating['counts'].values());angle=90;cx=69;cy=71;radius=53
                c.setFillColor(colors.HexColor('#E7EFF0'));c.circle(cx,cy,radius,stroke=0,fill=1)
                for level in LEVELS:
                    count=rating['counts'][level]
                    if not count or not total:continue
                    extent=360*count/total;c.setFillColor(colors.HexColor(COLORS[level]));path=c.beginPath();path.moveTo(cx,cy)
                    for step in range(max(2,int(extent)+1)):
                        theta=(angle-extent*step/max(1,int(extent)))*pi/180
                        path.lineTo(cx+radius*cos(theta),cy+radius*sin(theta))
                    path.close();c.drawPath(path,stroke=0,fill=1);angle-=extent
                c.setFillColor(colors.white);c.circle(cx,cy,39,stroke=0,fill=1)
                c.setFillColor(ink);c.setFont('WVA-Bold',22);c.drawCentredString(cx,cy-7,str(total))
                for index,level in enumerate(LEVELS):
                    y=118-index*23;c.setFillColor(colors.HexColor(COLORS[level]));c.roundRect(159,y-4,9,9,2,stroke=0,fill=1)
                    c.setFillColor(muted);c.setFont('WVA',10);c.drawString(181,y-3,level)
                    c.setFillColor(ink);c.setFont('WVA-Bold',10);c.drawRightString(width-16,y-3,str(rating['counts'][level]))
        def table(rows,widths,header=True):
            result=Table(rows,colWidths=widths,hAlign='LEFT',repeatRows=1 if header else 0)
            commands=[('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),11),('RIGHTPADDING',(0,0),(-1,-1),11),('TOPPADDING',(0,0),(-1,-1),10),('BOTTOMPADDING',(0,0),(-1,-1),9),('LINEBELOW',(0,0),(-1,-1),.4,colors.HexColor('#DFE8EC'))]
            if header:commands += [('BACKGROUND',(0,0),(-1,0),pale),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#FAFCFD')])]
            result.setStyle(TableStyle(commands));return result
        story += [p('WVA / SECURITY ASSESSMENT','label'),p('Website security report','title'),p(scan.get('target')),p(str(scan.get('started_at',''))+'  |  '+scan.get('intensity',{}).get('name','Maximum')+' intensity','small'),Spacer(1,15)]
        score=str(rating['score']) if rating['score'] is not None else '—'
        tiles=[ [p('SECURITY SCORE','label'),p(score+' / 100','metric'),p('Provisional' if rating['provisional'] else 'Assessment complete','small')], [p('GRADE','label'),p(rating['grade'],'metric'),p('Highest risk: '+rating['risk'],'small')], [p('FINDINGS','label'),p(str(len(scan.get('findings',[]))),'metric'),p(scan.get('status','Unknown').title(),'small')] ]
        metric_table=Table([tiles],colWidths=[width/3]*3)
        metric_table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),pale),('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),14),('TOPPADDING',(0,0),(-1,-1),14),('BOTTOMPADDING',(0,0),(-1,-1),10)]))
        story += [metric_table,p('Risk overview','section'),RiskChart(),p(f"{scan.get('crawl',{}).get('pages_crawled',0)} observed pages  |  {scan.get('requests_sent',0)} HTTP requests  |  {rating['completed']} / {rating['total']} checks completed",'small')]
        categories=Counter(scan.get('detector_catalog',{}).get(f.get('category',f.get('detector')),f.get('category','Other').replace('_',' ').title()) for f in scan.get('findings',[]))
        if categories:
            story += [p('Finding categories','section'),table([[p('CATEGORY','label'),p('FINDINGS','label')]]+[[p(label),p(count)] for label,count in categories.most_common()], [width-85,85])]
        story += [Spacer(1,12),p('Automated evidence-based assessment. Scores are heuristic, not CVSS or a guarantee of security. Provisional results reflect limited coverage.','small'),PageBreak(),p('Detailed findings','section')]
        for index,finding in enumerate(ordered_findings(scan),1):
            label=scan.get('detector_catalog',{}).get(finding.get('category',finding.get('detector')),finding.get('category','Other').replace('_',' ').title())
            story += [p(label.upper(),'label'),p(f"{index:02d}. {finding.get('title',finding.get('vulnerability_type','Finding'))}",'finding'),p(f"{finding.get('severity','Informational')} risk  |  {finding.get('confidence','Unknown')} confidence  |  {finding.get('verification_status','Not verified')}",'small'),p(f"{finding.get('method','GET')} {finding.get('url','')}"),p('Parameter: '+str(finding.get('parameter') or 'None'),'small')]
            for title,key in (('DESCRIPTION','description'),('IMPACT','impact'),('RECOMMENDED ACTION','recommendation')):
                if finding.get(key):story += [p(title,'label'),p(finding[key])]
            evidence='\n\n'.join(finding.get('evidence_items',[])) or finding.get('evidence','')
            if evidence:
                story.append(p('EVIDENCE','label'))
                for start in range(0,len(evidence),1800):story.append(p(evidence[start:start+1800],'evidence'))
            if finding.get('verification_reason'):story.append(p(finding['verification_reason'],'small'))
            story.append(Spacer(1,18))
        if not scan.get('findings'):story.append(p('No findings in the assessed surfaces. This does not establish that the website is vulnerability-free.'))
        story += [PageBreak(),p('Detection coverage','section')]
        rows=[[p('CHECK','label'),p('COVERAGE','label'),p('FINDINGS','label')]]
        for key,label in scan.get('detector_catalog',{}).items():
            detector=scan.get('detectors',{}).get(key,{})
            rows.append([p(label),p(detector.get('coverage','Not completed').replace('_',' ')),p(len(detector.get('findings',[])))])
        story.append(table(rows,[width*.47,width*.36,width*.17]))
        for key,label in scan.get('detector_catalog',{}).items():
            notes=scan.get('detectors',{}).get(key,{}).get('notes',[])
            if notes:
                story.append(p(label,'finding'))
                for note in notes:story.append(p(note,'small'))
        story += [p('Methodology and limitations','section'),p('Scoped discovery, detector probes, supported evidence rechecks, duplicate merging and heuristic risk prioritization.'),p('Score: 100 minus severity weights (critical 20, high 12, medium 4, low 1) multiplied by the square root of each severity count. Critical caps at 59; high caps at 79. Incomplete and reduced-intensity results are provisional.','small')]
        for note in scan.get('limitations',[]):story.append(p(note))
        if scan.get('errors'):
            import json
            story.append(p('Scan errors','section'))
            value=json.dumps(scan['errors'],indent=2)
            for start in range(0,len(value),1800):story.append(p(value[start:start+1800],'evidence'))
        story.append(p('Scan ID: '+str(scan.get('scan_id','')),'small'))
        def decorate(canvas,document):
            canvas.saveState();canvas.setFillColor(teal);canvas.setFont('WVA-Bold',8);canvas.drawString(44,A4[1]-28,'WVA  /  WEB VULNERABILITY ANALYZER')
            canvas.setStrokeColor(colors.HexColor('#DFE8EC'));canvas.line(44,36,A4[0]-44,36)
            canvas.setFillColor(muted);canvas.setFont('WVA',8);canvas.drawString(44,23,'Website security assessment');canvas.drawRightString(A4[0]-44,23,'Page '+str(document.page));canvas.restoreState()
        path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
        SimpleDocTemplate(str(path),pagesize=A4,leftMargin=44,rightMargin=44,topMargin=53,bottomMargin=53,title='Website security report',author='Web Vulnerability Analyzer').build(story,onFirstPage=decorate,onLaterPages=decorate)
        return path
