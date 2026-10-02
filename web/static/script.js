const $ = id => document.getElementById(id);
const names = {security:'Security configuration',xss:'Cross-site scripting',sqli:'SQL injection'};
function element(tag,text,className){const node=document.createElement(tag);node.textContent=text;if(className)node.className=className;return node;}
function showError(message){$('error').textContent=message;$('error').hidden=false;}
function unlock(){$('test-button').disabled=false;$('target').disabled=false;$('test-button').textContent='Test Website';$('stop-button').hidden=true;}
let displayedFindings=[],displayedCatalog={};
const severityOrder=['Critical','High','Medium','Low','Informational'];
const chartColors=['#ae365b','#dd704f','#dcab45','#5593b8','#a4b2bb'];
function categoryKey(f){return f.category||f.detector||'other';}
function categoryLabel(key){return displayedCatalog[key]||key.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());}
function renderFindings(){
  const selected=displayedFindings.filter(f=>($('severity-filter').value==='all'||(f.severity||'Informational')===$('severity-filter').value)&&($('category-filter').value==='all'||categoryKey(f)===$('category-filter').value));
  const rank=f=>{const n=severityOrder.indexOf(f.severity);return n<0?4:n;};
  selected.sort((a,b)=>rank(a)-rank(b)||(b.risk_score||0)-(a.risk_score||0));
  $('filtered-count').textContent=`Showing ${selected.length} of ${displayedFindings.length} findings`;
  $('findings').replaceChildren();const groups=new Map();
  for(const f of selected){const key=categoryKey(f);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);}
  for(const [key,items] of groups){
    const group=element('section','','finding-group');const heading=element('div','','group-heading');heading.append(element('h3',categoryLabel(key)),element('span',`${items.length} findings`,'note'));group.append(heading);
    for(const f of items){
      const item=element('details','','finding');const summary=element('summary','');summary.append(element('span',f.severity||'Informational',`badge ${(f.severity||'informational').toLowerCase()}`),element('span',f.title||f.vulnerability_type||'Potential issue','finding-title'));item.append(summary);
      const body=element('div','','detail-body');body.append(element('p',f.url||'','url'));
      if(f.parameter)body.append(element('p','Parameter: '+f.parameter));
      if(f.description)body.append(element('p',f.description));
      body.append(element('p',`Confidence: ${f.confidence||'Unknown'} · Verification: ${f.verification_status||'Not verified'}`,'note'));
      if(f.risk_score!=null)body.append(element('p',`Finding priority: ${f.risk_score} / 10 (heuristic)`,'note'));
      if(f.verification_reason)body.append(element('p',f.verification_reason,'note'));
      if(f.impact){body.append(element('h4','Why it matters'),element('p',f.impact));}
      if(f.recommendation)body.append(element('h4','Recommended action'),element('p',f.recommendation));
      if(f.evidence_items?.length||f.evidence)body.append(element('h4','Evidence'),element('pre',f.evidence_items?.join('\n\n')||f.evidence,'evidence'));
      item.append(body);group.append(item);
    }$('findings').append(group);
  }
  if(!selected.length)$('findings').append(element('p',displayedFindings.length?'No findings match these filters.':'No potential issues were reported. Review scan coverage; this does not guarantee security.'));
}
function canvasContext(id,width,height){
  const canvas=$(id),scale=window.devicePixelRatio||1;canvas.width=width*scale;canvas.height=height*scale;
  const ctx=canvas.getContext('2d');ctx.scale(scale,scale);return ctx;
}
function renderOverview(result,findings){
  displayedCatalog=result.detector_catalog||names;
  const rating=securityAssessment(result,findings);
  $('result-target').textContent=result.target||'';
  $('security-score').textContent=rating.score??'—';$('security-grade').textContent=rating.grade;
  $('score-description').textContent=!rating.available?'No rating available — the assessment did not complete.':rating.provisional?'Provisional grade · limited coverage.': 'Scan-based grade · review and verify findings.';
  $('coverage-summary').textContent=`${rating.completed} / ${rating.total} checks completed without coverage limitations`;
  $('risk-level').textContent=rating.available?`${rating.risk}${rating.risk==='No issues detected'?'':' risk'}`:'Assessment incomplete';
  $('risk-level').className='badge '+rating.risk.toLowerCase();
  $('risk-legend').replaceChildren();
  for(const level of severityOrder){const row=element('div','','legend-row');row.append(element('span',level,'badge '+level.toLowerCase()),element('strong',rating.counts[level]));$('risk-legend').append(row);}
  const risk=$('risk-chart'),w=risk.clientWidth||190,h=risk.clientHeight||190,ctx=canvasContext('risk-chart',w,h),radius=Math.min(w,h)*.38,total=findings.length;
  ctx.lineWidth=18;ctx.strokeStyle='#e9eff0';ctx.beginPath();ctx.arc(w/2,h/2,radius,0,2*Math.PI);ctx.stroke();let angle=-Math.PI/2;
  severityOrder.forEach((level,index)=>{const part=total?rating.counts[level]/total*2*Math.PI:0;if(part){ctx.strokeStyle=chartColors[index];ctx.beginPath();ctx.arc(w/2,h/2,radius,angle,angle+part);ctx.stroke();angle+=part;}});
  ctx.fillStyle='#234149';ctx.textAlign='center';ctx.font='700 30px system-ui';ctx.fillText(total,w/2,h/2+4);ctx.font='11px system-ui';ctx.fillStyle='#6c8288';ctx.fillText('findings',w/2,h/2+24);
  risk.setAttribute('aria-label','Findings by severity: '+severityOrder.map(level=>`${level} ${rating.counts[level]}`).join(', '));
  const categories=new Map();for(const f of findings){const label=categoryLabel(categoryKey(f));categories.set(label,(categories.get(label)||0)+1);}
  const all=[...categories].sort((a,b)=>b[1]-a[1]);let rows=all.slice(0,5);if(all.length>5)rows.push(['Other categories',all.slice(5).reduce((n,row)=>n+row[1],0)]);
  const chart=$('category-chart'),cw=chart.clientWidth||400,ch=215,c=canvasContext('category-chart',cw,ch),max=Math.max(1,...rows.map(row=>row[1]));c.font='12px system-ui';
  rows.forEach(([label,count],i)=>{const y=14+i*34;c.fillStyle='#5c747b';let short=label;while(c.measureText(short).width>cw-55&&short.length>3)short=short.slice(0,-2)+'…';c.fillText(short,0,y);c.fillStyle='#edf3f3';c.fillRect(0,y+7,cw-34,8);c.fillStyle='#3d9c8c';c.fillRect(0,y+7,(cw-34)*count/max,8);c.fillStyle='#24474e';c.fillText(count,cw-22,y+15);});
  if(!rows.length){c.fillStyle='#6c8288';c.fillText('No findings to chart.',12,85);}
  const text=all.map(([label,count])=>`${label}: ${count}`).join(' · ');$('category-summary').textContent=text||'Charts summarize potential findings, not confirmed exploits.';chart.setAttribute('aria-label',text||'No findings by category');
}
$('severity-filter').addEventListener('change',renderFindings);
$('category-filter').addEventListener('change',renderFindings);
let lastRenderedResult=null;
window.addEventListener('resize',()=>{if(lastRenderedResult)renderOverview(lastRenderedResult,displayedFindings);});
function render(result){
  lastRenderedResult=result;
  $('results').hidden=false;
  $('pages').textContent=result.crawl?.pages_crawled||0;
  $('requests').textContent=result.requests_sent||0;
  const findings=Array.isArray(result.findings)?result.findings:Object.entries(result.detectors||{}).flatMap(([key,value])=>(value.findings||[]).map(f=>({...f,category:f.category||key,detector:f.detector||key})));
  $('findings-count').textContent=findings.length;
  renderOverview(result,findings);
  displayedFindings=findings;displayedCatalog=result.detector_catalog||names;
  $('severity-filter').value='all';$('category-filter').replaceChildren(element('option','All categories'));
  $('category-filter').firstChild.value='all';
  for(const key of [...new Set(findings.map(categoryKey))]){const option=element('option',categoryLabel(key));option.value=key;$('category-filter').append(option);}
  $('category-filter').value='all';
  $('checks').replaceChildren();
  const coverageLabels={completed:'Finished',partial:'Finished with errors',indicator_only:'Indicators only',requires_configuration:'Needs test setup',not_applicable:'No applicable surface',limited_database:'Limited advisory coverage'};
  for(const [name,label] of Object.entries(result.detector_catalog||names)){
    const detector=result.detectors?.[name];
    const row=element('div','','check');
    const info=element('div','');info.append(element('span',label));
    if(detector?.notes?.length){
      const details=element('details','','note');details.append(element('summary','Coverage details'));
      for(const note of detector.notes)details.append(element('p',note));
      info.append(details);
    }
    row.append(info,element('span',result.errors?.[name]?'Finished with errors':detector?(coverageLabels[detector.coverage]||'Finished'):'Not completed'));
    $('checks').append(row);
  }
  $('checks').append(element('p','Every connected detector runs in this assessment. “Indicators only” and “Needs test setup” do not mean a vulnerability has been verified or ruled out.','note'));
  $('technologies').replaceChildren();
  for(const tech of result.technologies||[])$('technologies').append(element('p',`${tech.name}${tech.version?' '+tech.version:''} · ${tech.confidence} confidence`));
  if(!result.technologies?.length)$('technologies').append(element('p','No technologies identified with the available evidence.'));
  renderFindings();
  $('issues').replaceChildren();
  if(result.validation&&!result.validation.valid)$('issues').append(element('p',result.validation.message));
  for(const [name,value] of Object.entries(result.errors||{}))$('issues').append(element('pre',name+': '+JSON.stringify(value,null,2),'evidence'));
  for(const limitation of result.limitations||[])$('issues').append(element('p',limitation));
  $('issues-panel').hidden=!$('issues').children.length;
}
let currentScan=sessionStorage.getItem('website-scan-id');
async function poll(id){
  try{
    const response=await fetch('/api/scans/'+id);
    const job=await response.json();
    if(!response.ok){if(response.status===404)sessionStorage.removeItem('website-scan-id');throw new Error(job.error||'Could not retrieve test progress.');}
    $('progress-panel').hidden=false;
    $('stage').textContent=job.stage;
    $('status').textContent=job.status.replaceAll('_',' ');
    $('progress').value=job.progress;
    $('progress-note').textContent=job.status==='running'?'All checks run automatically. Larger websites and timing checks may take several minutes.':'The test has finished. Review the results below.';
    if(job.status==='running'||job.status==='stopping'){
      $('stop-button').hidden=false;$('stop-button').disabled=job.status==='stopping';$('stop-button').textContent=job.status==='stopping'?'Stopping…':'Stop Scan';
      if(job.status==='stopping')$('progress-note').textContent='No further requests will start. The current request may need to finish or time out; collected findings will be saved.';
      setTimeout(()=>poll(id),1000);return;
    }
    unlock();
    if(job.result){render(job.result);$('download').href='/api/scans/'+id+'/download';for(const format of ['csv','html','pdf'])if($('download-'+format))$('download-'+format).href='/api/scans/'+id+'/download?format='+format;}else showError(job.error||'The test could not finish.');
    loadHistory();
  }catch(error){showError(error.message);unlock();}
}
$('scan-form').addEventListener('submit',async event=>{
  event.preventDefault();
  $('error').hidden=true;$('results').hidden=true;$('progress-panel').hidden=true;
  $('test-button').disabled=true;$('target').disabled=true;$('test-button').textContent='Testing…';
  try{
    const response=await fetch('/api/scans',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name="csrf-token"]').content},body:JSON.stringify({target:$('target').value,intensity:Number($('intensity').value)})});
    const data=await response.json();
    if(!response.ok)throw new Error(data.error||'Could not start the test.');
    currentScan=data.id;sessionStorage.setItem('website-scan-id',data.id);poll(data.id);
  }catch(error){showError(error.message);unlock();}
});
if(currentScan){$('test-button').disabled=true;$('target').disabled=true;poll(currentScan);}
async function loadHistory(){
  if(!$('history'))return;
  try{
    const response=await fetch('/api/history');if(!response.ok)return;
    const data=await response.json();$('history').replaceChildren();
    for(const scan of data.scans||[]){
      const row=element('div','','history-row');
      const link=element('a',scan.target_url);link.href='#';
      link.addEventListener('click',event=>{event.preventDefault();$('error').hidden=true;currentScan=scan.scan_id;sessionStorage.setItem('website-scan-id',currentScan);$('target').value=scan.target_url;poll(currentScan);});
      row.append(link,element('span',`${scan.status} · ${scan.start_time?new Date(scan.start_time).toLocaleString():''}`,'note'));
      $('history').append(row);
    }
    $('history-panel').hidden=!(data.scans||[]).length;
  }catch(error){console.warn('Could not load saved scan history.');}
}
loadHistory();
$('stop-button').addEventListener('click',async()=>{
  if(!currentScan)return;
  $('stop-button').disabled=true;
  try{
    const response=await fetch('/api/scans/'+currentScan+'/stop',{method:'POST',headers:{'X-CSRF-Token':document.querySelector('meta[name="csrf-token"]').content}});
    const data=await response.json();if(!response.ok)throw Error(data.error||'Could not stop the scan.');
    $('stop-button').textContent='Stopping…';
  }catch(error){showError(error.message);$('stop-button').disabled=false;}
});
async function loadSettings(){
  try{const response=await fetch('/api/settings');if(!response.ok)throw Error('Could not load settings.');const data=await response.json();$('parallel-workers').value=data.parallel_workers;}
  catch(error){$('settings-message').textContent=error.message;}
}
$('save-settings').addEventListener('click',async()=>{
  if(!$('parallel-workers').reportValidity())return;
  $('save-settings').disabled=true;
  try{const response=await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name="csrf-token"]').content},body:JSON.stringify({parallel_workers:Number($('parallel-workers').value)})});const data=await response.json();if(!response.ok)throw Error(data.error||'Could not save settings.');$('settings-message').textContent=data.message;}
  catch(error){$('settings-message').textContent=error.message;}
  finally{$('save-settings').disabled=false;}
});
loadSettings();

const intensityLabels=['','Quick · 20 pages, basic probes','Balanced · 75 pages, no timing tests','Deep · 250 pages, all probes','Maximum · Unlimited discovery + all probes'];
$('intensity').addEventListener('input',()=>{$('intensity-label').textContent=intensityLabels[Number($('intensity').value)];});
