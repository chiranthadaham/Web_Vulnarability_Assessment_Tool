/* An explainable scan rating, not CVSS or a security certification. */
function securityAssessment(result, findings) {
  const levels = ['Critical','High','Medium','Low','Informational'];
  const counts = Object.fromEntries(levels.map(level => [level,0]));
  for (const f of findings) counts[levels.includes(f.severity)?f.severity:'Informational']++;
  const catalog = Object.keys(result.detector_catalog || result.detectors || {});
  const completed = catalog.filter(key => result.detectors?.[key] && !result.errors?.[key] && result.detectors[key].coverage === 'completed').length;
  const available = ['completed','partial'].includes(result.status) && !!result.crawl;
  const provisional = result.status !== 'completed' || completed < catalog.length || !catalog.length || (result.intensity?.level || 4) < 4;
  let score = Math.max(0,Math.round(100-Math.sqrt(counts.Critical)*20-Math.sqrt(counts.High)*12-Math.sqrt(counts.Medium)*4-Math.sqrt(counts.Low)));
  if(counts.Critical)score=Math.min(score,59);else if(counts.High)score=Math.min(score,79);
  return {counts,completed,total:catalog.length,coverage:catalog.length?Math.round(100*completed/catalog.length):0,available,provisional,score:available?score:null,
    grade:!available?'—':score>=90?'A':score>=80?'B':score>=70?'C':score>=60?'D':'F',
    risk:counts.Critical?'Critical':counts.High?'High':counts.Medium?'Medium':counts.Low?'Low':'No issues detected'};
}
if(typeof module!=='undefined')module.exports=securityAssessment;
