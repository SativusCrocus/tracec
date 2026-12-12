"use strict";
const $=id=>document.getElementById(id);
const max=262144, money=n=>new Intl.NumberFormat("en-US",{style:"currency",currency:"USD",maximumFractionDigits:0}).format(n);
let result=null,dirty=false,source="No input",toastTimer,readVersion=0;
function node(tag,txt,cls){const n=document.createElement(tag);if(txt!==undefined)n.textContent=txt;if(cls)n.className=cls;return n}
function say(msg){$("toast").textContent=msg;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").textContent="",4000)}
function tab(audit){$("edit").hidden=audit;$("audit").hidden=!audit;$("editTab").setAttribute("aria-pressed",String(!audit));$("auditTab").setAttribute("aria-pressed",String(audit))}
function setRaw(raw,label){readVersion++;$("raw").value=raw;source=label;dirty=true;inspect()}
function reset(){readVersion++;$("raw").value="";source="No input";dirty=false;result=null;render();tab(false)}
function stale(){readVersion++;dirty=true;source="Edited input";result=null;render();tab(false)}
function inspect(){
 const raw=$("raw").value;
 if(new TextEncoder().encode(raw).length>max){result=null;dirty=true;render();say("Input exceeds the 256 KiB limit.");return}
 if(!raw.trim()){result=null;dirty=false;render();tab(false);return}
 if(raw.split(/\n|~/).length>5001){result=null;dirty=true;render();say("Use at most 5,000 segments or lines.");return}
 try{const next=runLinter(raw);if(next.lines.length>5000)throw Error("Too many segments");result=next;dirty=false;render();tab(true)}catch(e){result=null;dirty=true;render();say("Unable to inspect this input. Check the format or size.")}
}
function render(){
 const fs=result?.findings||[],e=fs.filter(f=>f.severity==="ERROR").length,w=fs.filter(f=>f.severity==="WARNING").length;
 $("status").textContent=dirty?"Not inspected":!result?"Ready":e?"Review errors":w?"Review warnings":"No findings";
 $("status").dataset.tone=e?"ERROR":w?"WARNING":result?"PASS":"";
 $("source").textContent=source;$("errors").textContent=result?e:"—";$("warnings").textContent=result?w:"—";
 $("runtime").textContent=result?result.elapsedMs.toFixed(2)+" ms":"—";$("format").textContent=result?.fileType||"EMPTY";
 $("lineCount").textContent=(result?.lines.length||0)+" segments / lines";$("count").textContent=fs.length;
 $("summary").textContent=dirty?"Input changed. Run inspection for fresh results.":!result?"Load or paste input to begin.":fs.length?e+" errors and "+w+" warnings. Review each finding.":"No findings under the selected rules. Not a complete EDI, GS1 or compliance validation.";
 $("export").disabled=!result||dirty;
 const frag=document.createDocumentFragment();(result?.lines||[]).forEach((s,i)=>{const sev=result.lineSeverity[i+1]||"",row=node("div",undefined,"segment "+sev);row.id="segment-"+(i+1);row.append(node("span",String(i+1)),node("code",s),node("b",sev));frag.append(row)});$("audit").replaceChildren(frag);
 filter();
}
function filter(){
 const q=$("search").value.toLowerCase(),sev=$("severity").value,fs=(result?.findings||[]).filter(f=>(sev==="ALL"||f.severity===sev)&&[f.code,f.message,f.remediation].join(" ").toLowerCase().includes(q));
 const frag=document.createDocumentFragment();
 fs.forEach(f=>{const b=node("button",undefined,"finding "+f.severity);b.type="button";b.dataset.line=f.line;b.append(node("strong",f.code),node("small",f.severity+" / Segment "+f.line),node("p",f.message),node("p","Suggested fix: "+f.remediation,"fix"));frag.append(b)});
 if(!fs.length)frag.append(node("p",result?"No matching findings.":"Findings will appear after inspection.","empty"));$("findings").replaceChildren(frag);
}
$("findings").addEventListener("click",e=>{const b=e.target.closest("button[data-line]");if(!b||!result)return;tab(true);$("audit").querySelector(".selected")?.classList.remove("selected");const row=$("segment-"+b.dataset.line);if(row){row.classList.add("selected");$("audit").scrollTop=row.offsetTop-$("audit").offsetTop-$("audit").clientHeight/2;row.scrollIntoView({block:"nearest"})}});
$("bad").onclick=()=>setRaw(DEMO_BAD,"Synthetic mixed-pallet ASN");
$("clean").onclick=()=>setRaw(DEMO_CLEAN,"Synthetic clean ASN");
$("scan").onclick=()=>setRaw(DEMO_SCAN,"Synthetic PTI scans");
$("clear").onclick=reset;$("run").onclick=inspect;$("editTab").onclick=()=>tab(false);$("auditTab").onclick=()=>{if(dirty||!result)inspect();else tab(true)};
$("raw").addEventListener("input",stale);$("raw").addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key==="Enter"){e.preventDefault();inspect()}});
$("severity").onchange=filter;$("search").oninput=filter;
async function loadFile(file){if(!file)return;if(file.size>max){say("File exceeds 256 KiB.");return}const version=++readVersion;try{const t=await file.text();if(version!==readVersion)return;if(t.includes("\0")){say("Only text files are supported.");return}setRaw(t,"Local file (name not retained)")}catch{if(version===readVersion)say("Could not read the file.")}}
$("file").onchange=e=>{loadFile(e.target.files[0]);e.target.value=""};
for(const evt of ["dragenter","dragover","dragleave","drop"]){$("dropzone").addEventListener(evt,e=>{e.preventDefault();$("dropzone").classList.toggle("drop-active",evt==="dragenter"||evt==="dragover");if(evt==="drop")loadFile(e.dataTransfer.files[0])})}
$("export").onclick=()=>{if(!result||dirty)return;const report={schema:"tracec.browser-lint.v1",scope:"Selected rules only; not a compliance determination",createdAt:new Date().toISOString(),fileType:result.fileType,segments:result.lines.length,elapsedMs:result.elapsedMs,findings:result.findings.map(({code,severity,line})=>({code,severity,line}))};const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const a=node("a");a.href=url;a.download="tracec-lint-report.json";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);say("Report exported without raw input or finding text.")};
$("copy").onclick=async()=>{try{await navigator.clipboard.writeText("tracec lint asn.edi");say("CLI command copied.")}catch{say("Clipboard unavailable. Command: tracec lint asn.edi")}};
function scenario(){const n=Number($("pallets").value),f=Math.max(0,Math.min(100000,Number($("fee").value)||0));$("palletLabel").textContent=n;$("exposure").textContent=money(n*f)}
$("pallets").oninput=scenario;$("fee").oninput=scenario;
$("theme").onclick=()=>{const light=document.documentElement.dataset.theme!=="light";document.documentElement.dataset.theme=light?"light":"dark";$("theme").textContent=light?"Dark mode":"Light mode";$("theme").setAttribute("aria-pressed",String(light))};
$("packet").onclick=()=>$("packetDialog").showModal();$("plan").onclick=()=>$("planDialog").showModal();document.querySelectorAll("[data-close]").forEach(b=>b.onclick=()=>b.closest("dialog").close());
$("warehouse").oninput=()=>{$("planTotal").textContent=money(299*Math.max(1,Math.min(50,Math.trunc(Number($("warehouse").value)||1))))+" / month"};
reset();scenario();
