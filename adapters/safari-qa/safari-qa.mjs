import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { readFile, writeFile, realpath, mkdir } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";
import { setTimeout as sleep } from "node:timers/promises";

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const PROFILES = Object.freeze(["iPhone 11","iPhone 11 landscape","iPhone 13","iPhone 13 landscape","iPhone 13 Mini","iPhone 13 Mini landscape"]);
const IOS14_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1";
export function profileOptions(devices, name, legacyIos14=false) {
  if (!PROFILES.includes(name) || !devices[name]) throw Error("unsupported iPhone profile");
  if (legacyIos14 && !name.startsWith("iPhone 11")) throw Error("iOS 14 identity reference requires iPhone 11 profile");
  const {defaultBrowserType, ...options}=devices[name];
  if (defaultBrowserType!=="webkit") throw Error("profile is not WebKit");
  return {...options, ...(legacyIos14 ? {userAgent:IOS14_UA} : {}), serviceWorkers:"block", permissions:[], acceptDownloads:false, ignoreHTTPSErrors:false, offline:true};
}
export function validateRequest(req) {
  if (!req || typeof req !== "object" || Array.isArray(req)) throw Error("request object required");
  const allowed=new Set(["html","output","profiles","legacyIos14","selectors","actions"]);
  if(Object.keys(req).some(k=>!allowed.has(k))) throw Error("unknown request field");
  for(const key of ["html","output"]) if(typeof req[key]!=="string"||!isAbsolute(req[key])) throw Error(key+" must be an absolute local path");
  if(!Array.isArray(req.profiles)||!req.profiles.length||req.profiles.length>6||new Set(req.profiles).size!==req.profiles.length||req.profiles.some(n=>!PROFILES.includes(n))) throw Error("invalid profiles");
  if(req.legacyIos14!==undefined&&typeof req.legacyIos14!=="boolean") throw Error("invalid legacy identity flag");
  const selector=s=>typeof s==="string"&&s.length>0&&s.length<=300;
  if(req.selectors!==undefined&&(!Array.isArray(req.selectors)||req.selectors.length>30||req.selectors.some(s=>!selector(s)))) throw Error("invalid selectors");
  if(req.actions!==undefined&&(!Array.isArray(req.actions)||req.actions.length>30||req.actions.some(a=>!a||!["click","fill","visible","enabled","disabled","text"].includes(a.kind)||!selector(a.selector)||Object.keys(a).some(k=>!["kind","selector","value"].includes(k))||(["fill","text"].includes(a.kind)&&(typeof a.value!=="string"||a.value.length>1000))))) throw Error("invalid actions");
  return req;
}
// Locator state checks are samples, not assertions. Retry only read operations.
export async function verifyState(locator, kind, value, timeoutMs=2500) {
  const deadline=performance.now()+timeoutMs;
  do {
    const remaining=Math.max(1,Math.ceil(deadline-performance.now()));
    try {
      let matched=false;
      if(kind==="visible") matched=await locator.isVisible();
      else if(kind==="enabled") matched=await locator.isEnabled({timeout:remaining});
      else if(kind==="disabled") matched=await locator.isDisabled({timeout:remaining});
      else if(kind==="text") matched=(await locator.textContent({timeout:remaining})??"").includes(value);
      if(matched) return true;
    } catch { /* Absent/replaced elements may become available before the deadline. */ }
    const wait=deadline-performance.now();
    if(wait<=0) return false;
    await sleep(Math.min(50,wait));
  } while(performance.now()<deadline);
  return false;
}
export async function runSafariQA(req, runtime) {
  validateRequest(req);
  // Runtime selection is operator configuration, not a browser request field.
  const packagePath=await realpath(runtime.playwrightPackage);
  const require=createRequire(packagePath);
  const pkg=JSON.parse(await readFile(packagePath,"utf8"));
  const corePath=require.resolve("playwright-core/package.json");
  const core=JSON.parse(await readFile(corePath,"utf8"));
  const manifest=JSON.parse(await readFile(join(dirname(corePath),"browsers.json"),"utf8"));
  const webkit=manifest.browsers.find(b=>b.name==="webkit");
  if(pkg.name!=="playwright"||pkg.version!==core.version||pkg.version!==runtime.playwrightVersion||String(webkit?.revision)!==String(runtime.webkitRevision)) throw Error("runtime identity mismatch");
  const launcher=await realpath(runtime.launcher);
  const launcherSha=sha(await readFile(launcher));
  if(launcherSha!==runtime.launcherSha256) throw Error("launcher digest mismatch");
  const browserBinary=await realpath(runtime.browserBinary);
  const binarySha=sha(await readFile(browserBinary));
  if(binarySha!==runtime.browserSha256) throw Error("browser binary digest mismatch");
  const playwright=require(dirname(packagePath));
  const fixture=await readFile(req.html);
  if(fixture.length>5*1024*1024) throw Error("fixture exceeds 5 MiB");
  await mkdir(req.output,{recursive:true,mode:0o700});
  const report={schema:"ptah.safari-compatible-qa.v1",status:"candidate",authorityGranted:false,fixtureSha256:sha(fixture),runtime:{playwright:pkg.version,webkitRevision:String(webkit.revision),launcherSha256:launcherSha,browserSha256:binarySha},profiles:[],limitations:["Linux Playwright WebKit, not Apple Safari or native iOS.","iOS 14 user-agent override models identity only, not historical WebKit behavior.","No physical device or USB operation is performed.","Offline browser fixture lane; only trusted self-contained HTML, not an untrusted-code sandbox."]};
  const browser=await playwright.webkit.launch({headless:true,timeout:10000,executablePath:launcher});
  try {
    report.runtime.observedVersion=browser.version();
    for(const name of req.profiles){
      const context=await browser.newContext(profileOptions(playwright.devices,name,req.legacyIos14));
      try {
        const blocked=[],errors=[],checks=[];
        await context.route("**/*",async route=>{blocked.push(new URL(route.request().url()).protocol);await route.abort();});
        if(typeof context.routeWebSocket!=="function") throw Error("WebSocket interception unavailable");
        await context.routeWebSocket("**/*", socket=>{blocked.push("websocket:");socket.close();});
        const page=await context.newPage();
        page.on("pageerror",e=>errors.push(String(e)));
        await page.setContent(fixture.toString("utf8"),{waitUntil:"load",timeout:8000});
        const observed=await page.evaluate(()=>({width:innerWidth,height:innerHeight,scrollWidth:document.documentElement.scrollWidth,dpr:devicePixelRatio,ua:navigator.userAgent,maxTouchPoints:navigator.maxTouchPoints,coarsePointer:matchMedia("(pointer:coarse)").matches}));
        checks.push({kind:"viewport-no-overflow",pass:observed.scrollWidth<=observed.width});
        for(const selector of req.selectors??[]) checks.push({kind:"visible",selector,pass:await verifyState(page.locator(selector).first(),"visible")});
        for(const a of req.actions??[]){
          const loc=page.locator(a.selector).first(); let pass=false;
          try{
            if(a.kind==="click"){await loc.click({timeout:2500});pass=true}
            else if(a.kind==="fill"){await loc.fill(a.value,{timeout:2500});pass=true}
            else pass=await verifyState(loc,a.kind,a.value);
          }catch{pass=false}
          checks.push({kind:a.kind,selector:a.selector,pass});
        }
        const screenshot=await page.screenshot({timeout:5000});
        const image=name.replaceAll(" ","-").toLowerCase()+".png";
        await writeFile(join(req.output,image),screenshot,{flag:"wx",mode:0o600});
        const pass=checks.every(c=>c.pass)&&errors.length===0&&blocked.length===0;
        report.profiles.push({name,observed,checks,errors,blockedRequestProtocols:blocked,screenshot:{file:image,sha256:sha(screenshot)},pass});
      }finally{await context.close()}
    }
    report.pass=report.profiles.length===req.profiles.length&&report.profiles.every(p=>p.pass);
  }finally{await browser.close()}
  await writeFile(join(req.output,"report.json"),JSON.stringify(report,null,2)+"\n",{flag:"wx",mode:0o600});
  return report;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{
    if(process.argv.length!==4)throw Error("usage: node safari-qa.mjs request.json runtime.json");
    const req=JSON.parse(await readFile(process.argv[2],"utf8"));
    const runtime=JSON.parse(await readFile(process.argv[3],"utf8"));
    const result=await runSafariQA(req,runtime);
    console.log(JSON.stringify({pass:result.pass,profiles:result.profiles.map(p=>({name:p.name,pass:p.pass,observed:p.observed,checks:p.checks,errors:p.errors})),fixtureSha256:result.fixtureSha256,runtime:result.runtime}));
    if(!result.pass)process.exitCode=1;
  }catch(e){console.error(e.message);process.exitCode=1}
}
