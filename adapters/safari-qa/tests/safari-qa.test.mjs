import test from "node:test";
import assert from "node:assert/strict";
import {validateRequest,profileOptions,verifyState} from "../safari-qa.mjs";
const valid={html:"/tmp/fixture.html",output:"/tmp/proof",profiles:["iPhone 11"]};
const devices={"iPhone 11":{defaultBrowserType:"webkit",hasTouch:true,deviceScaleFactor:2,userAgent:"modern",viewport:{width:414,height:715}}};
test("explicit local fixture and bounded profile list",()=>assert.equal(validateRequest(valid),valid));
test("reject arbitrary browser options or executable override",()=>assert.throws(()=>validateRequest({...valid,executablePath:"/bin/sh"})));
test("reject external fixture URLs",()=>assert.throws(()=>validateRequest({...valid,html:"https://example.com"})));
test("reject duplicate or unknown profiles",()=>{assert.throws(()=>validateRequest({...valid,profiles:["iPhone 11","iPhone 11"]}));assert.throws(()=>validateRequest({...valid,profiles:["unknown"]}))});
test("reject script injection action",()=>assert.throws(()=>validateRequest({...valid,actions:[{kind:"evaluate",selector:"body",value:"alert(1)"}]})));
test("legacy iOS identity explicit and isolated permissions",()=>{const p=profileOptions(devices,"iPhone 11",true);assert.match(p.userAgent,/iPhone OS 14_0/);assert.equal(p.ignoreHTTPSErrors,false);assert.equal(p.serviceWorkers,"block");assert.equal(p.acceptDownloads,false);assert.equal(p.offline,true);assert.deepEqual(p.permissions,[]);assert.equal(p.deviceScaleFactor,2)});
test("normal profile retains engine-provided UA",()=>assert.equal(profileOptions(devices,"iPhone 11").userAgent,"modern"));
test("reject non-WebKit device aliases",()=>assert.throws(()=>profileOptions({"iPhone 11":{defaultBrowserType:"chromium"}},"iPhone 11")));

test("state assertions retry visibility, enabled, disabled and text",async()=>{
  for(const [kind,method,first,second,value] of [
    ["visible","isVisible",false,true],["enabled","isEnabled",false,true],
    ["disabled","isDisabled",false,true],["text","textContent","pending","ready","ready"]
  ]){
    let attempts=0;
    const locator={[method]:async()=>++attempts===1?first:second};
    assert.equal(await verifyState(locator,kind,value,500),true);
    assert.equal(attempts,2);
  }
});
test("state assertions time out without success",async()=>{
  assert.equal(await verifyState({isVisible:async()=>false},"visible",undefined,60),false);
});
test("temporarily missing locator may recover",async()=>{
  let attempts=0;
  const locator={textContent:async()=>{if(++attempts===1)throw Error("not found");return "ready"}};
  assert.equal(await verifyState(locator,"text","ready",500),true);
});
