import os, json, pathlib, sys, time, urllib.request, urllib.error, subprocess, hashlib, re
import websocket
root=pathlib.Path.cwd()
out=root/'delivery-report'
assert (out/'defender-gate.txt').read_text(encoding='utf-8-sig').strip()=='PASS'
profile=root/'chrome-protected-profile'
downloads=root/'chrome-downloads'
profile.mkdir(); downloads.mkdir()
(profile/'Default').mkdir()
(profile/'Default'/'Preferences').write_text(json.dumps({'download':{'default_directory':str(downloads),'prompt_for_download':False},'safebrowsing':{'enabled':True}}),encoding='utf-8')
chrome=next((x for x in [pathlib.Path(os.environ['ProgramFiles'])/'Google/Chrome/Application/chrome.exe',pathlib.Path(os.environ['ProgramFiles(x86)'])/'Google/Chrome/Application/chrome.exe'] if x.exists()),None)
assert chrome,'Installed Google Chrome missing'
env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN')}
proc=subprocess.Popen([str(chrome),'--user-data-dir='+str(profile),'--remote-debugging-port=0','--no-first-run','--no-default-browser-check','about:blank'],env=env)
def log(s):
    print(s,flush=True)
    with (out/'chrome-log.txt').open('a',encoding='utf-8') as f:f.write(s+'\n')
try:
    for _ in range(60):
        portfile=profile/'DevToolsActivePort'
        if portfile.exists():break
        time.sleep(1)
    else: raise RuntimeError('Interactive Chrome startup / local DevTools unavailable')
    port=portfile.read_text().splitlines()[0]
    base='http://127.0.0.1:'+port
    tabs=json.load(urllib.request.urlopen(base+'/json/list'))
    page=next(t for t in tabs if t['type']=='page')
    ws=websocket.create_connection(page['webSocketDebuggerUrl'],suppress_origin=True,timeout=30)
    seq=0
    def rpc(method,params={}):
        global seq
        seq+=1
        ws.send(json.dumps({'id':seq,'method':method,'params':params}))
        while True:
            x=json.loads(ws.recv())
            if x.get('id')==seq:
                if 'error' in x:raise RuntimeError('DevTools operation failed: '+method)
                return x.get('result',{})
    def go(url):
        return rpc('Page.navigate',{'url':url})
    def ev(expr):
        r=rpc('Runtime.evaluate',{'expression':expr,'awaitPromise':True,'returnByValue':True})
        if 'exceptionDetails' in r:raise RuntimeError('Chrome UI read failed')
        return r.get('result',{}).get('value')
    def settings():
        go('chrome://settings/security')
        time.sleep(3)
        return ev("""(async()=>{if(!chrome.settingsPrivate?.getPref)return null;return await Promise.all(['safebrowsing.enabled','safebrowsing.enhanced'].map(k=>new Promise(r=>chrome.settingsPrivate.getPref(k,p=>r({key:k,value:p.value,controlledBy:p.controlledBy})))));})()""")
    before=settings()
    log('CHROME_VERSION '+json.dumps(json.load(urllib.request.urlopen(base+'/json/version'))['Browser']))
    log('SAFE_BROWSING_BEFORE '+json.dumps(before))
    if not before or before[0]['value'] is not True:raise RuntimeError('Safe Browsing not verified enabled')
    # Microsoft Defender has already passed. This is the original GitHub artifact, not a mirror.
    # Get the official short-lived redirect without exposing the bearer token in Chrome.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**kw):return None
    req=urllib.request.Request('https://api.github.com/repos/sobaca0808-bit/pomogator/actions/artifacts/17365633863/zip',headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json','User-Agent':'protected-delivery-audit'})
    try:
        urllib.request.build_opener(NoRedirect).open(req,timeout=30)
        raise RuntimeError('No signed GitHub download redirect')
    except urllib.error.HTTPError as e:
        if e.code not in (301,302,303,307,308):raise RuntimeError('GitHub API status '+str(e.code))
        signed=e.headers['Location']
    assert signed.startswith('https://') and '\n' not in signed
    log('SOURCE original artifact 17365633863; direct official HTTPS redirect (not authenticated top-level GitHub page)')
    go(signed)
    time.sleep(4)
    go('chrome://downloads/')
    seen=None; complete=False
    for _ in range(100):
        time.sleep(2)
        items=ev("""(()=>{const m=document.querySelector('downloads-manager');if(!m?.shadowRoot)return [];const item=Array.from(m.shadowRoot.querySelectorAll('downloads-item'));return item.map(el=>{const d=el.data||el.data_||{};const keys=['fileName','state','dangerType','isDangerous','isMixedContent','failState','lastReasonText','fileExternallyRemoved','isInsecure','percent'];return {data:Object.fromEntries(keys.map(k=>[k,d[k]??null])),text:(el.shadowRoot?.innerText||Array.from(el.shadowRoot?.querySelectorAll('div,span,cr-button')||[]).map(x=>x.innerText).filter(Boolean).join(' ')).slice(0,2000)};});})()""")
        if items!=seen:
            log('DOWNLOAD_UI '+re.sub(r'https?://[^\s"<>]+','[URL REDACTED]',json.dumps(items,ensure_ascii=True)));seen=items
        # Any warning => stop, never press keep/allow/discard or try another download path.
        rendered=json.dumps(items).lower()
        if re.search(r'dangerous download blocked|dangerous file|download blocked|malware|virus detected|suspicious download|not commonly downloaded|insecure download|blocked by|file may be dangerous|potentially dangerous|unverified download',rendered):
            raise RuntimeError('Chrome download warning: see DOWNLOAD_UI')
        if any((v.get('data') or {}).get('isDangerous') is True for v in items or []):raise RuntimeError('Chrome dangerous flag')
        files=[x for x in downloads.iterdir() if x.is_file() and x.suffix.lower()=='.zip']
        if len(files)==1 and not list(downloads.glob('*.crdownload')):
            p=files[0]
            if hashlib.sha256(p.read_bytes()).hexdigest()!='7b133463071cfc333eb2f32f015ba760a2ad29b9048680c39f990f04c0db94db':raise RuntimeError('Chrome downloaded artifact hash wrong')
            log('CHROME_DOWNLOADED_ORIGINAL '+str(p.stat().st_size)+' bytes sha256=7b133463071cfc333eb2f32f015ba760a2ad29b9048680c39f990f04c0db94db')
            complete=True;break
    if not complete: raise RuntimeError('Chrome download did not complete; exact UI metadata above')
    after=settings()
    log('SAFE_BROWSING_AFTER '+json.dumps(after))
    assert after and after[0]['value'] is True
    (out/'chrome-download-path.txt').write_text(str(p),encoding='utf-8')
    log('CHROME_ORIGINAL_DOWNLOAD PASS at this stand only')
except Exception as exc:
    # Exceptions may contain signed URLs; report only deliberately constructed reason or class.
    if isinstance(exc,RuntimeError):log('BLOCKER '+str(exc))
    else:log('BLOCKER '+type(exc).__name__)
    sys.exit(1)
finally:
    try:proc.terminate()
    except Exception:pass
