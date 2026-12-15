import subprocess,tempfile,time,os,sys,json
from playwright.sync_api import sync_playwright
d=tempfile.mkdtemp();env=dict(os.environ,PORT='3072',DATA_DIR=d,SETUP_KEY='key123')
srv=subprocess.Popen(['node','--no-warnings','server.js'],env=env,cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
B='http://localhost:3072'
for i in range(40):
    try:
        import urllib.request;urllib.request.urlopen(B+'/healthz');break
    except Exception:time.sleep(.2)
res=[];errs=[]
def ok(c,m):
    res.append(bool(c))
    if not c:print('FAIL',m)
try:
  with sync_playwright() as p:
    b=p.chromium.launch()
    hod=b.new_context(viewport={'width':1100,'height':900},accept_downloads=True).new_page()
    hod.on('pageerror',lambda e:errs.append('hod:'+str(e)+' | '+str(getattr(e,'stack',''))[:400]))
    hod.goto(B);hod.wait_for_selector('#g-k')
    hod.fill('#g-k','key123');hod.fill('#g-n','Laurence');hod.fill('#g-m','hod@ekc.ac.uk');hod.fill('#g-p','longenough1');hod.click('#sp-gate button.go')
    hod.wait_for_selector('#nav button');ok('Signed in as' in hod.inner_text('#sp-acct'),'account bar')
    ok(hod.query_selector('#nav button:has-text("Tutor")') is not None and hod.query_selector('#nav button:has-text("Head")') is not None,'owner sees tabs')
    hod.click('#nav button:has-text("Head")');hod.fill('#p1','dashboardpass1');hod.fill('#p2','dashboardpass1');hod.click('#pset')
    hod.wait_for_selector('#an');ok('Tutors sign in with their own account' in hod.inner_text('#bd-hod'),'hod passwords text')
    hod.fill('#an','Tina Tutor');hod.fill('#ae','tina@ekc.ac.uk');hod.click('#aadd');hod.wait_for_timeout(500)
    ok('tina@ekc.ac.uk' in hod.inner_text('#bd-hod'),'tutor added')
    hod.click('#nav button:has-text("Tutor")');hod.wait_for_selector('#gfa')
    hod.select_option('#gfa','Automotive');hod.fill('#gfn','Orange test');hod.click('#gsave');hod.wait_for_timeout(500)
    hod.click('#t-groups button[data-v]');hod.wait_for_selector('[data-tool=roster]')
    hod.click('[data-tool=roster]');hod.fill('#t-tool textarea',"Ann One\nBen Two\nCal Three");hod.click('#t-tool button.btn:not(.alt)');hod.wait_for_timeout(600)
    hod.click('[data-tool=grid]');hod.wait_for_selector('button.gc')
    cells=hod.query_selector_all('button.gc');ok(len(cells)==60,'grid 3x20')
    for c in cells[:10]:c.click()
    ok('not saved yet' in hod.inner_text('#gstat'),'unsaved warning shown')
    hod.wait_for_timeout(6500)
    ok('All saved' in hod.inner_text('#gstat'),'autosave ran')
    hod.click('[data-tool=grid]');hod.wait_for_selector('button.gc');c2=hod.query_selector_all('button.gc');c2[12].click();ok(c2[12].inner_text() in ('✓','✗'),'grid still works after clicking Quick marks again')
    mk=hod.evaluate("fetch('/api/coll/marks').then(r=>r.json())");ok(sum(1 for d in mk['docs'] if 'start' in d['data'])>=1,'marks reached the database')
    # persists across reload
    hod.reload();hod.wait_for_selector('#nav button');hod.click('#nav button:has-text("Tutor")');hod.wait_for_selector('#t-groups')
    ok('Orange test' in hod.inner_text('#t-groups'),'group persisted after reload')
    # tutor
    tctx=b.new_context(viewport={'width':390,'height':800},accept_downloads=True);tut=tctx.new_page();tut.on('pageerror',lambda e:errs.append('tut:'+str(e)))
    tut.goto(B);tut.wait_for_selector('#g-sw');tut.click('#g-sw');tut.fill('#g-n','Tina Tutor');tut.fill('#g-m','tina@ekc.ac.uk');tut.fill('#g-p','tutorpass-123');tut.click('#sp-gate button.go')
    tut.wait_for_selector('#nav button');
    ok(tut.query_selector('#nav button:has-text("Head")') is None,'tutor has no HoD tab')
    ok(tut.query_selector('#nav button:has-text("Tutor")') is not None,'tutor has Tutor tab')
    tut.click('#nav button:has-text("Tutor")');tut.wait_for_selector('#gfa');ok(tut.query_selector('#pw-tutor') is None,'no tutor password prompt')
    tut.select_option('#gfa','Engineering');tut.fill('#gfn','Tina group');tut.click('#gsave');tut.wait_for_timeout(600)
    # live update: HoD sees Tina's group without reload
    hod.wait_for_timeout(800);ok('Tina group' in hod.inner_text('#t-groups'),'live update reached HoD')
    # HoD dashboard
    hod.click('#nav button:has-text("Head")');hod.wait_for_selector('#pw-hod');hod.fill('#pw-hod','dashboardpass1');hod.click('#go-hod');hod.wait_for_selector('#rcsv');hod.wait_for_timeout(500)
    ok('Orange test' in hod.inner_text('#bd-hod') or 'Automotive' in hod.inner_text('#bd-hod'),'hod dashboard shows data')
    # reports download
    with hod.expect_download(timeout=15000) as dl:
        hod.click('#rcsv')
    ok(dl.value.suggested_filename.endswith('.csv'),'csv download')
    # builder available + save a def
    hod.click('#nav button:has-text("Tutor")');hod.wait_for_selector('#dnew');hod.click('#dnew');hod.wait_for_timeout(400)
    ok(hod.query_selector('#t-defed') is not None,'builder opens')
    # admin page
    hod.goto(B+'/admin');hod.wait_for_selector('#users table');ok('tina@ekc.ac.uk' in hod.inner_text('#users'),'admin lists tutor')
    tut.goto(B+'/admin');tut.wait_for_timeout(800);ok('Only the Head of Department' in tut.inner_text('body'),'tutor blocked from admin')
    hod.screenshot(path='/tmp/ui_admin.png')
    b.close()
finally:
    srv.kill()
print(sum(res),'passed',len(res)-sum(res),'failed');print('page errors:',errs)
