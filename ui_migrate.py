import subprocess,tempfile,time,os,json,urllib.request
from playwright.sync_api import sync_playwright
root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
d=tempfile.mkdtemp();env=dict(os.environ,PORT='3073',DATA_DIR=d,SETUP_KEY='k')
srv=subprocess.Popen(['node','--no-warnings','server.js'],env=env,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
B='http://localhost:3073'
for i in range(40):
    try:urllib.request.urlopen(B+'/healthz');break
    except Exception:time.sleep(.2)
errs=[]
try:
  with sync_playwright() as p:
    b=p.chromium.launch();pg=b.new_context(viewport={'width':1200,'height':900}).new_page();pg.on('pageerror',lambda e:errs.append(str(e)))
    pg.goto(B);pg.wait_for_selector('#g-k');pg.fill('#g-k','k');pg.fill('#g-n','L');pg.fill('#g-m','hod@ekc.ac.uk');pg.fill('#g-p','longenough1');pg.click('#sp-gate button.go');pg.wait_for_selector('#nav button')
    data=json.load(open(os.path.join(root,'migration','migration-from-claude.json')))
    r=pg.evaluate("async d=>{const r=await fetch('/api/admin/import',{method:'POST',headers:{'X-Requested-With':'sp','Content-Type':'application/json'},body:JSON.stringify(d)});return r.json()}",data);print('imported',r)
    pg.reload();pg.wait_for_selector('#nav button');pg.click('#nav button:has-text("Tutor")');pg.wait_for_selector('#t-groups')
    t=pg.inner_text('#t-groups');print('groups:',[l for l in t.split('\n') if 'Group' in l])
    pg.click('#t-groups tr:has-text("Orange") button[data-v]');pg.wait_for_selector('[data-tool=grid]');pg.click('[data-tool=grid]');pg.wait_for_selector('button.gc');pg.wait_for_timeout(500)
    rows={r.query_selector('th.gname span').inner_text():r.query_selector('td.gtot').inner_text().replace('\n',' ') for r in pg.query_selector_all('table.grid tbody tr')}
    for n in ['Jack Brett','Stanley Calladine','Alfie Mathers','Zak Smith','Archie Harris','Jack Newport']:print(n,'=>',rows.get(n))
    print('heads:',pg.inner_text('table.grid thead tr').replace('\n',' ')[:120])
    pg.click('#nav button:has-text("Head")');pg.wait_for_selector('#p1');pg.fill('#p1','dashboardpass1');pg.fill('#p2','dashboardpass1');pg.click('#pset');pg.wait_for_selector('#hs');
    pg.select_option('#hs','sp_auto_l2_materials');pg.wait_for_timeout(600)
    print('HoD L2:',pg.inner_text('.kpis').replace('\n',' '))
    pg.screenshot(path='/tmp/hod_l2.png',full_page=False)
    b.close()
finally:srv.kill()
print('page errors:',errs)
