import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { chromium } from 'playwright';

const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
const css = await readFile(new URL('../css/app.bundle.css', import.meta.url), 'utf8');
const js = await readFile(new URL('../js/reservation-expiry-admin.js', import.meta.url), 'utf8');
const dialog = html.match(/<dialog id="modalExpiry"[\s\S]*?<\/dialog>/)?.[0];
assert.ok(dialog);
const browser = await chromium.launch({
    ...(process.env.CHROMIUM_PATH ? {executablePath: process.env.CHROMIUM_PATH} : {}),
    args: ['--no-sandbox'],
});
try {
    for (const viewport of [{width:1100,height:780}, {width:360,height:640}]) {
        const page = await browser.newPage({viewport});
        page.on('dialog', d => { throw Error('Unexpected native browser confirm: '+d.message()); });
        await page.setContent(`<style>${css}</style><body>
          <div id="view-list"></div><button id="expiryAuditOpen"></button>
          <div id="modalSet" class="modal-mask" style="display:flex">
            <div class="modal-win"><button id="entry" onclick="openExpirySettings()">미입금 자동취소</button></div>
          </div>
          ${dialog}
          <script>
          const isAdmin=true, auth={currentUser:{getIdToken:async()=> 'fixture'}}, APP_ENV={mode:'production'};
          const calls=[]; let policy={ready:true,enabled:false,minutes:120};
          window.fetch=async (_url,opt)=>{
            const data=JSON.parse(opt.body).data;
            calls.push(data);
            if(data.action==='save') policy={...policy,enabled:data.enabled,minutes:data.minutes,activeSinceMs:Date.now()};
            return {ok:true,json:async()=>({result:data.action==='audit'?{entries:[]}:policy})};
          };
          </script><script>${js}</script>`);
        const find=id=>page.locator('#'+id);
        await find('entry').click();
        await find('expirySave').waitFor({state:'visible'});
        await page.getByText('현재: 사용 안 함', {exact:false}).waitFor();
        assert.equal(await find('expiryDisabled').isChecked(),true);
        assert.equal(await find('expiryDeadline').isVisible(),false);
        assert.equal(await find('modalExpiry').evaluate(el=>el.matches(':modal')),true);
        assert.equal(await find('modalSet').isVisible(),true);
        await page.locator('label:has(#expiryEnabled)').click();
        await find('expiryMinutes').fill('5');
        await find('expirySave').click();
        assert.equal(await find('expiryConfirm').isVisible(),false);
        await find('expiryMinutes').fill('180');
        await find('expirySave').click();
        assert.equal(await find('expiryConfirm').isVisible(),true);
        assert.match(await find('expiryConfirmSummary').innerText(), /180분/);
        assert.equal(await page.evaluate(()=>calls.filter(x=>x.action==='save').length),0);
        await page.keyboard.press('Escape');
        assert.equal(await find('modalExpiry').isVisible(),true);
        assert.equal(await find('expiryConfirm').isVisible(),false);
        assert.equal(await find('expiryMinutes').inputValue(),'180');
        await find('expirySave').click();
        await find('expiryApply').click();
        await page.getByText('저장 완료. 사용 중', {exact:false}).waitFor();
        assert.deepEqual(await page.evaluate(()=>calls.filter(x=>x.action==='save')),[
            {action:'save',enabled:true,minutes:180,mode:'unapproved'},
        ]);
        await page.locator('label:has(#expiryDisabled)').click();
        await find('expirySave').click();
        await page.getByText('저장 완료. 사용 안 함',{exact:false}).waitFor();
        await find('expiryClose').click();
        assert.equal(await find('modalExpiry').isVisible(),false);
        assert.equal(await find('entry').evaluate(el=>document.activeElement===el),true);
        await page.evaluate(()=>openExpiryAudit());
        await page.getByText('자동취소 기록이 없습니다.',{exact:true}).waitFor();
        assert.equal(await find('expiryConfig').isVisible(),false);
        await page.close();
        console.log('PASS',viewport.width, 'top layer, input validation, safe confirmation, saved status, audit');
    }
} finally { await browser.close(); }
