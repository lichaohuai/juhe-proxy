import './style.css';

// 直接用 Wails 注入的 window.go / window.runtime，避免依赖生成的 bindings。
const App = () => window.go.main.App;

// 守护的状态：idle / provisioning / connecting / online / reconnecting / error。
// 标题和提示文案都由后端给出(st.title / st.hint)，这里只负责展示、倒计时和按钮。
const ACTIVE = new Set(['provisioning', 'connecting', 'online', 'reconnecting']); // 有隧道在工作或在自动重试
const TRANSITIONAL = new Set(['provisioning', 'connecting', 'reconnecting']);     // 黄点

const btn = document.getElementById('btn');
const btnText = btn.querySelector('.btn-text');
const dot = document.getElementById('dot');
const statusText = document.getElementById('status-text');
const retryEl = document.getElementById('retry');
const codeBox = document.getElementById('code-box');
const codeEl = document.getElementById('code');
const codeNote = document.getElementById('code-note');
const copyBtn = document.getElementById('copy');
const hint = document.getElementById('hint');
const notice = document.getElementById('notice');
const diagBtn = document.getElementById('diag');
const meta = document.getElementById('meta');
const updateBox = document.getElementById('update');
const updateTitle = document.getElementById('update-title');
const updateNotes = document.getElementById('update-notes');
const updateOpen = document.getElementById('update-open');
const updateLater = document.getElementById('update-later');
const updateSite = document.getElementById('update-site');

let last = null;          // 最近一次渲染的状态
let busy = false;         // 正在等「启动 / 停止」返回
let autoCopiedCode = '';  // 已自动复制过的代码：每个代码每次运行只自动复制一次
let copiedHint = '';      // 自动复制成功后，本次在线期间代替后端提示显示

function setHint(msg, level = 'info') {
    msg = msg || '';
    hint.textContent = msg;
    hint.classList.toggle('err', level === 'error');
    hint.classList.toggle('warn', level === 'warn');
    // 多行提示(含处理步骤)需要保留换行并左对齐，否则会挤成一团看不清
    hint.classList.toggle('multiline', msg.includes('\n'));
}

function pad(n) { return String(n).padStart(2, '0'); }

function fmtDuration(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${pad(m)}:${pad(sec)}`;
}

// 重连倒计时：每秒按 nextRetryAt 现算，不依赖后端推送频率。
function renderRetry() {
    const st = last;
    if (!st || st.state !== 'reconnecting') {
        retryEl.classList.add('hidden');
        return;
    }
    const now = Date.now();
    const parts = [];
    if (st.lastOnlineAt > 0 && st.since > 0) parts.push('已断开 ' + fmtDuration(now - st.since));
    if (st.nextRetryAt > now) parts.push(Math.ceil((st.nextRetryAt - now) / 1000) + ' 秒后重试');
    else parts.push('正在重试…');
    retryEl.textContent = parts.join('，');
    retryEl.classList.remove('hidden');
}

function codeNoteFor(state) {
    if (TRANSITIONAL.has(state)) return '（线路恢复后自动可用，无需重新粘贴）';
    if (state === 'idle') return '（已停止，启动代理后可用）';
    if (state === 'error') return '（当前不可用，请先处理上面的问题）';
    return '';
}

function render(st) {
    if (!st) return;
    const state = st.state || (st.running ? 'online' : 'idle');
    last = { ...st, state };

    dot.className = 'dot' + (state === 'online' ? ' ok' : TRANSITIONAL.has(state) ? ' warn' : state === 'error' ? ' err' : '');
    statusText.textContent = st.title || (state === 'online' ? '已连接 · 出口为本机网络' : '未启动');
    renderRetry();

    // 按钮：工作中/重试中 = 停止；出错 = 重试(没配置时不可点)；否则 = 启动。
    const unconfigured = st.configured === false || st.errKind === 'config';
    btn.classList.toggle('running', ACTIVE.has(state));
    if (ACTIVE.has(state)) {
        btnText.textContent = '停止代理';
        btn.disabled = busy;
    } else if (state === 'error' && !unconfigured) {
        btnText.textContent = '重试';
        btn.disabled = busy;
    } else {
        btnText.textContent = '启动代理';
        btn.disabled = busy || unconfigured;
    }

    // 代码：端口和口令是固定的，掉线期间代码照样有效，所以一直显示；不在线时置灰并说明。
    if (st.code) {
        if (codeEl.value !== st.code) codeEl.value = st.code;
        codeBox.classList.remove('hidden');
        const note = state === 'online' ? '' : codeNoteFor(state);
        codeBox.classList.toggle('stale', state !== 'online');
        codeNote.textContent = note;
        codeNote.classList.toggle('hidden', !note);
    } else {
        codeBox.classList.add('hidden');
    }

    if (state !== 'online') copiedHint = '';
    if (state === 'online' && st.code && st.code !== autoCopiedCode) autoCopy(st);

    if (state === 'online' && copiedHint) setHint(copiedHint, st.codeChanged ? 'warn' : 'info');
    else setHint(st.hint, st.hintLevel);

    renderUpdate(st.update);

    notice.textContent = st.warning || '';
    notice.classList.toggle('hidden', !st.warning);
    meta.textContent = [st.version ? 'v' + st.version : '', st.clientIdShort ? 'ID ' + st.clientIdShort : ''].filter(Boolean).join(' · ');
}

// 新版本提示：后端定期查发布清单，有新版才带 st.update；点过「稍后」的非必须更新本次运行不再带。
// 只在内容变了时才改 DOM：状态每 3 秒轮询一次，原样重写会让读屏软件反复朗读。一律 textContent，不拼 HTML。
function setText(el, text) {
    if (el.textContent !== text) el.textContent = text;
}

function renderUpdate(u) {
    if (!u || !u.latest) {
        updateBox.classList.add('hidden');
        return;
    }
    setText(updateTitle, u.required
        ? `需要更新到 v${u.latest}（当前版本已不再支持）`
        : `发现新版本 v${u.latest}`);
    setText(updateNotes, u.notes || '');
    updateNotes.classList.toggle('hidden', !u.notes);
    setText(updateSite, u.site ? `浏览器没打开时，请手动访问 ${u.site}` : '');
    updateBox.classList.toggle('required', !!u.required);
    updateLater.classList.toggle('hidden', !!u.required);
    updateBox.classList.remove('hidden');
}

// 第一次上线(或换了新代码后第一次上线)自动复制一次，省得用户再点。
async function autoCopy(st) {
    autoCopiedCode = st.code; // 先记下，避免推送和轮询同时到达时复制两次；失败也不反复重试
    if (!(await copyCode())) return;
    copiedHint = st.codeChanged
        ? '新代码已复制，请重新粘贴到 wxbot「获取二维码」处。'
        : '代码已复制，粘到 wxbot「获取二维码」处即可。';
    if (last && last.state === 'online' && last.code === st.code) render(last);
}

// 复制代码优先走后端(系统剪贴板，不需要用户手势，WebView2 下更可靠)。
async function copyCode() {
    try {
        if (await App().CopyCode()) return true;
    } catch {}
    return codeEl.value ? copyText(codeEl.value) : false;
}

async function copyText(text) {
    try {
        if (window.runtime && window.runtime.ClipboardSetText && await window.runtime.ClipboardSetText(text)) return true;
    } catch {}
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch {}
    try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        return ok;
    } catch {
        return false;
    }
}

function flash(el, text, cls, restore, ms = 1800) {
    el.textContent = text;
    if (cls) el.classList.add(cls);
    setTimeout(() => {
        el.textContent = restore;
        if (cls) el.classList.remove(cls);
    }, ms);
}

async function refresh() {
    try {
        render(await App().GetStatus());
    } catch {
        statusText.textContent = '后端未就绪';
    }
}

btn.addEventListener('click', async () => {
    if (busy || !last) return;
    const stopping = ACTIVE.has(last.state);
    busy = true;
    btn.disabled = true;
    if (stopping) btn.classList.add('loading'); // 停止最多要等约 3 秒
    try {
        if (stopping) {
            render(await App().StopProxy());
        } else {
            const r = await App().StartProxy(); // 立即返回，进展通过 proxy:status 推送
            if (!r.ok) setHint(r.error || '启动失败', 'error');
        }
    } catch (e) {
        setHint((stopping ? '停止失败：' : '启动失败：') + e, 'error');
    } finally {
        busy = false;
        btn.classList.remove('loading');
        await refresh();
    }
});

copyBtn.addEventListener('click', async () => {
    if (!codeEl.value) return;
    if (await copyCode()) flash(copyBtn, '已复制 ✓', 'copied', '复制');
    else flash(copyBtn, '复制失败', '', '复制');
});

updateOpen.addEventListener('click', async () => {
    try {
        if (await App().OpenUpdate()) flash(updateOpen, '已在浏览器打开', 'done', '下载新版', 2500);
        else flash(updateOpen, '打开失败，请联系提供方', '', '下载新版', 2500);
    } catch {
        flash(updateOpen, '打开失败', '', '下载新版');
    }
});

updateLater.addEventListener('click', async () => {
    try {
        render(await App().DismissUpdate());
    } catch {
        updateBox.classList.add('hidden');
    }
});

diagBtn.addEventListener('click', async () => {
    try {
        const text = await App().GetDiagnostics();
        if (await copyText(text)) flash(diagBtn, '诊断信息已复制 ✓', 'done', '复制诊断信息');
        else flash(diagBtn, '复制失败', '', '复制诊断信息');
    } catch {
        flash(diagBtn, '获取诊断信息失败', '', '复制诊断信息');
    }
});

// 后端每次状态变化都会推送 proxy:status；3 秒轮询只是兜底(推送丢了 / runtime 还没就绪)。
function subscribe() {
    if (window.runtime && window.runtime.EventsOn) {
        window.runtime.EventsOn('proxy:status', render);
        return;
    }
    setTimeout(subscribe, 500);
}

subscribe();
refresh();
setInterval(() => { if (!busy) refresh(); }, 3000);
setInterval(renderRetry, 1000);
