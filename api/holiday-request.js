const SUPABASE_URL = 'https://lfoumafetmwayteullrg.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imxmb3VtYWZldG13YXl0ZXVsbHJnIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODk3Mjg1MzEsImV4cCI6MjEwNTMwNDUzMX0.-mKvr2dYdFPPQgkpIAa6pnFAVYgoRCQHoh33H-1tpgk';
const {createHash, timingSafeEqual} = require('node:crypto');

// Best-effort per-instance limits. Resend also deduplicates identical submissions.
const attempts = new Map();
function limited(key, max, duration) {
    const now = Date.now();
    if (attempts.size > 2000) {
        for (const [k, v] of attempts) if (v.until <= now) attempts.delete(k);
        if (attempts.size > 2000) return true;
    }
    let entry = attempts.get(key);
    if (!entry || entry.until <= now) {
        entry = {count:0, until:now + duration};
        attempts.set(key, entry);
    }
    return ++entry.count > max;
}
function validDate(s) {
    return typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) &&
        Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0,10) === s;
}
const hash = s => createHash('sha256').update(s).digest();
module.exports = async function handler(req, res) {
    res.setHeader('Cache-Control','no-store');
    const reply = (status, message) => res.status(status).json({message});
    const {RESEND_API_KEY, HOLIDAY_FROM, HOLIDAY_TO = 'ilangavi.ayengarane@verisure.co.uk'} = process.env;
    const ready = Boolean(RESEND_API_KEY && HOLIDAY_FROM && HOLIDAY_TO);
    if (req.method === 'GET') return res.status(200).json({ready});
    if (req.method !== 'POST') return reply(405,'Use POST.');
    if (!ready) return reply(503,'Email is not configured. Contact your manager.');
    if (req.headers['content-type']?.split(';')[0] !== 'application/json') return reply(415,'JSON required.');
    const {id,pin,start,end} = req.body || {};
    const today = new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/London'}).format(new Date());
    if (!validDate(start) || !validDate(end) || start < today || end < start)
        return reply(400,'Choose valid dates starting today or later.');
    if (typeof id !== 'string' || !id || id.length > 128 || typeof pin !== 'string' || !/^\d{4,12}$/.test(pin))
        return reply(400,'Check your name and PIN.');
    const slow = () => reply(429,'Too many attempts. Please try again later.');
    if (limited('ip:'+ (req.headers['x-real-ip'] || req.socket?.remoteAddress), 30, 60000)
        || limited('pin:'+id, 10, 300000)) return slow();
    try {
        const db = await fetch(SUPABASE_URL+'/rest/v1/rota_data?id=eq.1&select=members:data->members,pins:data->employeePinHashes',{
            headers:{apikey:SUPABASE_ANON_KEY, Authorization:'Bearer '+SUPABASE_ANON_KEY},
            signal:AbortSignal.timeout(7000),cache:'no-store'
        });
        if (!db.ok) throw Error();
        const [rota] = await db.json();
        const member = rota.members.find(m => m.id === id);
        const expected = rota.pins?.[id];
        if (!member || !/^[a-f0-9]{64}$/.test(expected) ||
            !timingSafeEqual(hash('team-rota-employee-pin:'+id+':'+pin),Buffer.from(expected,'hex')))
            return reply(403,'Please check your personal PIN.');
        if (limited('send:'+id, 6, 3600000)) return slow();
        const name = String(member.name).replace(/[\r\n]+/g,' ').slice(0,100);
        const uk = d => d.split('-').reverse().join('/');
        const dates = start === end ? uk(start) : uk(start)+' to '+uk(end);
        const response = await fetch('https://api.resend.com/emails',{
            method:'POST',signal:AbortSignal.timeout(8000),
            headers:{Authorization:'Bearer '+RESEND_API_KEY,'Content-Type':'application/json',
                'Idempotency-Key':hash(JSON.stringify([id,start,end,HOLIDAY_TO])).toString('hex')},
            body:JSON.stringify({from:HOLIDAY_FROM,to:[HOLIDAY_TO],
                subject:'Holiday request | '+name+' | '+dates,
                text:name+' has requested annual leave for '+dates+'.\n\nPlease review cover in Master Rota before recording leave. No shifts or balances have changed.\n\nhttps://master-rota-nine.vercel.app/'})
        });
        if (!response.ok || !(await response.json()).id) throw Error();
        return reply(200,'Request submitted for review. Your holiday still needs approval.');
    } catch {
        return reply(502,'Could not confirm submission. Retry with the same dates or contact your manager.');
    }
};
